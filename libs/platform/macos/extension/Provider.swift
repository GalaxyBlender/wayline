import Foundation
import Network
@preconcurrency import NetworkExtension

/// Receives the new connections of every user from the system.
@objc(WayLineProvider)
final class Provider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling {
    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping @Sendable (Error?) -> Void) {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        // A rule for every address leaves out the loopback interface.
        let networks: [(NWEndpoint?, Int)] = [
            (nil, 0),
            (.hostPort(host: "127.0.0.0", port: .any), 8),
            (.hostPort(host: "::1", port: .any), 128),
        ]
        settings.includedNetworkRules = networks.map { network, prefix in
            NENetworkRule(
                remoteNetworkEndpoint: network, remotePrefix: prefix, localNetworkEndpoint: nil,
                localPrefix: 0, protocol: .any, direction: .outbound)
        }
        setTunnelNetworkSettings(settings) { error in
            if error == nil {
                clients.start()
            }
            completionHandler(error)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        clients.stop()
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let flow = flow as? NEAppProxyTCPFlow else { return false }
        return handle(flow, Stream(flow: flow), flow.remoteFlowEndpoint)
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint endpoint: NWEndpoint) -> Bool {
        handle(flow, Datagrams(flow: flow), endpoint)
    }

    /// Returns whether this extension took the connection.
    private func handle(
        _ flow: NEAppProxyFlow, _ application: some Application, _ endpoint: NWEndpoint
    ) -> Bool {
        guard let token = flow.metaData.sourceAppAuditToken.flatMap(audit_token_t.init(data:))
        else { return false }
        let origin = Origin(
            udp: flow is NEAppProxyUDPFlow, user: audit_token_to_euid(token), process: audit_token_to_pid(token),
            target: Address(endpoint), hostname: flow.remoteHostname)
        switch clients.open(origin) {
        case .pass:
            return false
        case .refuse:
            flow.close(.refused)
        case .relay(let service):
            flow.open(withLocalFlowEndpoint: nil) { error in
                if error != nil {
                    service.abort()
                    application.abort()
                } else {
                    Task { await relay(application, service) }
                }
            }
        }
        return true
    }
}

private struct Stream: Application, @unchecked Sendable {
    let flow: NEAppProxyTCPFlow

    func read() async throws -> Data? {
        let data: Data? = try await withCheckedThrowingContinuation { continuation in
            flow.readData { data, error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: data)
                }
            }
        }
        if let data, !data.isEmpty { return data }
        // No data stands for the end.
        flow.closeReadWithError(nil)
        return nil
    }

    func write(_ data: Data) async throws {
        try await flow.write(data)
    }

    func finish() { flow.closeWriteWithError(nil) }

    func abort() { flow.close(.peerReset) }
}

private final class Datagrams: Application, @unchecked Sendable {
    private let flow: NEAppProxyUDPFlow
    /// What came from the service after the last complete datagram.
    private var rest = Data()

    init(flow: NEAppProxyUDPFlow) {
        self.flow = flow
    }

    func read() async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            flow.readDatagrams { datagrams, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                guard let datagrams, !datagrams.isEmpty else {
                    continuation.resume(returning: nil)
                    return
                }
                continuation.resume(
                    returning: datagrams.reduce(into: Data()) { stream, datagram in
                        guard let address = Address(datagram.1) else { return }
                        stream += Datagram(address: address, payload: datagram.0).encoded
                    })
            }
        }
    }

    func write(_ data: Data) async throws {
        rest += data
        let datagrams = try Datagram.decode(from: &rest)
        if !datagrams.isEmpty {
            try await flow.writeDatagrams(datagrams.map { ($0.payload, $0.address.endpoint) })
        }
    }

    func finish() { abort() }

    func abort() { flow.close(.peerReset) }
}

extension NEAppProxyFlow {
    fileprivate func close(_ code: NEAppProxyFlowError.Code) {
        let error = NEAppProxyFlowError(code)
        closeReadWithError(error)
        closeWriteWithError(error)
    }
}

extension audit_token_t {
    fileprivate init?(data: Data) {
        guard data.count == MemoryLayout<audit_token_t>.size else { return nil }
        self = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
    }
}
