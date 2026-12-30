import Foundation
import NetworkExtension

/// Link the Rust static library and import wayline.h in the bridging header.
/// The extension gets a private stream for control and one IP packet per
/// datagram. All callbacks touching the sockets run on the same serial queue.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: "dev.wayline.packet")
    private let commands = DispatchQueue(label: "dev.wayline.commands")
    private var packets: Int32 = -1
    private var control: Int32 = -1
    private var replies: DispatchSourceRead?
    private var generation = 0
    private var pathObservation: NSKeyValueObservation?

    private func pair(_ kind: Int32) throws -> [Int32] {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, kind, 0, &fds) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        return fds
    }

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            do {
                let directory = try FileManager.default.url(for: .applicationSupportDirectory,
                    in: .userDomainMask, appropriateFor: nil, create: true)
                let packetPair = try self.pair(SOCK_DGRAM)
                self.packets = packetPair[0]
                let commandPair: [Int32]
                do { commandPair = try self.pair(SOCK_STREAM) }
                catch { close(packetPair[1]); throw error }
                self.control = commandPair[0]
                _ = fcntl(self.control, F_SETNOSIGPIPE, 1)
                let session = self.generation
                DispatchQueue.global(qos: .userInitiated).async {
                    _ = directory.path.withCString { wayline_run($0, packetPair[1], commandPair[1], -1) }
                    self.queue.async {
                        guard self.generation == session else { return }
                        self.finish()
                        self.cancelTunnelWithError(NEVPNError(.connectionFailed))
                    }
                }
                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
                wayline_refresh_dns()
                let dns = NEDNSSettings(servers: ["10.73.0.2", "fd73::2"])
                dns.matchDomains = [""]
                settings.dnsSettings = dns
                settings.mtu = 1500
                let v4 = NEIPv4Settings(addresses: ["10.73.0.1"], subnetMasks: ["255.255.255.255"])
                v4.includedRoutes = [.default()]
                settings.ipv4Settings = v4
                let v6 = NEIPv6Settings(addresses: ["fd73::1"], networkPrefixLengths: [128])
                v6.includedRoutes = [.default()]
                settings.ipv6Settings = v6
                let hello = Data(#"{"v":1,"op":"summary"}"#.utf8)
                self.handleAppMessage(hello) { response in
                    guard let response,
                          let envelope = try? JSONSerialization.jsonObject(with: response) as? [String: Any],
                          let data = envelope["data"] as? [String: Any], data["engine"] as? String == "running"
                    else {
                        self.queue.async {
                            if self.generation == session { self.finish() }
                            completionHandler(NEVPNError(.connectionFailed))
                        }
                        return
                    }
                    self.queue.async {
                        self.activate(settings, session, completionHandler)
                    }
                }
            } catch {
                self.finish()
                completionHandler(error)
            }
        }
    }

    private func activate(_ settings: NEPacketTunnelNetworkSettings, _ session: Int,
                          _ complete: @escaping (Error?) -> Void) {
        guard generation == session else { complete(NEVPNError(.connectionFailed)); return }
        setTunnelNetworkSettings(settings) { error in
            self.queue.async {
                guard session == self.generation else { complete(NEVPNError(.connectionFailed)); return }
                if let error { self.finish(); complete(error); return }
                let descriptor = self.packets
                let source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: self.queue)
                source.setEventHandler { [weak self] in self?.receive(session) }
                source.setCancelHandler { close(descriptor) }
                self.replies = source
                self.pathObservation = self.observe(\.defaultPath, options: [.new]) { [weak self] _, _ in
                    self?.queue.async {
                        guard self?.generation == session else { return }
                        wayline_refresh_dns()
                    }
                }
                source.resume()
                self.read(session)
                complete(nil)
            }
        }
    }

    private func read(_ session: Int) {
        packetFlow.readPackets { packets, _ in
            self.queue.async {
                guard self.generation == session else { return }
                for packet in packets {
                    packet.withUnsafeBytes { bytes in
                        _ = send(self.packets, bytes.baseAddress, bytes.count, MSG_DONTWAIT)
                    }
                }
                self.read(session)
            }
        }
    }

    private func receive(_ session: Int) {
        guard generation == session else { return }
        var bytes = [UInt8](repeating: 0, count: 65535)
        let count = recv(packets, &bytes, bytes.count, MSG_DONTWAIT)
        guard count > 0 else { return }
        let family = bytes[0] >> 4 == 6 ? AF_INET6 : AF_INET
        packetFlow.writePackets([Data(bytes.prefix(count))], withProtocols: [NSNumber(value: family)])
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async {
            guard self.control >= 0, !messageData.contains(10), messageData.count < 3_000_000 else {
                completionHandler?(nil)
                return
            }
            let descriptor = dup(self.control)
            guard descriptor >= 0 else { completionHandler?(nil); return }
            self.commands.async {
                let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
                do {
                    try file.write(contentsOf: messageData + Data([10]))
                    var response = Data()
                    while response.count < 3_000_000 {
                        guard let bytes = try file.read(upToCount: 16384), !bytes.isEmpty else { break }
                        response.append(bytes)
                        if response.last == 10 { completionHandler?(response.dropLast()); return }
                    }
                } catch { /* The host closed the session. */ }
                completionHandler?(nil)
            }
        }
    }

    private func finish() {
        pathObservation = nil
        generation += 1
        if let replies { replies.cancel() }
        else if packets >= 0 { close(packets) }
        replies = nil
        packets = -1
        if control >= 0 { shutdown(control, SHUT_RDWR); close(control); control = -1 }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        queue.async { self.finish(); completionHandler() }
    }
}
