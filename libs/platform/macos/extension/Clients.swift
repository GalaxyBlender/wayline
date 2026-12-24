import Foundation
@preconcurrency import XPC

/// Where a connection comes from and what it was opened for.
struct Origin {
    let udp: Bool
    let user: uid_t
    let process: pid_t
    /// Nil if the system reported something other than an address.
    let target: Address?
    /// The name that the application asked the system to connect to.
    let hostname: String?
}

enum Decision {
    /// The connection stays with the system.
    case pass
    /// The connection belongs to a service that can't take it.
    case refuse
    case relay(Socket)
}

/// The services that capture connections, one for each user. The messages
/// match `apps/service/src/capture/macos/extension.rs`.
final class Clients: @unchecked Sendable {
    private static let version: UInt64 = 1
    private static let dnsPort: UInt16 = 53

    private final class Client {
        let connection: xpc_connection_t
        let process: pid_t
        var enabled = false
        var bypassLoopback = true

        init(_ connection: xpc_connection_t) {
            self.connection = connection
            process = xpc_connection_get_pid(connection)
        }
    }

    private let listener: xpc_connection_t
    private let sameTeam: Bool
    private let lock = NSLock()
    private var clients: [uid_t: Client] = [:]
    /// Whether the system hands over connections. This program also runs while
    /// it doesn't.
    private var active = false

    /// `sameTeam` accepts only programs signed by the team that signed this one.
    init(service: String, sameTeam: Bool) {
        listener = xpc_connection_create_mach_service(
            service, nil, UInt64(XPC_CONNECTION_MACH_SERVICE_LISTENER))
        self.sameTeam = sameTeam
    }

    func listen() {
        xpc_connection_set_event_handler(listener) { [self] event in
            if xpc_get_type(event) == XPC_TYPE_CONNECTION {
                accept(event)
            }
        }
        xpc_connection_activate(listener)
    }

    func start() {
        lock.withLock { active = true }
    }

    /// Ends capture for every service, so that none believes that it goes on.
    func stop() {
        lock.withLock {
            active = false
            for client in clients.values {
                xpc_connection_cancel(client.connection)
            }
            clients = [:]
        }
    }

    /// Decides about a new connection, and tells the user's service about it.
    func open(_ origin: Origin) -> Decision {
        lock.lock()
        defer { lock.unlock() }
        guard let client = clients[origin.user], client.enabled, origin.process != client.process
        else { return .pass }
        guard let target = origin.target else { return .refuse }
        if target.needsInterface || target.port == 0 { return .pass }
        // Queries to a local resolver need answers from the rules as well.
        if client.bypassLoopback, target.isLoopback, target.port != Clients.dnsPort { return .pass }
        guard let (socket, other) = try? Socket.pair() else { return .refuse }
        let message = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_string(message, "op", origin.udp ? "udp" : "tcp")
        xpc_dictionary_set_fd(message, "socket", other)
        xpc_dictionary_set_uint64(message, "process", UInt64(origin.process))
        xpc_dictionary_set_uint64(message, "observed", UInt64(Date().timeIntervalSince1970 * 1_000_000))
        target.encoded.withUnsafeBytes {
            xpc_dictionary_set_data(message, "target", $0.baseAddress!, $0.count)
        }
        if let hostname = origin.hostname {
            xpc_dictionary_set_string(message, "hostname", hostname)
        }
        xpc_connection_send_message(client.connection, message)
        close(other)
        return .relay(socket)
    }

    private func accept(_ connection: xpc_connection_t) {
        if sameTeam, xpc_connection_set_peer_team_identity_requirement(connection, nil) != 0 {
            xpc_connection_cancel(connection)
            return
        }
        // The handler and the client hold the connection until it ends.
        xpc_connection_set_event_handler(connection) { [self] event in
            if xpc_get_type(event) == XPC_TYPE_DICTIONARY {
                answer(event, from: connection)
            } else {
                leave(connection)
            }
        }
        xpc_connection_activate(connection)
    }

    private func answer(_ request: xpc_object_t, from connection: xpc_connection_t) {
        guard let reply = xpc_dictionary_create_reply(request) else { return }
        xpc_dictionary_set_uint64(reply, "version", Clients.version)
        if let error = handle(request, from: connection) {
            xpc_dictionary_set_string(reply, "error", error)
        }
        xpc_connection_send_message(connection, reply)
    }

    /// Returns what went wrong.
    private func handle(_ request: xpc_object_t, from connection: xpc_connection_t) -> String? {
        let user = xpc_connection_get_euid(connection)
        lock.lock()
        defer { lock.unlock() }
        switch xpc_dictionary_get_string(request, "op").map({ String(cString: $0) }) {
        case "attach":
            guard active else {
                // For the service, this is the same as no extension.
                xpc_connection_cancel(connection)
                return nil
            }
            guard clients[user] == nil else {
                return "Another WayLine service already captures this user's connections"
            }
            clients[user] = Client(connection)
            return nil
        case "configure":
            guard let client = clients[user], client.connection === connection else {
                return "Capture has not started"
            }
            client.enabled = xpc_dictionary_get_bool(request, "enabled")
            client.bypassLoopback = xpc_dictionary_get_bool(request, "bypass_loopback")
            return nil
        default:
            return "Unknown request"
        }
    }

    /// Connections pass again once the service is gone.
    private func leave(_ connection: xpc_connection_t) {
        lock.lock()
        defer { lock.unlock() }
        clients = clients.filter { $0.value.connection !== connection }
    }
}
