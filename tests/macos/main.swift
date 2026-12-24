import Foundation

// Runs the parts of the network extension that don't need the system. Takes
// the connections from `interpose.c` instead.
//
// Arguments: the Mach service for waylined and the path of the socket for
// applications.

private let headerSize = 9 + Address.encodedSize

/// The other end of the socket that an application uses.
private final class Intercepted: Application, @unchecked Sendable {
    private let socket: Socket
    private let datagrams: Bool
    private var received = Data()
    private var sent = Data()

    init(_ socket: Socket, datagrams: Bool) {
        self.socket = socket
        self.datagrams = datagrams
    }

    func read() async throws -> Data? {
        guard let data = try await socket.receive() else { return nil }
        return try datagrams ? whole(data, &sent) : data
    }

    func write(_ data: Data) async throws {
        try await socket.send(datagrams ? whole(data, &received) : data)
    }

    func finish() { socket.finish() }
    func abort() { socket.abort() }

    /// Handles datagrams one by one, like the system.
    private func whole(_ data: Data, _ rest: inout Data) throws -> Data {
        rest += data
        return try Datagram.decode(from: &rest).reduce(into: Data()) { $0 += $1.encoded }
    }
}

private func receive(_ control: Int32) -> (header: Data, socket: Int32)? {
    var header = Data(count: headerSize)
    var ancillary = [UInt8](repeating: 0, count: 64)
    let received = header.withUnsafeMutableBytes { bytes in
        ancillary.withUnsafeMutableBytes { space in
            var data = iovec(iov_base: bytes.baseAddress, iov_len: bytes.count)
            return withUnsafeMutablePointer(to: &data) { data in
                var message = msghdr()
                message.msg_iov = data
                message.msg_iovlen = 1
                message.msg_control = space.baseAddress
                message.msg_controllen = socklen_t(space.count)
                return recvmsg(control, &message, MSG_WAITALL)
            }
        }
    }
    guard received == headerSize else { return nil }
    // The descriptor follows the header of the control message.
    let descriptor = ancillary.withUnsafeBytes {
        $0.loadUnaligned(fromByteOffset: MemoryLayout<cmsghdr>.size, as: Int32.self)
    }
    return (header, descriptor)
}

private func serve(_ control: Int32, _ clients: Clients) {
    defer { close(control) }
    guard let (header, descriptor) = receive(control) else { return }
    let number = { (offset: Int) in
        header.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: UInt32.self) }
    }
    let origin = Origin(
        udp: header[0] == 1, user: number(1), process: pid_t(number(5)),
        target: Address(decoding: header.dropFirst(9)), hostname: nil)
    var reply: UInt8
    switch clients.open(origin) {
    case .pass:
        reply = UInt8(ascii: "p")
        close(descriptor)
    case .refuse:
        reply = UInt8(ascii: "x")
        close(descriptor)
    case .relay(let service):
        reply = UInt8(ascii: "r")
        let application = Intercepted(Socket(descriptor), datagrams: origin.udp)
        Task { await relay(application, service) }
    }
    write(control, &reply, 1)
}

private let clients = Clients(service: CommandLine.arguments[1], sameTeam: false)
Socket.raiseLimit()
clients.start()
clients.listen()
// Stands for the user who turns the extension off in System Settings.
signal(SIGUSR1, SIG_IGN)
private let off = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: .main)
off.setEventHandler { clients.stop() }
off.activate()
unlink(CommandLine.arguments[2])
private let listener = socket(AF_UNIX, SOCK_STREAM, 0)
private var address = sockaddr_un()
address.sun_family = sa_family_t(AF_UNIX)
withUnsafeMutableBytes(of: &address.sun_path) { path in
    path.copyBytes(from: CommandLine.arguments[2].utf8.prefix(path.count - 1))
}
withUnsafePointer(to: &address) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        guard bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0 else {
            fatalError("bind: \(errno)")
        }
    }
}
listen(listener, 128)
Thread.detachNewThread {
    while true {
        let control = accept(listener, nil, nil)
        if control >= 0 {
            DispatchQueue.global().async { serve(control, clients) }
        }
    }
}
dispatchMain()
