import Foundation

/// This end of a socket pair. The other end goes to the user's service, which
/// treats it as the connection of the application.
final class Socket: @unchecked Sendable {
    private static let maximum = 65536
    private static let buffer: Int32 = 1 << 18

    private let descriptor: Int32
    private let readable: DispatchSourceRead
    private let writable: DispatchSourceWrite

    /// Returns this end and the descriptor of the other one, which the caller closes.
    static func pair() throws -> (Socket, Int32) {
        var ends: [Int32] = [-1, -1]
        // Only a stream reports that the other end closed.
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0 else { throw POSIXError.current }
        for end in ends {
            set(end, SO_NOSIGPIPE, 1)
            set(end, SO_SNDBUF, buffer)
            set(end, SO_RCVBUF, buffer)
        }
        return (Socket(ends[0]), ends[1])
    }

    /// Every connection takes a descriptor, and a process gets few by default.
    static func raiseLimit() {
        var limit = rlimit()
        getrlimit(RLIMIT_NOFILE, &limit)
        limit.rlim_cur = min(limit.rlim_max, rlim_t(OPEN_MAX))
        setrlimit(RLIMIT_NOFILE, &limit)
    }

    /// Takes over the descriptor.
    init(_ descriptor: Int32) {
        self.descriptor = descriptor
        _ = fcntl(descriptor, F_SETFL, O_NONBLOCK)
        readable = DispatchSource.makeReadSource(fileDescriptor: descriptor)
        writable = DispatchSource.makeWriteSource(fileDescriptor: descriptor)
        let open = DispatchGroup()
        for source in [readable, writable] as [DispatchSourceProtocol] {
            open.enter()
            source.setCancelHandler { open.leave() }
        }
        open.notify(queue: .global()) { close(descriptor) }
    }

    deinit {
        // Nobody waits any more, so both are suspended. Only a source that
        // runs can be cancelled.
        for source in [readable, writable] as [DispatchSourceProtocol] {
            source.setEventHandler(handler: nil)
            source.resume()
            source.cancel()
        }
    }

    /// The next bytes, or nil once the service sends no more.
    func receive() async throws -> Data? {
        var buffer = Data(count: Socket.maximum)
        while true {
            let count = buffer.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
            if count > 0 {
                return buffer.prefix(count)
            }
            if count == 0 {
                return nil
            }
            guard errno == EAGAIN || errno == EINTR else { throw POSIXError.current }
            await wait(for: readable)
        }
    }

    func send(_ data: Data) async throws {
        var rest = data[...]
        while !rest.isEmpty {
            let count = rest.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
            if count >= 0 {
                rest = rest.dropFirst(count)
            } else if errno == EAGAIN {
                await wait(for: writable)
            } else if errno != EINTR {
                throw POSIXError.current
            }
        }
    }

    /// Tells the service that the application sends no more.
    func finish() {
        shutdown(descriptor, SHUT_WR)
    }

    /// Ends both directions, including the calls that wait.
    func abort() {
        shutdown(descriptor, SHUT_RDWR)
    }

    /// Each direction has one reader or writer, so at most one call waits here
    /// for each source.
    private func wait(for source: DispatchSourceProtocol) async {
        await withCheckedContinuation { continuation in
            source.setEventHandler {
                source.suspend()
                continuation.resume()
            }
            source.resume()
        }
    }

    private static func set(_ descriptor: Int32, _ option: Int32, _ value: Int32) {
        var value = value
        setsockopt(descriptor, SOL_SOCKET, option, &value, socklen_t(MemoryLayout<Int32>.size))
    }
}

extension POSIXError {
    static var current: POSIXError {
        POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
}
