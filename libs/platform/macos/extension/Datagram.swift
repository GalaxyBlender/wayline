import Foundation

/// A message of a UDP socket. In the stream to and from the service, its
/// address and its size precede the payload.
struct Datagram: Equatable, Sendable {
    static let headerSize = Address.encodedSize + 2

    let address: Address
    let payload: Data

    var encoded: Data {
        let size = UInt16(clamping: payload.count)
        var data = address.encoded
        data.append(UInt8(size >> 8))
        data.append(UInt8(size & 0xff))
        data.append(payload)
        return data
    }

    /// Takes the datagrams that are complete from the front of the stream.
    static func decode(from stream: inout Data) throws -> [Datagram] {
        var datagrams: [Datagram] = []
        var rest = stream[...]
        while rest.count >= headerSize {
            let header = Data(rest.prefix(headerSize))
            let size = Int(header[headerSize - 2]) << 8 | Int(header[headerSize - 1])
            guard rest.count >= headerSize + size else { break }
            guard let address = Address(decoding: header) else { throw POSIXError(.EBADMSG) }
            let payload = Data(rest.dropFirst(headerSize).prefix(size))
            datagrams.append(Datagram(address: address, payload: payload))
            rest = rest.dropFirst(headerSize + size)
        }
        stream = Data(rest)
        return datagrams
    }
}
