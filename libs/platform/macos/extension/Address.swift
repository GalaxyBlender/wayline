import Foundation
import Network

/// The address and port that an application sends to.
struct Address: Equatable, Sendable {
    /// Four or sixteen bytes.
    let bytes: Data
    let port: UInt16

    /// The family, the port and the bytes, padded to those of IPv6.
    static let encodedSize = 19

    init?(_ endpoint: NWEndpoint) {
        guard case .hostPort(let host, let port) = endpoint else { return nil }
        switch host {
        case .ipv4(let address): bytes = address.rawValue
        case .ipv6(let address): bytes = address.rawValue
        default: return nil
        }
        self.port = port.rawValue
    }

    /// Reads the address at the front of the data.
    init?(decoding data: Data) {
        let header = Data(data.prefix(Address.encodedSize))
        guard header.count == Address.encodedSize, header[0] == 4 || header[0] == 6
        else { return nil }
        bytes = Data(header.dropFirst(3).prefix(header[0] == 4 ? 4 : 16))
        port = UInt16(header[1]) << 8 | UInt16(header[2])
    }

    var encoded: Data {
        var header = Data([bytes.count == 4 ? 4 : 6, UInt8(port >> 8), UInt8(port & 0xff)])
        header.append(bytes)
        header.append(Data(count: Address.encodedSize - header.count))
        return header
    }

    var endpoint: NWEndpoint {
        let host: NWEndpoint.Host =
            bytes.count == 4 ? .ipv4(IPv4Address(bytes)!) : .ipv6(IPv6Address(bytes)!)
        return .hostPort(host: host, port: NWEndpoint.Port(rawValue: port)!)
    }

    /// The bytes of an IPv4 address, also when an IPv6 socket connects to it.
    private var v4: Data? {
        if bytes.count == 4 { return bytes }
        let mapped = Data(count: 10) + Data([0xff, 0xff])
        return bytes.prefix(12).elementsEqual(mapped) ? bytes.suffix(4) : nil
    }

    var isLoopback: Bool {
        v4.map { $0.first == 127 } ?? (bytes.dropLast().allSatisfy { $0 == 0 } && bytes.last == 1)
    }

    /// Discovery and link-local connections require the original interface.
    var needsInterface: Bool {
        if let first = v4?.first { return first >= 224 }
        let first = bytes[bytes.startIndex]
        let second = bytes[bytes.startIndex + 1]
        return first == 0xff || (first == 0xfe && second & 0xc0 == 0x80)
    }
}
