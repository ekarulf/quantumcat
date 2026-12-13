import Foundation
import Network

// Authoritative only for the paired names in this VPN. Never forward a
// query or copy untrusted records from the request into the response.
enum PeerDNS {
    private static let udp = 40
    private static let dns = udp + 8
    private static let question = dns + 12

    static func response(to packet: Data, local: IPv6Address, resolver: IPv6Address,
                         lookup: (String, Int) -> IPv6Address?) -> Data? {
        guard (question...1280).contains(packet.count),
              packet.dropFirst(24).prefix(16) == resolver.rawValue,
              packet.dropFirst(8).prefix(16) == local.rawValue else { return nil }

        let bytes = Array(packet)
        func word(_ offset: Int) -> Int {
            Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
        }
        let length = bytes.count - udp
        guard bytes[0] >> 4 == 6, bytes[6] == 17, bytes[7] != 0, word(4) == length,
              word(udp) != 0, word(udp + 2) == 53, word(udp + 4) == length,
              word(udp + 6) != 0, checksum(bytes) == 0 else { return nil }

        // A single standard question. Allow RD, AD and CD in a request.
        let flags = word(dns + 2)
        let additional = word(dns + 10)
        guard flags & ~0x0130 == 0, word(dns + 4) == 1, word(dns + 6) == 0,
              word(dns + 8) == 0, additional <= 1 else { return nil }

        // The first name has no preceding name to compress against. Decode
        // only ASCII host labels so embedded dots cannot change a lookup.
        var offset = question
        var labels: [String] = []
        while offset < bytes.count && bytes[offset] != 0 {
            let size = Int(bytes[offset])
            offset += 1
            guard size <= 63, offset + size < bytes.count,
                  offset + size - question < 255 else { return nil }
            let label = bytes[offset..<(offset + size)]
            guard label.first != 45, label.last != 45, label.allSatisfy({
                (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45
            }) else { return nil }
            labels.append(String(decoding: label, as: UTF8.self))
            offset += size
        }
        guard !labels.isEmpty, offset + 5 <= bytes.count, word(offset + 3) == 1 else { return nil }
        let type = word(offset + 1)
        let end = offset + 5
        guard type != 0 else { return nil }

        // The sole optional record is EDNS(0). Check option framing, then
        // discard the options and advertise the tunnel's UDP payload limit.
        var opt: [UInt8] = []
        if additional == 1 {
            guard end + 11 <= bytes.count, bytes[end] == 0, word(end + 1) == 41,
                  word(end + 5) == 0, word(end + 7) & 0x7fff == 0,
                  end + 11 + word(end + 9) == bytes.count else { return nil }
            offset = end + 11
            while offset < bytes.count {
                guard offset + 4 <= bytes.count else { return nil }
                offset += 4 + word(offset + 2)
                guard offset <= bytes.count else { return nil }
            }
            opt = [0, 0, 41, 4, 208, 0, 0, bytes[end + 7], 0, 0, 0]
        } else if end != bytes.count {
            return nil
        }

        let address = lookup(labels.joined(separator: ".").lowercased(), type)
        let answer = type == 28 ? address : nil
        var reply: [UInt8] = [0x60, 0, 0, 0, 0, 0, 17, 64]
        reply += resolver.rawValue
        reply += local.rawValue
        reply += [0, 53, bytes[udp], bytes[udp + 1], 0, 0, 0, 0]
        reply += [bytes[dns], bytes[dns + 1], 0x84 | (bytes[dns + 2] & 1),
                  (bytes[dns + 3] & 0x10) | (address == nil ? 3 : 0),
                  0, 1, 0, answer == nil ? 0 : 1, 0, 0, 0, UInt8(additional)]
        reply += bytes[question..<end]
        if let answer {
            // Pointer to the original question, AAAA IN, zero TTL. A DNS
            // cache must not outlive the installed route for this peer.
            reply += [0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 0, 0, 16]
            reply += answer.rawValue
        }
        reply += opt
        let count = reply.count - udp
        reply[4] = UInt8(count >> 8)
        reply[5] = UInt8(truncatingIfNeeded: count)
        reply[udp + 4] = reply[4]
        reply[udp + 5] = reply[5]
        let sum = checksum(reply)
        reply[udp + 6] = sum == 0 ? 255 : UInt8(sum >> 8)
        reply[udp + 7] = sum == 0 ? 255 : UInt8(truncatingIfNeeded: sum)
        return Data(reply)
    }

    // The contiguous source, destination and UDP datagram plus the
    // pseudo-header length and protocol form the IPv6 UDP checksum.
    private static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum = bytes.count - udp + 17
        for i in stride(from: 8, to: bytes.count, by: 2) {
            sum += Int(bytes[i]) << 8
            if i + 1 < bytes.count { sum += Int(bytes[i + 1]) }
        }
        while sum > 0xffff { sum = (sum >> 16) + (sum & 0xffff) }
        return ~UInt16(sum)
    }
}
