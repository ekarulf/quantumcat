import Foundation
import Network

struct PeerDNSTests {
    static let local = IPv6Address("fd00:1::42")!
    static let resolver = IPv6Address("fd00:2::53")!
    static let peer = IPv6Address("fd00:3::1234")!
    static let name = "MiNi.qCat.internal"

    // Construct the pseudo-header independently of the implementation.
    static func sum(_ packet: [UInt8]) -> UInt16 {
        var buffer = Array(packet[8..<40])
        buffer += [0, 0, packet[4], packet[5], 0, 0, 0, packet[6]]
        buffer += packet[40...]
        if buffer.count % 2 == 1 { buffer.append(0) }
        var sum: UInt32 = 0
        for i in stride(from: 0, to: buffer.count, by: 2) {
            sum += (UInt32(buffer[i]) << 8) + UInt32(buffer[i + 1])
            sum = (sum & 65535) + (sum >> 16)
        }
        return UInt16(sum)
    }

    static func seal(_ packet: [UInt8]) -> [UInt8] {
        var bytes = packet
        let length = packet.count - 40
        for i in [4, 44] {
            bytes[i] = UInt8(length >> 8)
            bytes[i + 1] = UInt8(truncatingIfNeeded: length)
        }
        bytes[46] = 0
        bytes[47] = 0
        let check = ~sum(bytes)
        bytes[46] = check == 0 ? 255 : UInt8(check >> 8)
        bytes[47] = check == 0 ? 255 : UInt8(truncatingIfNeeded: check)
        return bytes
    }

    static func query(_ host: String = name, type: UInt8 = 28, edns: Bool = false) -> [UInt8] {
        var bytes: [UInt8] = [0x60, 1, 2, 3, 0, 0, 17, 64]
        bytes += local.rawValue
        bytes += resolver.rawValue
        bytes += [0xca, 0xfe, 0, 53, 0, 0, 0, 0]
        bytes += [0xab, 0xcd, 1, 32, 0, 1, 0, 0, 0, 0, 0, edns ? 1 : 0]
        for label in host.split(separator: ".") {
            bytes.append(UInt8(label.utf8.count))
            bytes += label.utf8
        }
        bytes += [0, 0, type, 0, 1]
        if edns {
            // DO flag plus padding option with two bytes of data.
            bytes += [0, 0, 41, 16, 0, 0, 0, 128, 0, 0, 6, 0, 12, 0, 2, 0, 0]
        }
        return seal(bytes)
    }

    static func check(_ host: String = name, type: UInt8 = 28, edns: Bool = false) {
        let input = query(host, type: type, edns: edns)
        var lookups: [String] = []
        // Exercise nonzero Data.startIndex as well as both checksum parities.
        let packet = Data([0] + input).dropFirst()
        let reply = PeerDNS.response(to: packet, local: local, resolver: resolver) { queryName, queryType in
            precondition(queryType == Int(type))
            lookups.append(queryName)
            return queryName == name.lowercased() ? peer : nil
        }
        precondition(lookups == [host.lowercased()], "host=\(host) got=\(lookups)")
        let bytes = Array(reply!)
        let known = host.lowercased() == name.lowercased()
        let answer = known && type == 28
        precondition(bytes[0] >> 4 == 6 && bytes[6] == 17 && bytes[7] != 0)
        precondition(Data(bytes[8..<24]) == resolver.rawValue && Data(bytes[24..<40]) == local.rawValue)
        precondition(bytes[40..<44].elementsEqual([0, 53, 0xca, 0xfe]))
        precondition(bytes[4..<6].elementsEqual(bytes[44..<46]))
        precondition((Int(bytes[4]) << 8) + Int(bytes[5]) == bytes.count - 40)
        precondition(sum(bytes) == UInt16.max && bytes[46...47] != [0, 0])
        var dns: [UInt8] = [0xab, 0xcd, 0x85, known ? 0 : 3, 0, 1, 0, answer ? 1 : 0, 0, 0, 0, edns ? 1 : 0]
        dns += input[60..<(input.count - (edns ? 17 : 0))]
        if answer {
            dns += [0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 0, 0, 16]
            dns += peer.rawValue
        }
        if edns { dns += [0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0] }
        precondition(bytes[48...].elementsEqual(dns))
    }

    static func reject(_ bytes: [UInt8], line: UInt = #line) {
        let reply = PeerDNS.response(to: Data(bytes), local: local, resolver: resolver) { _, _ in
            preconditionFailure("Invalid query triggered a lookup at line \(line)")
        }
        precondition(reply == nil, "Invalid query answered at line \(line)")
    }

    // Choose a transaction ID that makes the reply checksum zero. IPv6
    // requires that UDP transmits the equivalent all-ones value instead.
    static func checkZeroChecksum() {
        var request = query()
        func reply() -> [UInt8] {
            Array(PeerDNS.response(to: Data(seal(request)), local: local, resolver: resolver) { _, _ in peer }!)
        }
        request[48] = 0
        request[49] = 0
        let initial = reply()
        request[48] = initial[46]
        request[49] = initial[47]
        let result = reply()
        precondition(result[46...47] == [255, 255] && sum(result) == UInt16.max)
    }

    static func run() {
        check()
        check(type: 1)
        check(type: 65, edns: true)
        check(edns: true)
        check("x.\(name)")
        check("unknown.qcat.internal", type: 1, edns: true)
        check("b-2.qcat.internal")
        checkZeroChecksum()
        let long = String(repeating: "a", count: 63)
        check("\(long).\(long).\(long).\(long.dropLast(2))")
        reject(query("\(long).\(long).\(long).\(long.dropLast())"))
        for host in ["", "-mini", "mini-", "min\u{0}i", "míní", long + "a"] { reject(query(host)) }

        let request = query(edns: true)
        for length in 0..<request.count {
            let truncated = Array(request.prefix(length))
            reject(length < 48 ? truncated : seal(truncated))
        }
        // Header values and checksum, including an invalid zero checksum.
        for offset in [0, 4, 6, 7, 44, 47, 60] {
            var invalid = request
            invalid[offset] = offset == 7 ? 0 : request[offset] ^ 0x80
            reject(invalid)
        }
        var zero = request
        zero[46] = 0
        zero[47] = 0
        reject(zero)
        // Recompute checksums, so each malformed DNS field is actually parsed.
        let changes: [(Int, UInt8)] = [
            (9, 1), (25, 1), (43, 54), (50, 129), (50, 9), (50, 3), (51, 1), (53, 2), (55, 1),
            (57, 1), (59, 0), (59, 2), (60, 0xc0), (61, 46), (83, 3),
            (84, 1), (86, 42), (90, 1), (94, 7), (98, 4)
        ]
        for (offset, value) in changes {
            var invalid = request
            invalid[offset] = value
            reject(seal(invalid))
        }
        var noPort = request
        noPort[40] = 0
        noPort[41] = 0
        reject(seal(noPort))
        reject(query(type: 0))
        reject(seal(query() + [0]))
        reject(seal(request + Array(repeating: 0, count: 1281 - request.count)))
        print("Passed IPv6 DNS answer, NODATA, NXDOMAIN, EDNS and malformed packet checks.")
    }
}
