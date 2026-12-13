import Network
import XCTest

// This runner has no packet-tunnel entitlement. Connecting by name can
// trigger On Demand just as it would from another app.
final class LiveTunnelTests: XCTestCase {
    func testOnDemandSSH() throws {
        guard let hostname = ProcessInfo.processInfo.environment["QCAT_TEST_HOSTNAME"], !hostname.isEmpty else {
            throw XCTSkip("Set QCAT_TEST_HOSTNAME to the selected server’s QuantumCat hostname.")
        }
        guard hostname.wholeMatch(of: #/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.qcat\.internal/#) != nil else {
            XCTFail("Expected a hostname copied from QuantumCat, such as mini.qcat.internal.")
            return
        }
        try checkSSH(proxy: false, hostname: hostname)
    }

    func testPublishedSSH() throws { try checkSSH(proxy: false) }
    func testSOCKS5SSH() throws { try checkSSH(proxy: true) }

    private func serverAddress() throws -> IPv6Address {
        guard let host = ProcessInfo.processInfo.environment["QCAT_TEST_SERVER"], !host.isEmpty else {
            throw XCTSkip("Set QCAT_TEST_SERVER to the test server’s IPv6 address.")
        }
        let address = try XCTUnwrap(IPv6Address(host))
        let qcatPrefix = Data([0xfd, 0x7a, 0x71, 0x63, 0x61, 0x74])
        return try XCTUnwrap(!host.contains("%") && address.rawValue.starts(with: qcatPrefix) ? address : nil,
                             "Expected a qcat IPv6 tunnel address without brackets or a zone.")
    }

    func testPublishedUDP() throws {
        let env = ProcessInfo.processInfo.environment
        guard let value = env["QCAT_TEST_UDP_PORT"], !value.isEmpty,
              let token = env["QCAT_TEST_UDP_TOKEN"], !token.isEmpty else {
            throw XCTSkip("Set QCAT_TEST_UDP_PORT and QCAT_TEST_UDP_TOKEN for a temporary UDP echo service.")
        }
        let address = try serverAddress()
        guard let number = UInt16(value), number > 0, let port = NWEndpoint.Port(rawValue: number),
              token.utf8.count <= 1056, token.utf8.allSatisfy({ $0 < 128 }) else {
            XCTFail("Use a UDP port from 1 to 65535 and a short random ASCII token.")
            return
        }
        let connection = NWConnection(host: .ipv6(address), port: port, using: .udp)
        connection.start(queue: DispatchQueue(label: "qcat.live-test.udp"))
        defer { connection.cancel() }

        // Exercise odd checksums, the QUD1 chunk boundary, and the IPv6 MTU.
        let prefix = Data(token.utf8)
        let odd = prefix.count + (prefix.count.isMultiple(of: 2) ? 1 : 2)
        for size in [prefix.count, odd, 1056, 1057, 1200, 1232] {
            let payload = prefix + Data((prefix.count..<size).map { UInt8(truncatingIfNeeded: $0 + size) })
            let done = expectation(description: "Echo one \(size)-byte UDP datagram")
            connection.receiveMessage { data, _, complete, error in
                defer { done.fulfill() }
                if let error { XCTFail("UDP receive failed: \(error)"); return }
                // Keep the token and datagram contents out of failure logs.
                XCTAssertTrue(complete && data == payload, "Incorrect \(size)-byte UDP echo.")
            }
            connection.send(content: payload, completion: .contentProcessed { error in
                if let error { XCTFail("UDP send failed: \(error)") }
            })
            guard XCTWaiter.wait(for: [done], timeout: 10) == .completed else {
                XCTFail("Timed out waiting for the \(size)-byte UDP echo.")
                return
            }
        }
    }

    private func checkSSH(proxy: Bool, hostname: String? = nil) throws {
        let address = try serverAddress()
        // Resolve through iOS as part of the connection. Dialing the expected
        // address first would bypass the very trigger this test exercises.
        let host = hostname.map { NWEndpoint.Host.name($0, nil) } ?? .ipv6(address)
        let connection = NWConnection(host: host, port: proxy ? 1 : 22, using: .tcp)
        let queue = DispatchQueue(label: "qcat.live-test")
        connection.stateUpdateHandler = { state in
            print("QuantumCat TCP state \(state)")
        }
        connection.pathUpdateHandler = { path in
            print("QuantumCat TCP path \(path.status), IPv6 \(path.supportsIPv6), DNS \(path.supportsDNS)")
        }
        connection.start(queue: queue)
        defer { connection.cancel() }

        func expectBytes(_ expected: [UInt8], after request: [UInt8] = []) throws {
            let done = expectation(description: "Read \(expected.count) bytes from the test service")
            if !request.isEmpty {
                connection.send(content: Data(request), completion: .contentProcessed { error in
                    if let error { XCTFail("Write failed: \(error)") }
                })
            }
            connection.receive(minimumIncompleteLength: expected.count, maximumLength: expected.count) {
                data, _, _, error in
                defer { done.fulfill() }
                if let error { XCTFail("Read failed: \(error)") }
                XCTAssertEqual(data, Data(expected))
            }
            // Leave time for the extension's 45-second startup window.
            guard XCTWaiter.wait(for: [done], timeout: hostname == nil ? 10 : 60) == .completed else {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(ETIMEDOUT))
            }
        }

        if proxy {
            try expectBytes([5, 0], after: [5, 1, 0])
            // qcat replies with an all-zero bound address. The CONNECT target
            // is the published SSH service on the paired server's loopback.
            try expectBytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
                            after: [5, 1, 0, 1, 127, 0, 0, 1, 0, 22])
        }
        // Stop before authentication. Do not record a banner or send credentials.
        try expectBytes(Array("SSH-".utf8))
        if hostname != nil {
            guard case .hostPort(.ipv6(let resolved), _)? = connection.currentPath?.remoteEndpoint else {
                XCTFail("The hostname did not connect to an IPv6 endpoint.")
                return
            }
            XCTAssertEqual(resolved.rawValue, address.rawValue, "Hostname connected to the wrong server address.")
        }
    }
}
