import Network
import XCTest

// This runner has no packet-tunnel entitlement. Like an independent SSH app,
// it can only reach the server through a route already installed by iOS.
final class LiveTunnelTests: XCTestCase {
    func testPublishedSSH() throws { try checkSSH(proxy: false) }
    func testSOCKS5SSH() throws { try checkSSH(proxy: true) }

    private func checkSSH(proxy: Bool) throws {
        guard let host = ProcessInfo.processInfo.environment["QCAT_TEST_SERVER"] else {
            throw XCTSkip("Set QCAT_TEST_SERVER to a connected test server's IPv6 address.")
        }
        let address = try XCTUnwrap(IPv6Address(host))
        guard address.rawValue.prefix(6) == Data([0xfd, 0x7a, 0x71, 0x63, 0x61, 0x74]) else {
            XCTFail("Expected a qcat tunnel address.")
            return
        }
        let connection = NWConnection(host: .ipv6(address), port: proxy ? 1 : 22, using: .tcp)
        let queue = DispatchQueue(label: "qcat.live-test")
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
            guard XCTWaiter.wait(for: [done], timeout: 10) == .completed else {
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
    }
}
