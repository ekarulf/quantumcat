import XCTest

// Opt in on a fresh simulator with two public .qpeer JSON descriptors.
// The app still requires explicit verification for each server. This test
// never starts a VPN or connects to a service.
final class ServerTests: XCTestCase {
    @MainActor
    func testTwoServerAddressesAndProxy() throws {
        #if DEBUG && targetEnvironment(simulator)
        let env = ProcessInfo.processInfo.environment
        guard let first = env["QCAT_TEST_PEER_1"], !first.isEmpty,
              let second = env["QCAT_TEST_PEER_2"], !second.isEmpty else {
            throw XCTSkip("Set QCAT_TEST_PEER_1 and QCAT_TEST_PEER_2 to two public server descriptors.")
        }
        continueAfterFailure = false
        struct Descriptor: Decodable { let Name, PeerID: String }
        let a = try JSONDecoder().decode(Descriptor.self, from: Data(first.utf8))
        let b = try JSONDecoder().decode(Descriptor.self, from: Data(second.utf8))
        let firstID = a.PeerID
        let secondID = b.PeerID
        XCTAssertNotEqual(firstID, secondID)

        let app = XCUIApplication()
        app.launchEnvironment["QCAT_SIMULATOR_PEER"] = nil
        app.launch()
        let create = app.buttons["identity.create"]
        guard create.waitForExistence(timeout: 8) else {
            if app.buttons["identity.peerID"].exists || app.buttons["tunnel.connectAll"].exists {
                throw XCTSkip("Use a fresh simulator for server pairing.")
            }
            XCTFail("Expected the identity setup screen.")
            return
        }

        // Details share the list with the server rows. A smaller phone can
        // require several scrolls to get back from expanded pairing details.
        func reveal(_ element: XCUIElement, towardTop: Bool = false) {
            for _ in 0..<6 {
                if element.waitForExistence(timeout: 0.5), element.isHittable { return }
                if towardTop { app.swipeDown(velocity: .slow) } else { app.swipeUp(velocity: .slow) }
            }
            XCTAssertTrue(element.isHittable, "Could not reveal \(element)")
        }

        // SwiftUI may expose both a switch row and its nested switch.
        func switchControl(_ identifier: String) -> XCUIElement {
            let row = app.switches[identifier].firstMatch
            XCTAssertTrue(row.waitForExistence(timeout: 8), "Missing \(identifier)")
            let control = row.switches.firstMatch
            return control.exists ? control : row
        }

        switchControl("identity.testFile").tap()
        XCTAssertTrue(create.wait(for: \.label, toEqual: "Create test identity", timeout: 3))
        create.tap()
        XCTAssertTrue(app.buttons["identity.peerID"].waitForExistence(timeout: 10))

        func pair(_ descriptor: String, id: String) {
            app.terminate()
            app.launchEnvironment["QCAT_SIMULATOR_PEER"] = descriptor
            app.launch()
            let pair = app.buttons["server.pair"]
            XCTAssertTrue(pair.waitForExistence(timeout: 10))
            XCTAssertFalse(pair.isEnabled, "Pairing must require a fresh verification.")
            switchControl("server.verified").tap()
            XCTAssertTrue(pair.wait(for: \.isEnabled, toEqual: true, timeout: 3))
            pair.tap()
            let selected = app.buttons["server.select.\(id)"]
            XCTAssertTrue(selected.waitForExistence(timeout: 8))
            XCTAssertTrue(selected.isSelected)
            XCTAssertTrue(app.buttons["tunnel.connectAll"].waitForExistence(timeout: 5))
        }

        func cancelPrompt(_ title: String, expecting hosts: Set<String>) {
            let alert = app.alerts[title]
            XCTAssertTrue(alert.waitForExistence(timeout: 5))
            // Compare whole hostnames. Names can collide or one name can be
            // the suffix of another, and alerts wrap differently on iPad.
            let text = alert.staticTexts.allElementsBoundByIndex.map(\.label).joined(separator: "\n")
            XCTAssertFalse(text.contains("this Mac") || text.contains("macOS"))
            let shown = text.matches(of: #/[a-z0-9-]+\.qcat\.internal/#).map { String($0.output) }
            XCTAssertEqual(Set(shown), hosts)
            alert.buttons["Cancel"].tap()
            XCTAssertTrue(alert.waitForNonExistence(timeout: 3))
        }

        func checkOnDemand(_ hosts: Set<String>) {
            reveal(app.switches["tunnel.onDemand"].firstMatch, towardTop: true)
            let toggle = switchControl("tunnel.onDemand")
            XCTAssertEqual(toggle.value as? String, "0")
            toggle.tap()
            cancelPrompt("Enable VPN On Demand?", expecting: hosts)
            let off = NSPredicate(format: "value == '0'")
            let restored = XCTNSPredicateExpectation(predicate: off, object: toggle)
            XCTAssertEqual(XCTWaiter.wait(for: [restored], timeout: 3), .completed)
        }

        func hostname() throws -> String {
            let name = app.buttons["server.hostname"]
            reveal(name)
            let value = try XCTUnwrap(name.value as? String)
            XCTAssertTrue(value.hasSuffix(".qcat.internal"))
            return value
        }

        func checkAddressAndProxy() throws -> String {
            let address = app.buttons["server.address"]
            reveal(address)
            let host = try XCTUnwrap(address.value as? String)
            XCTAssertTrue(host.hasPrefix("fd7a:7163:6174:"))
            XCTAssertFalse(app.textFields["service.port"].exists)
            let disclosure = app.buttons["SOCKS5 proxy"]
            reveal(disclosure)
            let proxyHost = app.buttons["server.proxyHost"]
            XCTAssertFalse(proxyHost.exists, "A new selection should start with SOCKS5 collapsed.")
            disclosure.tap()
            reveal(proxyHost)
            XCTAssertEqual(proxyHost.value as? String, host)
            return host
        }

        func select(_ peer: Descriptor, host: String, address: String) throws {
            let button = app.buttons["server.select.\(peer.PeerID)"]
            reveal(button, towardTop: true)
            button.tap()
            XCTAssertTrue(button.wait(for: \.isSelected, toEqual: true, timeout: 4))
            let connect = app.buttons["server.connect.\(peer.PeerID)"]
            reveal(connect)
            XCTAssertEqual(app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'server.connect.'")).count, 1)
            XCTAssertTrue(connect.isEnabled)
            connect.tap()
            cancelPrompt("Connect to \(peer.Name)?", expecting: [host])
            XCTAssertEqual(try hostname(), host)
            XCTAssertEqual(try checkAddressAndProxy(), address)
        }

        pair(first, id: firstID)
        let firstHost = try hostname()
        checkOnDemand([firstHost])
        let firstAddress = try checkAddressAndProxy()
        let address = app.buttons["server.address"]
        reveal(address, towardTop: true)
        address.tap()
        XCTAssertTrue(address.wait(for: \.label, toEqual: "Copied", timeout: 3))
        pair(second, id: secondID)
        XCTAssertFalse(app.buttons["server.select.\(firstID)"].isSelected)
        let secondHost = try hostname()
        XCTAssertNotEqual(secondHost, firstHost)
        let secondAddress = try checkAddressAndProxy()
        XCTAssertNotEqual(firstAddress, secondAddress)
        try select(a, host: firstHost, address: firstAddress)
        try select(b, host: secondHost, address: secondAddress)
        let pairing = app.buttons["Pairing details"]
        reveal(pairing)
        pairing.tap()
        let serverID = app.buttons["server.peerID"]
        reveal(serverID)
        XCTAssertEqual(serverID.value as? String, secondID)

        let connectAll = app.buttons["tunnel.connectAll"]
        reveal(connectAll, towardTop: true)
        XCTAssertTrue(connectAll.isEnabled)
        connectAll.tap()
        cancelPrompt("Connect to 2 servers?", expecting: [firstHost, secondHost])
        let disconnectAll = app.buttons["tunnel.disconnectAll"]
        XCTAssertTrue(disconnectAll.exists)
        XCTAssertFalse(disconnectAll.isEnabled)
        checkOnDemand([firstHost, secondHost])

        app.terminate()
        app.launchEnvironment["QCAT_SIMULATOR_PEER"] = nil
        app.launch()
        XCTAssertTrue(connectAll.waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["server.select.\(firstID)"].isSelected)
        XCTAssertTrue(app.buttons["server.select.\(secondID)"].isSelected)
        reveal(app.buttons["server.connect.\(secondID)"])
        XCTAssertEqual(try hostname(), secondHost)
        XCTAssertEqual(try checkAddressAndProxy(), secondAddress)
        #else
        throw XCTSkip("Server pairing tests require a Debug iOS simulator build.")
        #endif
    }
}
