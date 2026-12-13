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
        struct Descriptor: Decodable { let PeerID: String }
        let firstID = try JSONDecoder().decode(Descriptor.self, from: Data(first.utf8)).PeerID
        let secondID = try JSONDecoder().decode(Descriptor.self, from: Data(second.utf8)).PeerID
        XCTAssertNotEqual(firstID, secondID)

        let app = XCUIApplication()
        app.launchEnvironment["QCAT_SIMULATOR_PEER"] = nil
        app.launch()
        let create = app.buttons["identity.create"]
        guard create.waitForExistence(timeout: 8) else {
            if app.buttons["identity.peerID"].exists || app.buttons["tunnel.connect"].exists {
                throw XCTSkip("Use a fresh simulator for server pairing.")
            }
            XCTFail("Expected the identity setup screen.")
            return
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
            XCTAssertTrue(app.buttons["server.include.\(id)"].isSelected)
            XCTAssertTrue(app.buttons["tunnel.connect"].waitForExistence(timeout: 5))
        }

        func reveal(_ element: XCUIElement, towardTop: Bool = false) {
            for _ in 0..<3 {
                if element.waitForExistence(timeout: 1), element.isHittable { return }
                if towardTop { app.swipeDown() } else { app.swipeUp() }
            }
            XCTAssertTrue(element.isHittable, "Could not reveal \(element)")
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

        func select(_ id: String, expectedAddress: String) throws {
            let button = app.buttons["server.select.\(id)"]
            reveal(button, towardTop: true)
            button.tap()
            XCTAssertTrue(button.wait(for: \.isSelected, toEqual: true, timeout: 4))
            XCTAssertEqual(try checkAddressAndProxy(), expectedAddress)
        }

        pair(first, id: firstID)
        let firstHost = try hostname()
        reveal(app.switches["tunnel.onDemand"].firstMatch, towardTop: true)
        let onDemand = switchControl("tunnel.onDemand")
        XCTAssertEqual(onDemand.value as? String, "0")
        onDemand.tap()
        let consent = app.alerts["Enable VPN On Demand?"]
        XCTAssertTrue(consent.waitForExistence(timeout: 5))
        XCTAssertTrue(consent.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", firstHost)).firstMatch.exists)
        consent.buttons["Cancel"].tap()
        XCTAssertTrue(consent.waitForNonExistence(timeout: 3))
        let off = NSPredicate(format: "value == '0'")
        let restored = XCTNSPredicateExpectation(predicate: off, object: onDemand)
        XCTAssertEqual(XCTWaiter.wait(for: [restored], timeout: 3), .completed)
        let firstAddress = try checkAddressAndProxy()
        let address = app.buttons["server.address"]
        address.tap()
        XCTAssertTrue(address.wait(for: \.label, toEqual: "Copied", timeout: 3))
        pair(second, id: secondID)
        XCTAssertTrue(app.buttons["server.include.\(firstID)"].isSelected)
        XCTAssertFalse(app.buttons["server.select.\(firstID)"].isSelected)
        let secondHost = try hostname()
        XCTAssertNotEqual(secondHost, firstHost)
        let secondAddress = try checkAddressAndProxy()
        XCTAssertNotEqual(firstAddress, secondAddress)
        try select(firstID, expectedAddress: firstAddress)
        try select(secondID, expectedAddress: secondAddress)
        let pairing = app.buttons["Pairing details"]
        reveal(pairing)
        pairing.tap()
        let serverID = app.buttons["server.peerID"]
        reveal(serverID)
        XCTAssertEqual(serverID.value as? String, secondID)
        let firstCheck = app.buttons["server.include.\(firstID)"]
        let secondCheck = app.buttons["server.include.\(secondID)"]
        reveal(firstCheck, towardTop: true)
        XCTAssertTrue(firstCheck.isSelected)
        XCTAssertTrue(secondCheck.isSelected)
        firstCheck.tap()
        XCTAssertFalse(firstCheck.isSelected)
        XCTAssertTrue(secondCheck.isSelected)
        secondCheck.tap()
        XCTAssertFalse(app.buttons["tunnel.connect"].isEnabled)
        XCTAssertFalse(onDemand.isEnabled)
        firstCheck.tap()
        XCTAssertTrue(onDemand.isEnabled)
        XCTAssertTrue(app.buttons["tunnel.connect"].isEnabled)
        app.terminate()
        app.launchEnvironment["QCAT_SIMULATOR_PEER"] = nil
        app.launch()
        XCTAssertTrue(firstCheck.waitForExistence(timeout: 10))
        XCTAssertTrue(firstCheck.isSelected)
        XCTAssertFalse(secondCheck.isSelected)
        XCTAssertTrue(app.buttons["server.select.\(secondID)"].isSelected)
        XCTAssertEqual(try hostname(), secondHost)
        XCTAssertEqual(try checkAddressAndProxy(), secondAddress)
        reveal(secondCheck, towardTop: true)
        secondCheck.tap()
        XCTAssertTrue(app.buttons["tunnel.connect"].label.contains("2"))
        #else
        throw XCTSkip("Server pairing tests require a Debug iOS simulator build.")
        #endif
    }
}
