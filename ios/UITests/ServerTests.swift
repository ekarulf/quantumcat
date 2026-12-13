import XCTest

// Opt in on a fresh simulator with two public .qpeer JSON descriptors.
// The app still requires explicit verification for each server. This test
// never starts a VPN or connects to a service.
final class ServerTests: XCTestCase {
    @MainActor
    func testTwoServerBookmarksAndKeyboard() throws {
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
        func tapSwitch(_ identifier: String) {
            let row = app.switches[identifier].firstMatch
            XCTAssertTrue(row.waitForExistence(timeout: 8), "Missing \(identifier)")
            let control = row.switches.firstMatch
            (control.exists ? control : row).tap()
        }

        tapSwitch("identity.testFile")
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
            tapSwitch("server.verified")
            XCTAssertTrue(pair.wait(for: \.isEnabled, toEqual: true, timeout: 3))
            pair.tap()
            let selected = app.buttons["server.select.\(id)"]
            XCTAssertTrue(selected.waitForExistence(timeout: 8))
            XCTAssertTrue(selected.isSelected)
            XCTAssertTrue(app.buttons["server.include.\(id)"].isSelected)
            XCTAssertTrue(app.buttons["tunnel.connect"].waitForExistence(timeout: 5))
        }

        // The server list is above the service shortcut. Only scroll before
        // opening the keyboard or after explicitly dismissing it.
        func reveal(_ element: XCUIElement, towardTop: Bool = false) {
            for _ in 0..<3 {
                if element.waitForExistence(timeout: 1), element.isHittable { return }
                if towardTop { app.swipeDown() } else { app.swipeUp() }
            }
            XCTAssertTrue(element.isHittable, "Could not reveal \(element)")
        }

        let port = app.textFields["service.port"]
        let picker = app.segmentedControls["service.kind"]
        func expectPort(_ value: String) {
            let match = XCTNSPredicateExpectation(predicate: NSPredicate(format: "value == %@", value),
                                                  object: port)
            XCTAssertEqual(XCTWaiter.wait(for: [match], timeout: 4), .completed,
                           "Expected port \(value), found \(String(describing: port.value)).")
        }

        func setCustomPort(_ value: String) {
            reveal(port)
            XCTAssertTrue(picker.buttons["SSH"].isSelected)
            expectPort("22")
            picker.buttons["TCP"].tap()
            port.tap()
            let done = app.buttons.matching(identifier: "service.done")
            XCTAssertTrue(done.firstMatch.waitForExistence(timeout: 5),
                          "Enable the simulator software keyboard to check its toolbar.")
            XCTAssertEqual(done.count, 1)
            port.typeText(value)
            expectPort(value)
            // A valid port adds a copy row. It must not add a toolbar button.
            XCTAssertEqual(done.count, 1)
            done.firstMatch.tap()
            XCTAssertTrue(done.firstMatch.waitForNonExistence(timeout: 4))
        }

        func select(_ id: String, expectedPort: String) {
            let button = app.buttons["server.select.\(id)"]
            reveal(button, towardTop: true)
            button.tap()
            XCTAssertTrue(button.wait(for: \.isSelected, toEqual: true, timeout: 4))
            reveal(port)
            expectPort(expectedPort)
            XCTAssertTrue(picker.buttons["TCP"].isSelected)
        }

        pair(first, id: firstID)
        setCustomPort("32101")
        pair(second, id: secondID)
        XCTAssertTrue(app.buttons["server.include.\(firstID)"].isSelected)
        XCTAssertFalse(app.buttons["server.select.\(firstID)"].isSelected)
        setCustomPort("32102")
        select(firstID, expectedPort: "32101")
        select(secondID, expectedPort: "32102")
        let firstCheck = app.buttons["server.include.\(firstID)"]
        let secondCheck = app.buttons["server.include.\(secondID)"]
        reveal(firstCheck, towardTop: true)
        firstCheck.tap()
        XCTAssertFalse(firstCheck.isSelected)
        XCTAssertTrue(secondCheck.isSelected)
        secondCheck.tap()
        XCTAssertFalse(app.buttons["tunnel.connect"].isEnabled)
        firstCheck.tap()
        XCTAssertTrue(app.buttons["tunnel.connect"].isEnabled)
        app.terminate()
        app.launchEnvironment["QCAT_SIMULATOR_PEER"] = nil
        app.launch()
        XCTAssertTrue(firstCheck.waitForExistence(timeout: 10))
        XCTAssertTrue(firstCheck.isSelected)
        XCTAssertFalse(secondCheck.isSelected)
        XCTAssertTrue(app.buttons["server.select.\(secondID)"].isSelected)
        expectPort("32102")
        secondCheck.tap()
        XCTAssertTrue(app.buttons["tunnel.connect"].label.contains("2"))
        #else
        throw XCTSkip("Server pairing tests require a Debug iOS simulator build.")
        #endif
    }
}
