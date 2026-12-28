import XCTest

final class IdentityTests: XCTestCase {
    @MainActor
    func testDebugIdentitySurvivesRelaunch() throws {
        #if DEBUG && targetEnvironment(simulator)
        let app = XCUIApplication()
        app.launch()
        let create = app.buttons["identity.create"]
        let peer = app.buttons["identity.peerID"]
        guard create.waitForExistence(timeout: 8) else {
            if peer.exists || app.buttons["tunnel.connectAll"].exists {
                throw XCTSkip("This simulator already has a QuantumCat identity. Use a fresh simulator.")
            }
            XCTFail("Expected the identity setup screen.")
            return
        }

        XCTAssertEqual(create.label, "Create Secure Enclave identity")
        let privacy = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "Relays help set up")).firstMatch
        XCTAssertTrue(privacy.exists)
        XCTAssertLessThan(privacy.frame.minY, create.frame.minY)
        app.buttons["Third-Party Notices"].tap()
        let licenses = app.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Licenses and third-party notices")).firstMatch
        XCTAssertTrue(licenses.waitForExistence(timeout: 8))
        app.buttons["Done"].tap()
        XCTAssertTrue(licenses.waitForNonExistence(timeout: 5))
        let toggle = app.switches["identity.testFile"].firstMatch
        XCTAssertTrue(toggle.exists)
        // A SwiftUI List may expose the toggle row and its inner switch.
        let control = toggle.switches.firstMatch
        (control.exists ? control : toggle).tap()
        guard create.wait(for: \.label, toEqual: "Create test identity", timeout: 3) else {
            XCTFail("The test key file must be explicitly selected before creating an identity.")
            return
        }
        create.tap()

        XCTAssertTrue(peer.waitForExistence(timeout: 10))
        let firstID = try XCTUnwrap(peer.value as? String)
        XCTAssertNotNil(firstID.range(of: #"^qpeer:[A-Z2-7]{52}$"#, options: .regularExpression))

        app.terminate()
        app.launch()
        XCTAssertTrue(peer.waitForExistence(timeout: 10))
        XCTAssertEqual(peer.value as? String, firstID)
        XCTAssertFalse(create.exists)
        #else
        throw XCTSkip("File-backed identity tests require a Debug iOS simulator build.")
        #endif
    }
}
