import Foundation

extension OnDemandTests {
    static func checkConnectionReports() throws {
        let decoder = JSONDecoder()
        let legacy = Data(#"{"path":"Idle","usingEnclave":true,"lastRenewal":123}"#.utf8)
        var report = try decoder.decode(ConnectionReport.self, from: legacy)
        precondition(report.available && report.transport == nil)

        let bridge = Data("""
            {"state":"Idle","transport":{"path":"direct","active":false,
             "publicKey":"nodekey:example","currentAddress":"192.0.2.2:1234","relay":"sea",
             "localAddresses":["192.0.2.1:5678"],"localRelay":"ord",
             "rxBytes":9007199254740993,"txBytes":1234,"lastWrite":1700000000.25,
             "inMagicSock":true,"inEngine":true}}
            """.utf8)
        let snapshot = try decoder.decode(SessionStatus.self, from: bridge)
        report.transport = snapshot.transport
        let encoder = JSONEncoder()
        let message = try encoder.encode(["a": report])
        let restored = try decoder.decode([String: ConnectionReport].self, from: message)["a"]!
        let status = restored.transport!
        precondition(restored.path == snapshot.state && restored.available)
        precondition(status.path == "direct" && !status.active && status.relay == "sea")
        precondition(status.rxBytes == 9007199254740993 && status.txBytes == 1234)
        precondition(status.lastWrite == 1700000000.25 && status.lastHandshake == nil)
        precondition(restored.lastRenewal == Date(timeIntervalSinceReferenceDate: 123))

        // The debug USB report should contain exactly the original health fields.
        report.participating = true
        let exported = try JSONSerialization.jsonObject(with: encoder.encode(report.usbReport)) as! NSDictionary
        let original = try JSONSerialization.jsonObject(with: legacy) as! NSDictionary
        precondition(exported == original)
        print("Verified status compatibility, idle paths, counters and USB report privacy.")
    }
}
