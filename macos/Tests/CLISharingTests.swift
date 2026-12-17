import Foundation
import Security

extension OnDemandTests {
    // Inspect the query and synthetic results without touching the Keychain.
    static func checkCLISharing(local: String, other: String) throws {
        let group = "test.shared"
        let query = try CLISharing.query(for: local, group: group)
        precondition(query[kSecAttrAccessGroup as String] as? String == group)
        precondition(query[kSecAttrService as String] as? String == "dev.quantumcat.cli-access-v1")
        precondition(query[kSecAttrAccount as String] as? String == local)
        precondition(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
        precondition(query[kSecAttrSynchronizable as String] as? Bool == false)
        precondition((try? CLISharing.query(for: local, group: "")) == nil)
        precondition((try? CLISharing.query(for: "", group: group)) == nil)

        let grant = Data(local.utf8)
        precondition((try? CLISharing.granted(for: local, status: errSecSuccess, value: grant)) == true)
        precondition((try? CLISharing.granted(for: other, status: errSecSuccess, value: grant)) == false)
        precondition((try? CLISharing.granted(for: local, status: errSecSuccess, value: nil)) == false)
        precondition((try? CLISharing.granted(for: local, status: errSecItemNotFound, value: grant)) == false)
        precondition((try? CLISharing.granted(for: local, status: errSecInteractionNotAllowed, value: grant)) == nil)
        try checkCLIConfiguration()
        try checkCLIAccessChanges()
        print("Passed command-line access, CLI defaults, grant ordering and rollback checks.")
    }

    private static func checkCLIConfiguration() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("cli.json")
        func read() throws -> Bool { try CLISharing.Configuration.read(in: directory) }
        precondition((try? read()) == false)
        precondition(!FileManager.default.fileExists(atPath: url.path))
        for bad in ["", "{}", #"{"UseApp":"true"}"#, #"{"UseApp":1}"#, String(repeating: " ", count: 4097)] {
            try Data(bad.utf8).write(to: url)
            precondition((try? read()) == nil)
        }
        for useApp in [true, false] {
            try CLISharing.Configuration(useApp: useApp).save(in: directory)
            let config = try JSONDecoder().decode([String: Bool].self, from: Data(contentsOf: url))
            precondition(config == ["UseApp": useApp])
            precondition((try? read()) == useApp)
        }
        try FileManager.default.removeItem(at: url)
        try FileManager.default.createSymbolicLink(at: url, withDestinationURL: directory.appendingPathComponent("missing"))
        precondition((try? read()) == nil)
    }

    private static func checkCLIAccessChanges() throws {
        // Simulate failures without touching the user's Keychain or App Group.
        enum Step: Equatable { case read, grant(Bool), save(Bool) }
        func check(_ enabled: Bool, existing: Bool = false, failures: [Step] = [],
                   expected: [Step], errorText: String? = nil) throws {
            var steps: [Step] = []
            func record(_ step: Step) throws {
                steps.append(step)
                if failures.contains(step) { throw QCatError("Synthetic failure") }
            }
            do {
                try CLISharing.changeAccess(enabled, isGranted: { try record(.read); return existing },
                                            grant: { try record(.grant($0)) }, save: { try record(.save($0)) })
                precondition(failures.isEmpty)
            } catch {
                if failures.isEmpty { throw error }
                if let errorText { precondition(error.localizedDescription.contains(errorText)) }
            }
            precondition(steps == expected)
        }
        try check(true, expected: [.read, .grant(true), .save(true)])
        try check(true, failures: [.read], expected: [.read])
        try check(true, failures: [.grant(true)], expected: [.read, .grant(true)])
        try check(true, failures: [.save(true)], expected: [.read, .grant(true), .save(true), .grant(false)])
        try check(true, failures: [.save(true), .grant(false)],
                  expected: [.read, .grant(true), .save(true), .grant(false)], errorText: "Turn off")
        try check(true, existing: true, failures: [.save(true)], expected: [.read, .save(true)])
        try check(false, expected: [.grant(false), .save(false)])
        try check(false, failures: [.grant(false)], expected: [.grant(false)])
        try check(false, failures: [.save(false)], expected: [.grant(false), .save(false)], errorText: "Access is off")
    }
}
