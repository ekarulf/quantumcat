import Foundation
import Security

// Consent belongs to this specific identity. Keep the grant separate from
// the key itself in the access group restricted to the signed app and VPN.
enum CLISharing {
    // The CLI can ask the signed helper for this preference without
    // opening the Keychain. The preference never grants access by itself.
    struct Configuration: Codable {
        let useApp: Bool
        private enum CodingKeys: String, CodingKey { case useApp = "UseApp" }

        static func read(in directory: URL) throws -> Bool {
            let url = directory.appendingPathComponent("cli.json")
            do {
                let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
                guard attributes[.type] as? FileAttributeType == .typeRegular,
                      let size = attributes[.size] as? Int, (1...4096).contains(size) else {
                    throw QCatError("Invalid command-line configuration.")
                }
                return try JSONDecoder().decode(Self.self, from: Data(contentsOf: url)).useApp
            } catch CocoaError.fileReadNoSuchFile, CocoaError.fileNoSuchFile {
                return false
            } catch {
                throw QCatError("Couldn’t read cli.json. In QuantumCat under This Mac, choose which peers and keys qcat uses by default.")
            }
        }

        func save(in directory: URL) throws {
            let url = directory.appendingPathComponent("cli.json")
            try JSONEncoder().encode(self).write(to: url, options: .atomic)
        }
    }

    static func usesAppByDefault() throws -> Bool {
        try Configuration.read(in: Pairing.directory())
    }

    private static let writer = NSLock()

    static func setDefault(_ useApp: Bool, for peerID: String) throws {
        try writer.withLock {
            if useApp {
                guard try isEnabled(for: peerID) else {
                    throw QCatError("Allow qcat CLI access first.")
                }
            }
            try Configuration(useApp: useApp).save(in: Pairing.directory())
        }
    }

    static func query(for peerID: String, group: String) throws -> [String: Any] {
        guard !group.isEmpty else { throw QCatError("The shared Keychain access group is missing.") }
        guard peerID.wholeMatch(of: #/qpeer:[A-Z2-7]{52}/#) != nil else { throw QCatError("Invalid Mac ID.") }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "dev.quantumcat.cli-access-v1",
            kSecAttrAccount as String: peerID,
            kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false
        ]
    }

    private static var group: String {
        Bundle.main.object(forInfoDictionaryKey: "QCatKeychainGroup") as? String ?? ""
    }

    static func granted(for peerID: String, status: OSStatus, value: Any?) throws -> Bool {
        if status == errSecItemNotFound { return false }
        guard status == errSecSuccess else { throw QCatError("Couldn’t read command-line access from the Keychain (\(status)).") }
        return value as? Data == Data(peerID.utf8)
    }

    static func isEnabled(for peerID: String) throws -> Bool {
        #if QCAT_BRIDGE_TEST && DEBUG
        // Host integration tests must never query the user's Keychain.
        let url = try Pairing.directory().appendingPathComponent("cli-access-v1")
        do { return try Data(contentsOf: url) == Data(peerID.utf8) }
        catch CocoaError.fileReadNoSuchFile { return false }
        #else
        var request = try query(for: peerID, group: group)
        request[kSecReturnData as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &value)
        return try granted(for: peerID, status: status, value: value)
        #endif
    }

    static func setEnabled(_ enabled: Bool, for peerID: String) throws {
        try writer.withLock {
            try changeAccess(enabled, isGranted: { try isEnabled(for: peerID) },
                             grant: { try setGrant($0, for: peerID) },
                             save: { try Configuration(useApp: $0).save(in: Pairing.directory()) })
        }
    }

    // Publish the new default last. Revocation must work even when the
    // current grant or the configuration file cannot be read.
    static func changeAccess(_ enabled: Bool, isGranted: () throws -> Bool,
                             grant: (Bool) throws -> Void, save: (Bool) throws -> Void) throws {
        if !enabled {
            try grant(false)
            do { try save(false) }
            catch { throw QCatError("Access is off. Couldn’t reset the default. Choose “Use the CLI’s Own Peers and Keys” under This Mac to retry.") }
            return
        }
        let existing = try isGranted()
        if !existing { try grant(true) }
        do { try save(true) }
        catch {
            if !existing {
                do { try grant(false) }
                catch { throw QCatError("Couldn’t save the qcat default or revoke access. Turn off qcat CLI access to retry.") }
            }
            throw QCatError("Couldn’t save the qcat default. \(error.localizedDescription)")
        }
    }

    private static func setGrant(_ enabled: Bool, for peerID: String) throws {
        #if QCAT_BRIDGE_TEST && DEBUG
        let url = try Pairing.directory().appendingPathComponent("cli-access-v1")
        if enabled {
            try Data(peerID.utf8).write(to: url, options: .atomic)
        } else {
            do { try FileManager.default.removeItem(at: url) }
            catch CocoaError.fileNoSuchFile {}
        }
        #else
        let request = try query(for: peerID, group: group)
        var status: OSStatus
        if enabled {
            let grant: [String: Any] = [
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                kSecValueData as String: Data(peerID.utf8)
            ]
            let item = request.merging(grant) { _, new in new }
            status = SecItemAdd(item as CFDictionary, nil)
            if status == errSecDuplicateItem {
                status = SecItemUpdate(request as CFDictionary, grant as CFDictionary)
            }
        } else {
            status = SecItemDelete(request as CFDictionary)
            if status == errSecItemNotFound { return }
        }
        guard status == errSecSuccess else { throw QCatError("Couldn’t save command-line access in the Keychain (\(status)).") }
        #endif
    }
}
