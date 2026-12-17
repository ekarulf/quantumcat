import CryptoKit
import Foundation
import Security

enum KeyMode: String {
    case enclave, testFile
}

private enum IdentityError: LocalizedError {
    case missingGroup, invalidReference, alreadyEnrolled, unavailable, testDisabled
    case handshakeInProgress, missingKEM, invalidCiphertext
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .missingGroup: return "The shared Keychain access group is missing."
        case .invalidReference: return "The saved identity is unreadable."
        case .alreadyEnrolled: return "This device already has a QuantumCat identity."
        case .unavailable: return "The Secure Enclave is unavailable on this device."
        case .testDisabled: return "File-based identities require a debug build."
        case .handshakeInProgress: return "An ML-KEM exchange is already in progress."
        case .missingKEM: return "There is no active ML-KEM exchange."
        case .invalidCiphertext: return "Invalid ML-KEM-1024 ciphertext length."
        case .keychain(let status): return "QuantumCat could not access the shared Keychain (\(status))."
        }
    }
}

// Each tunnel session owns an instance. The signing key is immutable, and the
// lock serializes handshake operations with cancellation from the Go client.
final class DeviceIdentity: @unchecked Sendable {
    let mode: KeyMode
    let publicKey: Data
    private let referenceDigest: SHA256.Digest
    private let signature: (Data, Data) throws -> Data
    private let lock = NSLock()
    private var unwrap: ((Data) throws -> SymmetricKey)?

    private init(enclave key: SecureEnclave.MLDSA87.PrivateKey, reference: Data) {
        mode = .enclave
        referenceDigest = SHA256.hash(data: reference)
        publicKey = key.publicKey.rawRepresentation
        signature = { try key.signature(for: $0, context: $1) }
    }

    private static func keychainQuery() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "QCatKeychainGroup") as? String,
              !group.isEmpty else { throw IdentityError.missingGroup }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "dev.quantumcat.identity",
            kSecAttrAccount as String: "ml-dsa-87",
            kSecAttrAccessGroup as String: group,
            // macOS must use the data protection Keychain to share access
            // by entitlement between the app and its packet extension.
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false
        ]
    }

    static func load(in directory: URL) throws -> DeviceIdentity? {
        guard var stored = try savedIdentity(in: directory) else { return nil }
        defer { stored.data.resetBytes(in: stored.data.indices) }
        switch stored.mode {
        case .enclave:
            return try DeviceIdentity(enclave: .init(dataRepresentation: stored.data), reference: stored.data)
        case .testFile:
            #if DEBUG && (!os(macOS) || QCAT_BRIDGE_TEST)
            return try DeviceIdentity(testKey: .init(integrityCheckedRepresentation: stored.data), reference: stored.data)
            #else
            throw IdentityError.testDisabled
            #endif
        }
    }

    #if os(macOS)
    // A long-lived CLI helper must notice deletion or rotation even when
    // the old grant survives. Avoid reopening an Enclave key on every poll.
    func isCurrent(in directory: URL) throws -> Bool {
        guard var stored = try Self.savedIdentity(in: directory) else { return false }
        defer { stored.data.resetBytes(in: stored.data.indices) }
        return mode == stored.mode && SHA256.hash(data: stored.data) == referenceDigest
    }
    #endif

    private static func savedIdentity(in directory: URL) throws -> (mode: KeyMode, data: Data)? {
        #if os(macOS) && QCAT_BRIDGE_TEST && DEBUG
        // The host integration test must never query the user's Keychain.
        if BridgeSmoke.keyMode == .testFile { return try loadTestKey(in: directory) }
        do {
            return (.enclave, try Data(contentsOf: directory.appendingPathComponent("enclave.ref")))
        } catch CocoaError.fileReadNoSuchFile, CocoaError.fileNoSuchFile {
            return nil
        }
        #else
        var query = try keychainQuery()
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            #if DEBUG && !os(macOS)
            return try loadTestKey(in: directory)
            #else
            return nil
            #endif
        }
        // A locked Keychain, entitlement error, or corrupt key must never
        // trigger identity generation or a switch to a software key.
        guard status == errSecSuccess else { throw IdentityError.keychain(status) }
        guard let reference = result as? Data else { throw IdentityError.invalidReference }
        return (.enclave, reference)
        #endif
    }

    static func create(in directory: URL, mode: KeyMode) throws -> DeviceIdentity {
        guard try load(in: directory) == nil else { throw IdentityError.alreadyEnrolled }
        switch mode {
        case .enclave:
            #if os(macOS) && QCAT_BRIDGE_TEST && DEBUG
            guard SecureEnclave.isAvailable else { throw IdentityError.unavailable }
            let key = try SecureEnclave.MLDSA87.PrivateKey()
            // Only an opaque reference lives in the test's private temporary
            // directory. The actual tunnel callbacks create fresh KEM keys.
            let reference = key.dataRepresentation
            try reference.write(to: directory.appendingPathComponent("enclave.ref"), options: .withoutOverwriting)
            return DeviceIdentity(enclave: key, reference: reference)
            #else
            guard SecureEnclave.isAvailable else { throw IdentityError.unavailable }
            // Probe both algorithms before persisting an identity for pairing.
            _ = try SecureEnclave.MLKEM1024.PrivateKey.generate()
            let key = try SecureEnclave.MLDSA87.PrivateKey()
            var item = try keychainQuery()
            // Allow renewal while locked after the first unlock since boot.
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let reference = key.dataRepresentation
            item[kSecValueData as String] = reference
            let status = SecItemAdd(item as CFDictionary, nil)
            guard status == errSecSuccess else { throw IdentityError.keychain(status) }
            return DeviceIdentity(enclave: key, reference: reference)
            #endif
        case .testFile:
            #if DEBUG && (!os(macOS) || QCAT_BRIDGE_TEST)
            return try createTestKey(in: directory)
            #else
            throw IdentityError.testDisabled
            #endif
        }
    }

    func sign(context: Data, message: Data) throws -> Data {
        try lock.withLock { try signature(message, context) }
    }

    func newKEM() throws -> Data {
        try lock.withLock {
            guard unwrap == nil else { throw IdentityError.handshakeInProgress }
            switch mode {
            case .enclave:
                let key = try SecureEnclave.MLKEM1024.PrivateKey.generate()
                unwrap = { try key.decapsulate($0) }
                return key.publicKey.rawRepresentation
            case .testFile:
                #if DEBUG && (!os(macOS) || QCAT_BRIDGE_TEST)
                let key = try MLKEM1024.PrivateKey.generate()
                unwrap = { try key.decapsulate($0) }
                return key.publicKey.rawRepresentation
                #else
                throw IdentityError.testDisabled
                #endif
            }
        }
    }

    func decapsulate(_ ciphertext: Data) throws -> Data {
        try lock.withLock {
            guard let decapsulate = unwrap else { throw IdentityError.missingKEM }
            unwrap = nil // Consume once, including malformed input and errors.
            guard ciphertext.count == 1568 else { throw IdentityError.invalidCiphertext }
            let secret = try decapsulate(ciphertext)
            return secret.withUnsafeBytes { Data($0) }
        }
    }

    func destroyKEM() {
        lock.withLock { unwrap = nil }
    }

    #if DEBUG && (!os(macOS) || QCAT_BRIDGE_TEST)
    private init(testKey key: MLDSA87.PrivateKey, reference: Data) {
        mode = .testFile
        referenceDigest = SHA256.hash(data: reference)
        publicKey = key.publicKey.rawRepresentation
        signature = { try key.signature(for: $0, context: $1) }
    }

    private static func testKeyURL(in directory: URL) -> URL {
        directory.appendingPathComponent("DebugIdentity", isDirectory: true)
            .appendingPathComponent("ml-dsa-87.key")
    }

    private static func loadTestKey(in directory: URL) throws -> (mode: KeyMode, data: Data)? {
        do {
            return (.testFile, try Data(contentsOf: testKeyURL(in: directory)))
        } catch CocoaError.fileReadNoSuchFile, CocoaError.fileNoSuchFile {
            return nil
        }
    }

    private static func createTestKey(in directory: URL) throws -> DeviceIdentity {
        let destination = testKeyURL(in: directory)
        var folder = destination.deletingLastPathComponent()
        let files = FileManager.default
        try files.createDirectory(at: folder, withIntermediateDirectories: true,
                                  attributes: [.posixPermissions: 0o700])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)

        let key = try MLDSA87.PrivateKey()
        var bytes = key.integrityCheckedRepresentation
        defer { bytes.resetBytes(in: bytes.indices) }
        var temporary = folder.appendingPathComponent(UUID().uuidString)
        defer { try? files.removeItem(at: temporary) }
        try bytes.write(to: temporary, options: [.withoutOverwriting,
                                                  .completeFileProtectionUntilFirstUserAuthentication])
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: temporary.path)
        try temporary.setResourceValues(values)
        try files.moveItem(at: temporary, to: destination)
        return DeviceIdentity(testKey: key, reference: bytes)
    }
    #endif
}
