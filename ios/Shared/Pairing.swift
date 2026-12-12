import CryptoKit
import Foundation

struct Peer: Decodable, Identifiable {
    let name: String
    let peerID: String
    let address: String
    let descriptor: Data
    var id: String { peerID }
}

struct QCatError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
    init(_ message: String) { self.message = message }
}

private struct BridgeFailure: Decodable, LocalizedError {
    let error: String
    var errorDescription: String? { error }
}

// Only an explicit descriptor rejection can authorize local recovery.
// File access, App Group and bridge communication errors stay retryable.
struct RejectedServerPin: LocalizedError {
    fileprivate let digest: SHA256.Digest
    fileprivate let reason: String
    var errorDescription: String? { reason }
}

// Consume the buffer exactly once. The Go bridge returns only public metadata.
func decodeQCat<T: Decodable>(_ response: UnsafeMutablePointer<CChar>?) throws -> T {
    guard let response else { throw QCatError("Missing response from qcat.") }
    defer { qc_free(response) }
    let data = Data(bytes: response, count: strlen(response))
    let decoder = JSONDecoder()
    if let failure = try? decoder.decode(BridgeFailure.self, from: data) {
        throw failure
    }
    return try decoder.decode(T.self, from: data)
}

enum Pairing {
    private static let limit = 128 * 1024

    static func directory() throws -> URL {
        #if os(macOS) && QCAT_BRIDGE_TEST && DEBUG
        return BridgeSmoke.directory
        #else
        guard let group = Bundle.main.object(forInfoDictionaryKey: "QCatAppGroup") as? String,
              let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { throw QCatError("QuantumCat cannot open the shared App Group. Check signing for both targets.") }
        return root
        #endif
    }

    static func serverURL() throws -> URL {
        try directory().appendingPathComponent("server.qpeer")
    }

    static func descriptor(for identity: DeviceIdentity) throws -> Peer {
        try identity.publicKey.withUnsafeBytes { bytes in
            try decodeQCat(qc_local(bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count)))
        }
    }

    static func parseServer(_ data: Data) throws -> Peer {
        guard data.count <= limit else { throw BridgeFailure(error: "The server descriptor exceeds 128 KiB.") }
        return try data.withUnsafeBytes { bytes in
            try decodeQCat(qc_server(bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count)))
        }
    }

    static func loadServer() throws -> Peer? {
        let url = try serverURL()
        let file: FileHandle
        do {
            let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
            guard attributes[.type] as? FileAttributeType == .typeRegular else {
                throw QCatError("The server pairing is not a regular file.")
            }
            file = try FileHandle(forReadingFrom: url)
        } catch CocoaError.fileReadNoSuchFile, CocoaError.fileNoSuchFile {
            return nil
        }
        defer { try? file.close() }
        // Hash the entire file, even if only its first 128 KiB fit in memory.
        var hash = SHA256()
        var data = Data()
        while let chunk = try file.read(upToCount: 32 * 1024), !chunk.isEmpty {
            hash.update(data: chunk)
            if data.count <= limit { data.append(chunk.prefix(limit + 1 - data.count)) }
        }
        do {
            return try parseServer(data)
        } catch let failure as BridgeFailure {
            throw RejectedServerPin(digest: hash.finalize(), reason: failure.error)
        }
    }

    static func discardRejectedServer(_ expected: RejectedServerPin) throws {
        // The app is the only writer. Revalidate after the confirmation dialog.
        do {
            _ = try loadServer()
        } catch let current as RejectedServerPin {
            if current.digest == expected.digest {
                try removeServer()
                return
            }
        }
        throw QCatError("The saved pairing changed. Try again to reload it.")
    }

    static func saveServer(_ server: Peer) throws {
        // The user must remove an earlier pairing before accepting a new one.
        let dest = try serverURL()
        let temp = dest.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: temp) }
        try server.descriptor.write(to: temp, options: [.withoutOverwriting, .completeFileProtectionUntilFirstUserAuthentication])
        try FileManager.default.moveItem(at: temp, to: dest)
    }

    static func removeServer() throws {
        try FileManager.default.removeItem(at: serverURL())
    }
}
