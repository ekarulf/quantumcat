import CryptoKit
import Foundation

struct Peer: Decodable, Identifiable {
    let name: String
    let peerID: String
    let address: String
    let descriptor: Data

    // Local DNS naming is independent of the public descriptor.
    var needsHostnameSuffix = false
    private enum CodingKeys: String, CodingKey { case name, peerID, address, descriptor }

    var id: String { peerID }
    var displayName: String { "\(name) · \(peerID.suffix(8))" }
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
    let url: URL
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
    // Only the app writes pins. Serialize the collision check with publication.
    private static let writer = NSLock()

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

    private static func filename(for peerID: String) -> String {
        // Profile metadata is untrusted. Never treat it as a path component.
        let hash = SHA256.hash(data: Data(peerID.utf8))
        return "server-" + hash.map { String(format: "%02x", $0) }.joined() + ".qpeer"
    }

    static func serverURL(for peerID: String) throws -> URL {
        // Keep the legacy path stable for a running extension and old profiles.
        do {
            if try loadServer()?.peerID == peerID { return try serverURL() }
        } catch is RejectedServerPin {
            // A damaged legacy pin cannot claim another server's path.
        }
        return try directory().appendingPathComponent(filename(for: peerID))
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
        try loadPin(at: serverURL())
    }

    static func loadPin(at url: URL) throws -> Peer? {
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
            let peer = try parseServer(data)
            guard url.lastPathComponent == "server.qpeer" || url.lastPathComponent == filename(for: peer.peerID) else {
                throw BridgeFailure(error: "The server identity does not match its saved pairing.")
            }
            // Preserve the exact bytes shown for removal, including any legacy formatting.
            return Peer(name: peer.name, peerID: peer.peerID, address: peer.address, descriptor: data)
        } catch let failure as BridgeFailure {
            throw RejectedServerPin(url: url, digest: hash.finalize(), reason: failure.error)
        }
    }

    private static func checkUnique(_ peers: [Peer]) throws {
        var ids = Set<String>()
        var addresses = Set<String>()
        for peer in peers {
            guard ids.insert(peer.peerID).inserted else {
                throw QCatError("This server identity is already paired.")
            }
            guard addresses.insert(peer.address).inserted else {
                throw QCatError("Another server already uses this tunnel address.")
            }
        }
    }

    static func loadServers() throws -> [Peer] {
        try loadServerPins().map(\.peer)
    }

    // Keep the actual verified path, including a legacy server.qpeer.
    static func loadServerPins() throws -> [(peer: Peer, url: URL)] {
        let root = try directory()
        var pins: [(peer: Peer, url: URL)] = []
        let legacy = try serverURL()
        if let peer = try loadPin(at: legacy) { pins.append((peer, legacy)) }
        for name in try FileManager.default.contentsOfDirectory(atPath: root.path).sorted() {
            guard name.wholeMatch(of: #/server-[0-9a-f]{64}\.qpeer/#) != nil else { continue }
            let url = root.appendingPathComponent(name)
            if let peer = try loadPin(at: url) { pins.append((peer, url)) }
        }
        try checkUnique(pins.map(\.peer))
        return pins.sorted { ($0.peer.name, $0.peer.peerID) < ($1.peer.name, $1.peer.peerID) }
    }

    static func discardRejectedServer(_ expected: RejectedServerPin) throws {
        try writer.withLock {
            do {
                _ = try loadPin(at: expected.url)
            } catch let current as RejectedServerPin {
                if current.digest == expected.digest {
                    try FileManager.default.removeItem(at: expected.url)
                    return
                }
            }
            throw QCatError("The saved pairing changed. Try again to reload it.")
        }
    }

    static func saveServer(_ server: Peer) throws {
        let peer = try parseServer(server.descriptor)
        guard peer.peerID == server.peerID, peer.address == server.address, peer.name == server.name else {
            throw QCatError("Server details do not match the descriptor.")
        }
        try writer.withLock {
            let updated = try loadServers() + [peer]
            try checkUnique(updated)
            #if os(macOS) && !QCAT_BRIDGE_TEST
            // Reject collisions before writing a pin, including case-only differences.
            _ = try OnDemand(servers: updated)
            #endif
            let root = try directory()
            let dest = root.appendingPathComponent(filename(for: peer.peerID))
            let temp = root.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: temp) }
            try peer.descriptor.write(to: temp, options: [.withoutOverwriting, .completeFileProtectionUntilFirstUserAuthentication])
            try FileManager.default.moveItem(at: temp, to: dest)
        }
    }

    static func removeServer(_ server: Peer) throws {
        try writer.withLock {
            let url = try serverURL(for: server.peerID)
            guard let saved = try loadPin(at: url), saved.peerID == server.peerID,
                  saved.descriptor == server.descriptor else {
                throw QCatError("The saved pairing changed. Try again to reload it.")
            }
            try FileManager.default.removeItem(at: url)
        }
    }
}
