import CryptoKit
import Darwin
import Foundation

struct Peer: Decodable, Identifiable {
    let name: String
    let peerID: String
    let address: String
    let descriptor: Data

    // Local DNS naming is independent of the public descriptor.
    var localName: String?
    var needsHostnameSuffix = false
    private enum CodingKeys: String, CodingKey { case name, peerID, address, descriptor }

    var id: String { peerID }
    var effectiveName: String { localName ?? name }
    var displayName: String { "\(effectiveName) · \(peerID.suffix(8))" }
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

    static func normalizedLocalName(_ input: String) throws -> String? {
        let name = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty { return nil }
        guard name.utf8.count <= 63, name.utf8.allSatisfy({ $0 < 128 }),
              name.wholeMatch(of: #/[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*/#) != nil else {
            throw QCatError("Use 1–63 letters (A–Z) or digits, with single hyphens between groups.")
        }
        return name.lowercased()
    }

    // A legacy pin and a modern pin for the same ID use the same local name.
    private static func localNameURL(for peerID: String) throws -> URL {
        try directory().appendingPathComponent(filename(for: peerID))
            .deletingPathExtension().appendingPathExtension("local-name")
    }

    static func localName(for peerID: String) throws -> String? {
        let url = try localNameURL(for: peerID)
        do {
            let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
            guard attributes[.type] as? FileAttributeType == .typeRegular else {
                throw QCatError("The local server name is not a regular file.")
            }
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            // A malformed optional label must never supply a hostname or invalidate a trusted pin.
            guard let bytes = try file.read(upToCount: 64), let name = String(data: bytes, encoding: .ascii),
                  (try? normalizedLocalName(name)) == name else { return nil }
            return name
        } catch CocoaError.fileReadNoSuchFile, CocoaError.fileNoSuchFile {
            return nil
        }
    }

    private static func clearLocalName(for peerID: String) throws {
        let url = try localNameURL(for: peerID)
        if unlink(url.path) != 0 && errno != ENOENT {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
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

    static func importServer(_ data: Data) throws -> Peer {
        guard data.count <= limit else { throw BridgeFailure(error: "The server descriptor exceeds 128 KiB.") }
        return try data.withUnsafeBytes { bytes in
            try decodeQCat(qc_import_server(bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count)))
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
            // Preserve the exact bytes reviewed for removal or replacement, including legacy formatting.
            return Peer(name: peer.name, peerID: peer.peerID, address: peer.address, descriptor: data,
                        localName: try localName(for: peer.id))
        } catch let failure as BridgeFailure {
            throw RejectedServerPin(url: url, digest: hash.finalize(), reason: failure.error)
        }
    }

    private static func checkUnique(_ peers: [Peer]) throws {
        var ids = Set<String>()
        var addresses = Set<String>()
        var hosts = [String: Bool]()
        for peer in peers {
            guard ids.insert(peer.peerID).inserted else {
                throw QCatError("This server identity is already paired.")
            }
            guard addresses.insert(peer.address).inserted else {
                throw QCatError("Another server already uses this tunnel address.")
            }
            // iOS can suffix duplicate public names. Explicit local names must be unique.
            let host = OnDemand.hostname(for: peer.effectiveName)
            let aliased = peer.localName != nil
            if let previousAlias = hosts.updateValue(aliased, forKey: host), previousAlias || aliased {
                throw QCatError("Another server already uses \(host). Choose a different local name.")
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
        return pins.sorted { ($0.peer.effectiveName, $0.peer.id) < ($1.peer.effectiveName, $1.peer.id) }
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

    private static func verifiedServer(_ server: Peer) throws -> Peer {
        let peer = try parseServer(server.descriptor)
        guard peer.peerID == server.peerID, peer.address == server.address, peer.name == server.name else {
            throw QCatError("Server details do not match the descriptor.")
        }
        return peer
    }

    private static func validateUpdate(_ peers: [Peer]) throws {
        try checkUnique(peers)
        #if os(macOS) && !QCAT_BRIDGE_TEST
        // Reject collisions before writing a pin, including case-only differences.
        _ = try OnDemand(servers: peers)
        #endif
    }

    static func saveServer(_ server: Peer) throws {
        let peer = try verifiedServer(server)
        try writer.withLock {
            try validateUpdate(loadServers() + [peer])
            let root = try directory()
            let dest = root.appendingPathComponent(filename(for: peer.peerID))
            let temp = root.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: temp) }
            try peer.descriptor.write(to: temp, options: [.withoutOverwriting, .completeFileProtectionUntilFirstUserAuthentication])
            // An interrupted removal or a missing pin can leave an orphaned alias.
            try clearLocalName(for: peer.id)
            try FileManager.default.moveItem(at: temp, to: dest)
        }
    }

    private static func matches(_ saved: Peer, _ expected: Peer) -> Bool {
        saved.id == expected.id && saved.descriptor == expected.descriptor &&
            saved.name == expected.name && saved.address == expected.address && saved.localName == expected.localName
    }

    private static func updateServer(_ expected: Peer, to peer: Peer, write: (URL) throws -> Void) throws -> [Peer] {
        try writer.withLock {
            let pins = try loadServerPins()
            guard let index = pins.firstIndex(where: { matches($0.peer, expected) }) else {
                throw QCatError("The saved pairing changed. Try again to reload it.")
            }
            var updated = pins.map(\.peer)
            updated[index] = peer
            try validateUpdate(updated)
            try write(pins[index].url)
            return updated.sorted { ($0.effectiveName, $0.id) < ($1.effectiveName, $1.id) }
        }
    }

    static func renameServer(_ expected: Peer, to name: String?) throws -> [Peer] {
        var peer = expected
        peer.localName = try normalizedLocalName(name ?? "")
        peer.needsHostnameSuffix = false
        return try updateServer(expected, to: peer) { _ in
            if let alias = peer.localName {
                try Data(alias.utf8).write(to: localNameURL(for: peer.id),
                                           options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            } else {
                try clearLocalName(for: peer.id)
            }
        }
    }

    static func replaceServer(_ expected: Peer, with replacement: Peer) throws -> [Peer] {
        var peer = try verifiedServer(replacement)
        guard peer.peerID == expected.peerID else {
            throw QCatError("A different server identity must be paired separately.")
        }
        peer.localName = expected.localName
        return try updateServer(expected, to: peer) { url in
            // Readers must see a complete pin at the original URL, including a legacy server.qpeer.
            try peer.descriptor.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }

    static func removeServer(_ server: Peer) throws {
        try writer.withLock {
            let url = try serverURL(for: server.peerID)
            guard let saved = try loadPin(at: url), matches(saved, server) else {
                throw QCatError("The saved pairing changed. Try again to reload it.")
            }
            try FileManager.default.removeItem(at: url)
            // The pin is already gone. A fresh import will also clear the alias before publication.
            try? clearLocalName(for: server.id)
        }
    }
}
