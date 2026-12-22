import Foundation

// The signed app runs this mode without creating a window or a VPN.
// Each CLI command owns its pipes. The identity reference stays in the
// app's Keychain and pairing changes are made exclusively through the UI.
final class CLIHelper {
    private typealias Pin = (name: String, id: String, url: URL)
    private let identity: DeviceIdentity
    private let localID: String
    private var invalidated = false
    private var kemPublic: Data?
    private var pins: [String: Pin]?
    private var selected: Pin?
    private static let clientContext = Data("qcat-handshake-client-v1".utf8)
    private static let invalid = QCatError("Invalid QuantumCat CLI request.")

    init() throws {
        guard let key = try DeviceIdentity.load(in: Pairing.directory()) else {
            throw QCatError("Create a Mac identity in QuantumCat first.")
        }
        identity = key
        localID = try Pairing.descriptor(for: key).peerID
    }

    // The corresponding qcat-se operations use the same framing. There is
    // no key creation or import operation, and no general signing operation.
    func answer(_ request: Data) throws -> Data {
        do {
            guard !invalidated, try identity.isCurrent(in: Pairing.directory()) else {
                throw QCatError("The QuantumCat identity was removed or replaced.")
            }
            guard try CLISharing.isEnabled(for: localID) else {
                throw QCatError("Turn on “Allow qcat CLI access” under This Mac in QuantumCat.")
            }
        } catch {
            invalidated = true
            identity.destroyKEM()
            throw error
        }
        guard let op = request.first else { throw Self.invalid }
        let body = Data(request.dropFirst())
        switch op {
        case 2 where body.isEmpty: return Data() // Open the existing identity.
        case 3 where body.isEmpty: return identity.publicKey
        case 4:
            let label = Self.clientContext
            guard body.first == UInt8(label.count), body.dropFirst().starts(with: label) else {
                throw Self.invalid
            }
            let message = Data(body.dropFirst(1 + label.count))
            // Reopening the signer after a worker failure can precede
            // the next named lookup. Always verify the current pin.
            let servers = try selected.map { [try readPin($0)] } ?? Pairing.loadServers()
            let allowed = message.withUnsafeBytes { bytes in
                servers.contains {
                    qc_check_client_hello(bytes.bindMemory(to: UInt8.self).baseAddress,
                                          Int32(bytes.count), localID, $0.peerID) == 1
                }
            }
            guard allowed else { throw QCatError("Expected a client handshake for a paired Mac server.") }
            return try identity.sign(context: label, message: message)
        case 5 where body.isEmpty:
            kemPublic = try identity.newKEM()
            return Data()
        case 6 where body.isEmpty:
            guard let kemPublic else { throw Self.invalid }
            return kemPublic
        case 7 where body.count == 1568:
            kemPublic = nil
            return try identity.decapsulate(body)
        case 8 where body.isEmpty:
            kemPublic = nil
            identity.destroyKEM()
            return Data()
        case 10 where body.isEmpty:
            return try JSONEncoder().encode(indexPins())
        case 11:
            guard let name = String(data: body, encoding: .ascii),
                  name.wholeMatch(of: #/[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}/#) != nil else { throw Self.invalid }
            if pins == nil { _ = try indexPins() }
            guard let pin = pins?[name.lowercased()] else {
                throw QCatError("Choose a unique paired server name from qcat --app peer list.")
            }
            let descriptor = try cliDescriptor(for: readPin(pin))
            selected = pin
            return descriptor
        default: throw Self.invalid
        }
    }

    // Listing is followed by a lookup per name. Index verified locations
    // once, then reread only the requested pin for each lookup and poll.
    private func indexPins() throws -> [String] {
        pins = nil
        let servers = try Pairing.loadServerPins()
        var index: [String: Pin] = [:]
        for (peer, url) in servers {
            let name = peer.effectiveName.lowercased()
            guard index[name] == nil else {
                throw QCatError("Paired Mac servers must have unique names for command-line access.")
            }
            index[name] = (name, peer.peerID, url)
        }
        pins = index
        return servers.map { $0.peer.effectiveName }
    }

    private func readPin(_ pin: Pin) throws -> Peer {
        guard let server = try Pairing.loadPin(at: pin.url),
              server.peerID == pin.id, server.effectiveName.lowercased() == pin.name else {
            throw QCatError("The paired Mac server was removed or replaced.")
        }
        return server
    }

    // The CLI validates the descriptor's Name against the lookup. Apply a
    // local alias only to this response, never to the pin or its cloud copy.
    private func cliDescriptor(for server: Peer) throws -> Data {
        guard server.effectiveName != server.name else { return server.descriptor }
        // Canonicalize legacy spellings before replacing Name so a second
        // case-insensitive JSON key cannot override the alias.
        let canonical = try Pairing.parseServer(server.descriptor)
        guard var fields = try JSONSerialization.jsonObject(with: canonical.descriptor) as? [String: Any] else {
            throw Self.invalid
        }
        fields["Name"] = server.effectiveName
        let data = try JSONSerialization.data(withJSONObject: fields, options: .withoutEscapingSlashes)
        let peer = try Pairing.parseServer(data)
        guard peer.name == server.effectiveName, peer.peerID == server.peerID,
              peer.address == server.address else { throw Self.invalid }
        return peer.descriptor
    }

    private static func read(_ size: Int) throws -> Data {
        var bytes = Data()
        while bytes.count < size {
            guard let part = try FileHandle.standardInput.read(upToCount: size - bytes.count),
                  !part.isEmpty else { throw invalid }
            bytes.append(part)
        }
        return bytes
    }

    static func run() {
        var helper: CLIHelper?
        do {
            while helper?.invalidated != true {
                try autoreleasepool {
                    let size = try read(4).reduce(0) { ($0 << 8) | Int($1) }
                    guard (1...32768).contains(size) else { throw invalid }
                    let request = try read(size)
                    var reply = Data([0])
                    do {
                        if request.first == 12 {
                            // Reading the CLI default never opens an identity.
                            guard request.count == 1 else { throw invalid }
                            reply.append(try CLISharing.usesAppByDefault() ? 1 : 0)
                        } else {
                            if helper == nil { helper = try CLIHelper() }
                            guard let helper else { throw invalid }
                            var value = try helper.answer(request)
                            defer { value.resetBytes(in: value.indices) }
                            guard value.count <= 128 * 1024 else { throw invalid }
                            reply.append(value)
                        }
                    } catch {
                        reply = Data([1]) + Data(error.localizedDescription.utf8.prefix(1024))
                    }
                    defer { reply.resetBytes(in: reply.indices) }
                    let header = withUnsafeBytes(of: UInt32(reply.count).bigEndian) { Data($0) }
                    try FileHandle.standardOutput.write(contentsOf: header)
                    try FileHandle.standardOutput.write(contentsOf: reply)
                }
            }
        } catch {
            // EOF, a truncated frame or a closed output ends this session.
        }
    }
}
