import Foundation
import Network

// NWPath can change while its active interface and route stay the same.
// Ignore changes to other interfaces, cost, DNS and gateway ordering. A
// transiently missing gateway list does not mean the network changed.
struct PhysicalRoute {
    private var name: String?
    private var index: Int?
    private var gateways: Set<NWEndpoint> = []

    mutating func changed(name: String, index: Int, gateways: [NWEndpoint]) -> Bool {
        let next = Set(gateways)
        let newLink = self.name != name || self.index != index
        let newGateway = !next.isEmpty && !self.gateways.isEmpty && self.gateways != next
        let changed = self.name != nil && (newLink || newGateway)
        self.name = name
        self.index = index
        if newLink || !next.isEmpty { self.gateways = next }
        return changed
    }
}

// Go invokes this synchronously during bootstrap and renewal. No Go buffer
// escapes the callback and no Swift signing or decapsulation key is exported.
private let keyOperation: QCKeyOperation = { token, operation, input, count, output, capacity in
    guard let pointer = UnsafeRawPointer(bitPattern: token), count >= 0, capacity >= 0 else { return -1 }
    let keys = Unmanaged<DeviceIdentity>.fromOpaque(pointer).takeUnretainedValue()
    return autoreleasepool {
        do {
            var result: Data
            switch Int(operation) {
            case QCSign:
                guard let input, count > 0 else { return -1 }
                let length = Int(input[0])
                guard length + 1 < count else { return -1 }
                result = try keys.sign(context: Data(bytes: input + 1, count: length),
                    message: Data(bytes: input + 1 + length, count: Int(count) - length - 1))
            case QCNewKEM:
                result = try keys.newKEM()
            case QCDecapsulate:
                guard let input else { return -1 }
                result = try keys.decapsulate(Data(bytes: input, count: Int(count)))
            case QCDestroyKEM:
                keys.destroyKEM()
                return 0
            default:
                return -1
            }
            defer { result.resetBytes(in: result.indices) }
            guard let output, result.count == capacity else { return -1 }
            result.copyBytes(to: output, count: result.count)
            return Int32(result.count)
        } catch {
            return -1
        }
    }
}

private struct OpenResult: Decodable {
    let handle: UInt64
    let local: String
    let remote: String
}

// The provider owns this object until stop completes. Go's handle table
// permits concurrent calls and invalidates the token before shutdown.
final class PacketSession: @unchecked Sendable {
    private let keys: DeviceIdentity
    var usingEnclave: Bool { keys.mode == .enclave }
    let handle: UInt64
    let peerID: String
    let local: String
    let remote: String

    init(peerID: String, identityID: String) throws {
        guard let keys = try DeviceIdentity.load(in: Pairing.directory()) else {
            throw QCatError("Create the device identity in QuantumCat first.")
        }
        self.peerID = peerID
        let path = try Pairing.serverURL(for: peerID).path
        let token = UInt(bitPattern: Unmanaged.passUnretained(keys).toOpaque())
        let opened: OpenResult = try keys.publicKey.withUnsafeBytes { bytes in
            try decodeQCat(qc_open(path, peerID, identityID, bytes.bindMemory(to: UInt8.self).baseAddress,
                                    Int32(bytes.count), token, keyOperation))
        }
        self.keys = keys
        handle = opened.handle
        local = opened.local
        remote = opened.remote
    }

    func start() throws {
        if let failure = qc_start(handle) {
            defer { qc_free(failure) }
            throw QCatError(String(cString: failure))
        }
    }

    func close() {
        withExtendedLifetime(keys) { qc_close(handle) }
    }

    deinit { close() }
}

// iOS chooses a source address for the virtual interface, independent of the
// selected peer. Use one such address and keep each peer's wire address and
// keys private to its session. The Go device checks both addresses again.
final class PacketGroup: @unchecked Sendable {
    let sessions: [PacketSession]
    let local: String
    private let destinations: [Data: PacketSession]

    init(peerIDs: [String], identityID: String) throws {
        guard !peerIDs.isEmpty, Set(peerIDs).count == peerIDs.count else {
            throw QCatError("Choose a nonempty set of distinct servers.")
        }
        let sessions = try peerIDs.map { try PacketSession(peerID: $0, identityID: identityID) }
        let local = sessions[0].local
        var destinations: [Data: PacketSession] = [:]
        let locals = Set(sessions.map(\.local))
        for session in sessions {
            guard let address = IPv6Address(session.remote), !locals.contains(session.remote),
                  destinations[address.rawValue] == nil else {
                throw QCatError("Two tunnel addresses conflict. Check the paired servers.")
            }
            destinations[address.rawValue] = session
            if let failure = qc_set_system_address(session.handle, local) {
                defer { qc_free(failure) }
                throw QCatError(String(cString: failure))
            }
        }
        self.local = local
        self.sessions = sessions
        self.destinations = destinations
    }

    func destination(for packet: Data) -> PacketSession? {
        guard (40...1280).contains(packet.count), packet.first! >> 4 == 6 else { return nil }
        return destinations[packet.dropFirst(24).prefix(16)]
    }

    func close() {
        for session in sessions { session.close() }
    }
}
