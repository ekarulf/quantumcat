import Foundation
import Network

// NWPath can change while its active interface and route stay the same.
// Ignore changes to other interfaces, cost, DNS and gateway ordering. A
// transiently missing gateway list does not mean the network changed.
struct PhysicalRoute {
    enum Action { case start, handoff, unchanged }
    private var name: String?
    private var index: Int?
    private var gateways: Set<NWEndpoint> = []
    private var offline = false
    private(set) var generation = 0
    var hasStarted: Bool { name != nil }

    mutating func lostPath() {
        if hasStarted && !offline { generation += 1 }
        offline = true
    }

    mutating func update(name: String, index: Int, gateways: [NWEndpoint]) -> Action {
        let next = Set(gateways)
        let newLink = self.name != name || self.index != index
        let newGateway = !next.isEmpty && !self.gateways.isEmpty && self.gateways != next
        let action: Action = !hasStarted ? .start : (offline || newLink || newGateway ? .handoff : .unchanged)
        if action != .unchanged { generation += 1 }
        offline = false
        self.name = name
        self.index = index
        if newLink || !next.isEmpty { self.gateways = next }
        return action
    }
}

// A failed write concerns a single packet. Drop it without risking duplicate
// delivery, and slow the reader if the system repeatedly refuses packets.
struct PacketDelivery {
    private var failures = 0

    mutating func record(written: Bool) -> TimeInterval? {
        if written {
            failures = 0
            return 0
        }
        failures += 1
        guard failures < 8 else { return nil }
        return min(0.01 * Double(1 << (failures - 1)), 0.25)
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
    let name: String
}

// The provider owns this object until stop completes. Go's handle table
// permits concurrent calls and invalidates the token before shutdown.
final class PacketSession: @unchecked Sendable {
    private let keys: DeviceIdentity
    var usingEnclave: Bool { keys.mode == .enclave }
    let handle: UInt64
    let peerID: String
    let identityID: String
    let name: String
    let local: String
    let remote: String
    fileprivate let destinationKey: Data

    init(peerID: String, identityID: String) throws {
        guard let keys = try DeviceIdentity.load(in: Pairing.directory()) else {
            throw QCatError("Create the device identity in QuantumCat first.")
        }
        self.peerID = peerID
        self.identityID = identityID
        // The app and provider resolve the same local alias from the App
        // Group. A VPN profile alone cannot assign an arbitrary DNS name.
        let localName = try Pairing.localName(for: peerID)
        let path = try Pairing.serverURL(for: peerID).path
        let token = UInt(bitPattern: Unmanaged.passUnretained(keys).toOpaque())
        let opened: OpenResult = try keys.publicKey.withUnsafeBytes { bytes in
            try decodeQCat(qc_open(path, peerID, identityID, bytes.bindMemory(to: UInt8.self).baseAddress,
                                    Int32(bytes.count), token, keyOperation, RenewalSocket.enqueue))
        }
        guard let address = IPv6Address(opened.remote) else {
            withExtendedLifetime(keys) { qc_close(opened.handle) }
            throw QCatError("Invalid server tunnel address.")
        }
        self.keys = keys
        handle = opened.handle
        local = opened.local
        remote = opened.remote
        destinationKey = address.rawValue
        name = localName ?? opened.name
    }

    func setSystemAddress(_ address: String) throws {
        if let failure = qc_set_system_address(handle, address) {
            defer { qc_free(failure) }
            throw QCatError(String(cString: failure))
        }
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

// The OS chooses a source address for the virtual interface, independent of the
// selected peer. Use one such address and keep each peer's wire address and
// keys private to its session. The Go device checks both addresses again.
final class PacketGroup: @unchecked Sendable {
    // Only the provider's serial control queue reads or updates the group.
    // Background workers hold individual immutable session references.
    private(set) var sessions: [PacketSession]
    private(set) var unavailable: Set<String>
    // Keep this address even if the session that supplied it is removed.
    let local: String
    let usingEnclave: Bool
    let identityID: String
    private var destinations: [Data: PacketSession]

    init(peerIDs: [String], identityID: String) throws {
        guard !peerIDs.isEmpty, Set(peerIDs).count == peerIDs.count else {
            throw QCatError("Choose a nonempty set of distinct servers.")
        }
        // A saved profile can outlive one pin. Only successfully opened
        // sessions have both a verified peer and the requested local identity.
        var sessions: [PacketSession] = []
        var unavailable = Set<String>()
        var openError: Error?
        for id in peerIDs {
            do {
                sessions.append(try PacketSession(peerID: id, identityID: identityID))
            } catch {
                unavailable.insert(id)
                openError = error
            }
        }
        guard let first = sessions.first else {
            throw openError ?? QCatError("No saved server is available.")
        }
        let local = first.local
        self.usingEnclave = first.usingEnclave
        var destinations: [Data: PacketSession] = [:]
        let locals = Set(sessions.map(\.local))
        for session in sessions {
            guard !locals.contains(session.remote), destinations[session.destinationKey] == nil else {
                throw QCatError("Two tunnel addresses conflict. Check the paired servers.")
            }
            destinations[session.destinationKey] = session
            try session.setSystemAddress(local)
        }
        self.unavailable = unavailable
        self.identityID = identityID
        self.local = local
        self.sessions = sessions
        self.destinations = destinations
    }

    // A callback for a previous connection must never affect a new session
    // for the same peer, even when the tunnel address has not changed.
    func contains(_ session: PacketSession) -> Bool {
        destinations[session.destinationKey] === session
    }

    // Open the pin and Keychain on a worker. Validate the result against the
    // current group on control before adding it to the live routing table.
    func add(_ session: PacketSession) throws {
        guard session.identityID == identityID, session.peerID != identityID else {
            throw QCatError("The server or device identity does not match this tunnel.")
        }
        guard !sessions.contains(where: { $0.peerID == session.peerID }) else {
            throw QCatError("This server already has a session.")
        }
        guard session.remote != local, destinations[session.destinationKey] == nil,
              !sessions.contains(where: { $0.local == session.remote || $0.remote == session.local }) else {
            throw QCatError("Two tunnel addresses conflict. Check the paired servers.")
        }
        try session.setSystemAddress(local)
        sessions.append(session)
        destinations[session.destinationKey] = session
        unavailable.remove(session.peerID)
    }

    // Stop routing immediately. The caller closes the detached session on a
    // worker so waiting for crypto callbacks cannot block other peers.
    func remove(peerID: String) -> PacketSession? {
        unavailable.remove(peerID)
        guard let index = sessions.firstIndex(where: { $0.peerID == peerID }) else { return nil }
        let session = sessions.remove(at: index)
        destinations.removeValue(forKey: session.destinationKey)
        return session
    }

    // Only replace a cancelled bootstrap. Keep the system address and all
    // other live sessions intact.
    func replace(_ old: PacketSession, with fresh: PacketSession) throws {
        guard let index = sessions.firstIndex(where: { $0 === old }),
              fresh !== old, fresh.identityID == identityID, fresh.peerID == old.peerID else {
            throw QCatError("The starting session changed.")
        }
        guard fresh.name == old.name, fresh.remote == old.remote, !sessions.contains(where: { $0.remote == fresh.local }) else {
            throw QCatError("The server address changed during connection.")
        }
        try fresh.setSystemAddress(local)
        sessions[index] = fresh
        destinations[fresh.destinationKey] = fresh
    }

    func destination(for packet: Data) -> PacketSession? {
        guard (40...1280).contains(packet.count), packet.first! >> 4 == 6 else { return nil }
        return destinations[packet.dropFirst(24).prefix(16)]
    }

    func close() {
        for session in sessions { session.close() }
    }
}
