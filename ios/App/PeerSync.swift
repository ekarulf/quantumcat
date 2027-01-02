import Combine
import Foundation

@MainActor
protocol PeerCloudStore: AnyObject {
    var maxCatalogBytes: Int { get }
    func account() async throws -> String
    // The store may replay merge after a concurrent write. Returning nil
    // leaves the record alone. The result is the current catalog either way.
    func update(account: String, merge: (Data?) throws -> Data?) async throws -> Data?
}

enum PeerSyncError: LocalizedError {
    case accountChanged
    case invalidCatalog
    case full
    case changed

    var errorDescription: String? {
        switch self {
        case .accountChanged: "Your iCloud account changed. Turn sync on again to use the current account."
        case .invalidCatalog: "QuantumCat couldn’t verify the iCloud server list. No changes were made."
        case .full: "The server list is too large to sync in full. Add servers individually or remove an iCloud copy to free space."
        case .changed: "The iCloud server changed on another device. Refresh and review it again."
        }
    }
}

// The only CloudKit payload. Never encode a local pin verbatim, a client
// identity, a VPN profile, or the contents of the App Group.
private struct PeerCatalog: Codable {
    let version: Int
    let servers: [Data]

    static func read(_ data: Data?) throws -> [String: Peer] {
        guard let data else { return [:] }
        guard let catalog = try? JSONDecoder().decode(Self.self, from: data),
              catalog.version == 1 else { throw PeerSyncError.invalidCatalog }
        var peers = [String: Peer]()
        for descriptor in catalog.servers {
            guard let peer = try? Pairing.parseServer(descriptor), peers[peer.id] == nil else {
                throw PeerSyncError.invalidCatalog
            }
            peers[peer.id] = peer
        }
        return peers
    }

    static func encode(_ peers: [String: Peer]) throws -> Data {
        let descriptors = peers.values.sorted { $0.id < $1.id }.map(\.descriptor)
        return try JSONEncoder().encode(Self(version: 1, servers: descriptors))
    }
}

/// New identities always go through the verification sheet. An existing
/// identity can adopt changed details only after an explicit choice.
@MainActor
final class PeerSync: ObservableObject {
    enum Change {
        case refresh
        case remove(Peer)
        case publish(Peer, replacing: Peer?)
        case useCloud(Peer, replacing: Peer, apply: @MainActor (Peer, Peer) async throws -> Void)
    }

    private struct Settings: Codable {
        let account: String
        // Only automatically publish newly paired servers. A refresh on a
        // second device must not undo an explicit removal from iCloud.
        var knownLocal: Set<String>
    }

    private static let settingsKey = "peerSync.v1"
    private let store: PeerCloudStore
    private let defaults: UserDefaults
    @Published private var operation: Task<Void, Never>?
    @Published private var settings: Settings?
    @Published private(set) var peers: [Peer] = []
    @Published private(set) var error: String?
    @Published private(set) var lastSync: Date?
    var enabled: Bool { settings != nil }
    var busy: Bool { operation != nil }

    // The time a device last fetched the relay map is local bookkeeping.
    // Keep the complete descriptors for all edits and trust checks.
    static func matchesForDisplay(_ local: Peer, _ copy: Peer) -> Bool {
        if local.descriptor == copy.descriptor { return true }
        func details(_ peer: Peer) -> NSDictionary? {
            guard let canonical = try? Pairing.parseServer(peer.descriptor),
                  var fields = try? JSONSerialization.jsonObject(with: canonical.descriptor) as? [String: Any]
            else { return nil }
            if var relay = fields["Relay"] as? [String: Any] {
                relay.removeValue(forKey: "Fetched")
                fields["Relay"] = relay
            }
            return fields as NSDictionary
        }
        guard let a = details(local), let b = details(copy) else { return false }
        return a == b
    }

    func available(excluding servers: [Peer]) -> [Peer] {
        let local = Set(servers.map(\.id))
        return peers.filter { !local.contains($0.id) }
    }

    init(store: PeerCloudStore? = nil, defaults: UserDefaults = .standard) {
        self.store = store ?? PeerCloud()
        self.defaults = defaults
        if let data = defaults.data(forKey: Self.settingsKey) {
            settings = try? JSONDecoder().decode(Settings.self, from: data)
        }
    }

    func disable() {
        operation?.cancel()
        defaults.removeObject(forKey: Self.settingsKey)
        settings = nil
        peers = []
        lastSync = nil
        error = nil
    }

    func accountDidChange() {
        guard enabled || busy else { return }
        disable()
        error = PeerSyncError.accountChanged.localizedDescription
    }

    func enable(servers: [Peer]) async {
        guard !enabled, !busy else { return }
        await perform(servers: servers, change: .refresh)
    }

    func sync(servers: [Peer], change: Change = .refresh) async {
        guard let account = settings?.account else { return }
        // A pin can change while a foreground refresh is in flight. Wait
        // for the preceding merge, then recheck consent and the view's task.
        while let running = operation { await running.value }
        guard !Task.isCancelled, settings?.account == account else { return }
        await perform(servers: servers, change: change)
    }

    private func perform(servers: [Peer], change: Change) async {
        error = nil
        // A foreground task can end while a write is in flight. Keep a
        // single operation, cancellable independently by the off switch.
        let task = Task {
            defer { operation = nil }
            do {
                try Task.checkCancellation()
                let account = try await store.account()
                try Task.checkCancellation()
                var state = settings ?? Settings(account: account, knownLocal: [])
                guard state.account == account else { throw PeerSyncError.accountChanged }
                let local = try servers.map { try Pairing.parseServer($0.descriptor) }
                var full = false
                let current = try await store.update(account: account) { data in
                    try Task.checkCancellation()
                    let merged = try Self.merge(data, local: local, known: state.knownLocal, change: change)
                    // Keep the list accessible for review and removal even
                    // on first enable. Never truncate an oversized catalog.
                    full = (merged?.count ?? 0) > store.maxCatalogBytes
                    return full ? nil : merged
                }
                try Task.checkCancellation()
                let catalog = try PeerCatalog.read(current)
                peers = catalog.values.sorted { ($0.name, $0.id) < ($1.name, $1.id) }
                if full { error = PeerSyncError.full.localizedDescription }
                let localIDs = Set(local.map(\.id))
                switch change {
                case .refresh:
                    state.knownLocal = full ? localIDs.intersection(state.knownLocal.union(catalog.keys)) : localIDs
                case .remove(let peer), .publish(let peer, _):
                    if !full, localIDs.contains(peer.id) { state.knownLocal.insert(peer.id) }
                case .useCloud(let reviewed, let expected, let apply):
                    // Run once, outside the store's replayable merge. Never use
                    // a different version from the one in the confirmation.
                    guard expected.id == reviewed.id,
                          let fresh = catalog[expected.id], fresh.descriptor == reviewed.descriptor,
                          servers.contains(where: { $0.id == expected.id && $0.descriptor == expected.descriptor })
                    else { throw PeerSyncError.changed }
                    try await apply(expected, fresh)
                    try Task.checkCancellation()
                    state.knownLocal.insert(fresh.id)
                }
                defaults.set(try JSONEncoder().encode(state), forKey: Self.settingsKey)
                settings = state
                lastSync = Date()
            } catch {
                guard !Task.isCancelled else { return }
                if case PeerSyncError.accountChanged = error { disable() }
                self.error = error.localizedDescription
            }
        }
        operation = task
        await task.value
    }

    private static func merge(_ data: Data?, local: [Peer], known: Set<String>, change: Change) throws -> Data? {
        var remote = try PeerCatalog.read(data)
        switch change {
        case .refresh:
            let count = remote.count
            for peer in local where !known.contains(peer.id) && remote[peer.id] == nil {
                remote[peer.id] = peer
            }
            guard remote.count != count else { return nil }
        case .remove(let expected):
            guard remote[expected.id]?.descriptor == expected.descriptor else { throw PeerSyncError.changed }
            remote.removeValue(forKey: expected.id)
        case .publish(let peer, let expected):
            guard let pin = local.first(where: { $0.id == peer.id }),
                  pin.descriptor == (try Pairing.parseServer(peer.descriptor)).descriptor,
                  remote[pin.id]?.descriptor == expected?.descriptor else { throw PeerSyncError.changed }
            remote[pin.id] = pin
        case .useCloud:
            // A download is read-only, even if other pins await upload.
            return nil
        }
        return try PeerCatalog.encode(remote)
    }
}
