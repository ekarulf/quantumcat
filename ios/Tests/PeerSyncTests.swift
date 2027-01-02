import Foundation

// Both devices see the same private record. A nil merge result skips the write.
@MainActor
private final class TestPeerCloud: PeerCloudStore {
    var maxCatalogBytes = 900 * 1024
    var owner = "first-account"
    var offline = false
    var data: Data?
    var calls = 0
    var writes = 0
    var onRead: (() -> Void)?

    func account() async throws -> String {
        calls += 1
        await Task.yield()
        return owner
    }

    func update(account: String, merge: (Data?) throws -> Data?) async throws -> Data? {
        calls += 1
        guard account == owner else { throw PeerSyncError.accountChanged }
        guard !offline else { throw URLError(.notConnectedToInternet) }
        onRead?()
        if let next = try merge(data) {
            data = next
            writes += 1
        }
        return data
    }
}

extension BridgeSmoke {
    @MainActor
    static func checkPeerSync(_ server: Peer, _ other: Peer, client: Peer) async throws {
        func registered(_ peer: Peer, at timestamp: Int, network: String = "qcat", region: Int = 1) throws -> Peer {
            var fields = try JSONSerialization.jsonObject(with: peer.descriptor) as! [String: Any]
            fields["Relay"] = ["Network": network, "Region": region, "Fetched": timestamp] as [String: Any]
            return try Pairing.parseServer(JSONSerialization.data(withJSONObject: fields))
        }
        let saved = try registered(server, at: 1)
        let refreshed = try registered(server, at: 2)
        guard saved.descriptor != refreshed.descriptor,
              PeerSync.matchesForDisplay(saved, refreshed),
              !PeerSync.matchesForDisplay(saved, server),
              !PeerSync.matchesForDisplay(saved, try registered(other, at: 1)),
              !PeerSync.matchesForDisplay(saved, try registered(server, at: 1, network: "tailcat")),
              !PeerSync.matchesForDisplay(saved, try registered(server, at: 1, region: 2)),
              try Pairing.importServer(saved.descriptor).descriptor == server.descriptor else {
            throw QCatError("Relay metadata changed file import or iCloud comparison.")
        }

        let suite = "dev.quantumcat.test.\(UUID().uuidString)"
        guard let mac = UserDefaults(suiteName: suite), let phone = UserDefaults(suiteName: suite + ".phone") else {
            throw QCatError("Couldn’t create isolated peer sync preferences.")
        }
        defer {
            mac.removePersistentDomain(forName: suite)
            phone.removePersistentDomain(forName: suite + ".phone")
        }
        let cloud = TestPeerCloud()
        var first = PeerSync(store: cloud, defaults: mac)
        let second = PeerSync(store: cloud, defaults: phone)
        await first.sync(servers: [server])
        guard !first.enabled, cloud.calls == 0 else { throw QCatError("Peer sync ran before opt-in.") }

        // Legacy pins may retain arbitrary JSON formatting. Only send the
        // canonical public descriptor returned by the same parser as imports.
        let legacy = Peer(name: server.name, peerID: server.peerID, address: server.address,
                          descriptor: server.descriptor + Data("\n".utf8), localName: "private-alias")
        await first.enable(servers: [legacy])
        guard first.enabled, first.error == nil, let initial = cloud.data,
              let catalog = try JSONSerialization.jsonObject(with: initial) as? [String: Any],
              Set(catalog.keys) == ["version", "servers"], catalog["version"] as? Int == 1,
              catalog["servers"] as? [String] == [server.descriptor.base64EncodedString()] else {
            throw QCatError("Expected only the canonical public server in the catalog.")
        }
        await second.enable(servers: [])
        guard second.peers.map(\.descriptor) == [server.descriptor], cloud.writes == 1,
              try Pairing.loadServers().isEmpty else {
            throw QCatError("Discovery failed, rewrote the catalog or silently created a trusted pairing.")
        }

        cloud.offline = true
        await second.sync(servers: [other])
        guard second.error != nil, second.enabled, cloud.data == initial else {
            throw QCatError("Offline sync lost opt-in or wrote a record.")
        }
        cloud.offline = false
        await second.sync(servers: [other])
        await first.sync(servers: [])
        guard second.error == nil, Set(first.peers.map(\.peerID)) == [server.peerID, other.peerID],
              cloud.writes == 2 else {
            throw QCatError("Retry failed to merge same-name servers, or local removal deleted a cloud peer.")
        }
        await first.sync(servers: [server])
        await second.sync(servers: [other], change: .remove(server))
        first = PeerSync(store: cloud, defaults: mac)
        await first.sync(servers: [server])
        guard first.enabled, first.error == nil, first.peers.map(\.peerID) == [other.peerID],
              cloud.writes == 3 else {
            throw QCatError("A restarted device republished a deleted cloud server.")
        }

        await first.sync(servers: [server], change: .publish(server, replacing: nil))
        guard var fields = try JSONSerialization.jsonObject(with: server.descriptor) as? [String: Any] else {
            throw QCatError("Missing server fields.")
        }
        fields["Name"] = "changed"
        let changed = try Pairing.parseServer(JSONSerialization.data(withJSONObject: fields))
        let local = [other, changed]
        await second.sync(servers: local)
        guard second.peers.contains(where: { $0.descriptor == server.descriptor }), cloud.writes == 4 else {
            throw QCatError("Sync silently replaced a cloud descriptor for the same ID.")
        }
        await second.sync(servers: local, change: .publish(changed, replacing: server))
        guard let updated = cloud.data, second.peers.contains(where: { $0.descriptor == changed.descriptor }) else {
            throw QCatError("Explicit cloud replacement failed.")
        }
        await first.sync(servers: [server], change: .remove(server))
        guard cloud.data == updated else { throw QCatError("A stale removal deleted a replacement descriptor.") }

        let writes = cloud.writes
        // The other device changed the record after the first device opened
        // the comparison. Applying that stale choice must not touch the file.
        try Pairing.saveServer(server)
        let apply: @MainActor (Peer, Peer) async throws -> Void = { expected, copy in
            _ = try Pairing.replaceServer(expected, with: copy)
        }
        await first.sync(servers: [server], change: .useCloud(server, replacing: server, apply: apply))
        guard first.error != nil, try Pairing.loadServers().map(\.descriptor) == [server.descriptor] else {
            throw QCatError("Applied an iCloud copy that changed after review.")
        }
        await first.sync(servers: [server], change: .useCloud(other, replacing: server, apply: apply))
        guard first.error != nil, try Pairing.loadServers().map(\.descriptor) == [server.descriptor] else {
            throw QCatError("Replaced a local server with another identity.")
        }
        cloud.offline = true
        await first.sync(servers: [server], change: .useCloud(changed, replacing: server, apply: apply))
        guard first.error != nil, try Pairing.loadServers().map(\.descriptor) == [server.descriptor] else {
            throw QCatError("An offline replacement accepted a stale cached descriptor.")
        }
        cloud.offline = false
        let named = try Pairing.renameServer(server, to: "home").first!
        await first.sync(servers: [named], change: .useCloud(changed, replacing: named, apply: apply))
        let downloaded = try Pairing.loadServers()
        guard first.error == nil, downloaded.map(\.descriptor) == [changed.descriptor],
              downloaded.first?.hostname == "home.qcat.internal" else {
            throw QCatError("The reviewed iCloud copy did not replace the local pairing.")
        }
        await first.sync(servers: downloaded)
        guard first.error == nil, cloud.writes == writes, cloud.data == updated else {
            throw QCatError("Using the iCloud copy or refreshing afterward rewrote the catalog.")
        }
        try Pairing.removeServer(downloaded[0])
        print("Verified local-only adoption of a reviewed iCloud copy, stale checks and no write-back.")
        let invalid: [Data] = [
            Data("broken".utf8),
            Data(#"{"version":2,"servers":[]}"#.utf8),
            try JSONSerialization.data(withJSONObject: ["version": 1,
                "servers": Array(repeating: server.descriptor.base64EncodedString(), count: 2)]),
            try JSONSerialization.data(withJSONObject: ["version": 1,
                "servers": [server.descriptor.base64EncodedString(), client.descriptor.base64EncodedString()]]),
        ]
        for bad in invalid {
            cloud.data = bad
            await first.sync(servers: [server, other])
            guard first.error != nil, cloud.writes == writes, cloud.data == bad else {
                throw QCatError("Accepted or overwrote an invalid cloud catalog.")
            }
        }
        cloud.data = nil
        cloud.onRead = { [weak second] in second?.disable() }
        await second.sync(servers: local, change: .publish(other, replacing: nil))
        cloud.onRead = nil
        guard !second.enabled, second.peers.isEmpty, cloud.data == nil else {
            throw QCatError("Turning off sync during a fetch allowed a later write.")
        }
        cloud.owner = "another-account"
        await first.sync(servers: [server, other])
        guard !first.enabled, first.peers.isEmpty, cloud.data == nil else {
            throw QCatError("Sync crossed an account boundary.")
        }
        let calls = cloud.calls
        await second.sync(servers: local)
        guard !second.enabled, second.peers.isEmpty, cloud.calls == calls, try Pairing.loadServers().isEmpty else {
            throw QCatError("Disabled sync contacted the store or changed local trust.")
        }
        await first.enable(servers: [client])
        guard !first.enabled, cloud.data == nil else {
            throw QCatError("Published a client identity instead of a server descriptor.")
        }

        cloud.data = initial
        cloud.maxCatalogBytes = initial.count
        await first.enable(servers: [server, other])
        guard first.enabled, first.error != nil, cloud.data == initial,
              first.available(excluding: [other]).map(\.id) == [server.id] else {
            throw QCatError("An oversized merge hid or damaged the existing iCloud list.")
        }
        await first.sync(servers: [server, other], change: .remove(server))
        cloud.maxCatalogBytes = 900 * 1024
        let device = first
        async let refresh: Void = device.sync(servers: [server, other])
        async let publish: Void = device.sync(servers: [server, other], change: .publish(server, replacing: nil))
        _ = await (refresh, publish)
        guard first.error == nil, Set(first.peers.map(\.id)) == [server.id, other.id] else {
            throw QCatError("Overlapping operations lost a server after making room in iCloud.")
        }
        first.accountDidChange()
        guard !first.enabled, first.peers.isEmpty, !PeerSync(store: cloud, defaults: mac).enabled else {
            throw QCatError("Account change retained consent or the previous server list.")
        }
        print("Verified opt-in peer discovery, offline retry, cloud conflicts, removals and account isolation.")
    }
}
