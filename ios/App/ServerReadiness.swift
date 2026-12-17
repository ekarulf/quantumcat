import Foundation
import Network
import NetworkExtension

enum ServerReadiness {
    // Only saved On Demand peers are eligible for Shortcuts. Validate all
    // pins against the saved DNS rules before choosing an individual host.
    static func selected(in profile: NETunnelProviderManager, pins: [Peer], identity: String) throws -> [Peer] {
        guard let config = profile.protocolConfiguration as? NETunnelProviderProtocol,
              let selection = TunnelSelection(configuration: config.providerConfiguration),
              selection.identity == identity else { throw QCatError("Check your QuantumCat VPN profile.") }
        let selected = pins.filter { selection.peers.contains($0.peerID) }
        guard selected.count == selection.peers.count,
              try OnDemand(servers: selected).matches(profile) else {
            throw QCatError("Check the selected servers and enable VPN On Demand in QuantumCat.")
        }
        return selected
    }

    // Pin both values. A shortcut must never silently switch to a renamed
    // server or another pairing with the same display name.
    static func request(for peer: Peer, in profile: NETunnelProviderManager, identity: String) throws -> PeerChange {
        guard let config = profile.protocolConfiguration as? NETunnelProviderProtocol,
              let selection = TunnelSelection(configuration: config.providerConfiguration),
              selection.identity == identity,
              let policy = try OnDemand.saved(configuration: config.providerConfiguration, selection: selection),
              policy.hosts[peer.peerID] == peer.hostname, policy.matches(profile) else {
            throw QCatError("Review the saved On Demand servers in QuantumCat.")
        }
        return .connect(identity: identity, hosts: [peer.peerID: peer.hostname])
    }

    // Use the built-in SOCKS listener. No user credentials, service traffic
    // or proxy request are sent. Compare the actual endpoint with the pin.
    static func check(_ peer: Peer, until deadline: ContinuousClock.Instant) async throws -> Bool {
        try Task.checkCancellation()
        let connection = NWConnection(host: .name(peer.hostname, nil), port: 1, using: .tcp)
        let (states, updates) = AsyncStream<NWConnection.State>.makeStream()
        connection.stateUpdateHandler = { updates.yield($0) }
        let timer = Task {
            try await Task.sleep(until: min(deadline, .now + .seconds(3)), clock: .continuous)
            updates.finish()
        }
        defer {
            timer.cancel()
            updates.finish()
            connection.cancel()
        }
        connection.start(queue: .global(qos: .userInitiated))
        for await state in states {
            try Task.checkCancellation()
            switch state {
            case .ready:
                guard case .hostPort(.ipv6(let actual), _)? = connection.currentPath?.remoteEndpoint,
                      actual.rawValue == IPv6Address(peer.address)?.rawValue else {
                    throw QCatError("The hostname did not connect to the paired IPv6 address.")
                }
                return true
            case .failed, .cancelled: return false
            default: continue
            }
        }
        try Task.checkCancellation()
        return false
    }
}
