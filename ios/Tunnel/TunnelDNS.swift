import Foundation
import Network
import NetworkExtension

// Lives on the provider's serial control queue for one tunnel lifetime.
// This /128 is outside the fd7a:7163:6174::/48 used for peer addresses.
final class TunnelDNS {
    static let resolver = IPv6Address("fd7a:7163:6175::53")!
    private let local: IPv6Address
    private var hosts: [String: String]
    var domains: [String] { hosts.values.sorted() }
    private var bindings: [String: (id: String, address: IPv6Address)] = [:]
    private var pending: [Data] = []
    #if DEBUG
    var counts = ConnectionReport.ResolverCounts()
    #endif

    init(policy: OnDemand, local: String, sessions: [(id: String, name: String, address: String)]) throws {
        guard let source = IPv6Address(local), source != Self.resolver else {
            throw QCatError("Invalid local tunnel address.")
        }
        self.local = source
        self.hosts = policy.hosts
        for session in sessions {
            guard let name = policy.hosts[session.id] else {
                throw QCatError("A saved server name changed. Review the VPN selection in QuantumCat.")
            }
            try bind(id: session.id, name: session.name, address: session.address, hostname: name)
        }
    }

    // Preserve the resolver address, pending lookups and counters for other
    // peers. A live request can only bind the name on its verified pin.
    func bind(id: String, name: String, address: String, hostname: String) throws {
        guard let ip = IPv6Address(address), ip != Self.resolver, ip != local,
              hostname == OnDemand.hostname(for: name) || hostname == OnDemand.hostname(for: name, suffixFor: id),
              hosts[id] == nil || hosts[id] == hostname,
              !hosts.contains(where: { $0.key != id && $0.value == hostname }) else {
            throw QCatError("Check the paired server’s hostname and address.")
        }
        hosts[id] = hostname
        bindings[hostname] = (id, ip)
    }

    func remove(id: String) {
        if let name = hosts.removeValue(forKey: id) { bindings.removeValue(forKey: name) }
    }

    func configure(_ settings: NEPacketTunnelNetworkSettings, ip: NEIPv6Settings) {
        let resolver = Self.resolver.debugDescription
        let dns = NEDNSSettings(servers: [resolver])
        // An empty matchDomains array would route all DNS through the VPN.
        guard !hosts.isEmpty else { return }
        dns.matchDomains = domains
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns
        ip.includedRoutes = (ip.includedRoutes ?? []) + [
            NEIPv6Route(destinationAddress: resolver, networkPrefixLength: 128)
        ]
    }

    // A different peer may have completed startup first. Hold the initial
    // lookup until this peer's route is installed or its bounded start fails.
    // Drop excess requests rather than buffering arbitrary amounts of traffic.
    func reply(to data: Data, ready: Set<String>, installed: Set<String>, starting: Set<String>,
               retry: Bool = false) -> Data? {
        var wait = false
        let answer = PeerDNS.response(to: data, local: local, resolver: Self.resolver) { name, type in
            #if DEBUG
            if !retry {
                switch type {
                case 1: self.counts.aQueries += 1
                case 28: self.counts.aaaaQueries += 1
                default: self.counts.otherQueries += 1
                }
            }
            #endif
            guard let peer = self.bindings[name] else { return nil }
            if ready.contains(peer.id), installed.contains(peer.id) {
                #if DEBUG
                if type == 28 { self.counts.aaaaAnswers += 1 }
                #endif
                return peer.address
            }
            wait = starting.contains(peer.id) || ready.contains(peer.id)
            return nil
        }
        #if DEBUG
        if !retry, data.dropFirst(24).prefix(16) == Self.resolver.rawValue {
            counts.packets += 1
            if answer == nil || (wait && pending.count >= 64) { counts.rejected += 1 }
        }
        #endif
        if !wait { return answer }
        if pending.count < 64 { pending.append(data) }
        return nil
    }

    func drain(ready: Set<String>, installed: Set<String>, starting: Set<String>) -> [Data] {
        let requests = pending
        pending = []
        return requests.compactMap { reply(to: $0, ready: ready, installed: installed, starting: starting, retry: true) }
    }
}
