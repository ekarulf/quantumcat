import Foundation
import Network
import NetworkExtension

// Only build settings objects in memory. Never save a profile, open the
// Keychain or change the Mac's DNS and network configuration in these tests.
@main
struct OnDemandTests {
    static func main() async throws {
        PeerDNSTests.run()
        try await checkDiscoveryLinks()
        try checkConnectionReports()
        checkPingHistory()
        let mini = Peer(name: "MiNi", peerID: "qpeer:" + String(repeating: "A", count: 52),
                        address: "fd7a:7163:6174::2", descriptor: Data())
        let office = Peer(name: "My_Office-", peerID: "qpeer:" + String(repeating: "B", count: 52),
                          address: "fd7a:7163:6174::3", descriptor: Data())
        let local = "qpeer:" + String(repeating: "C", count: 52)
        try checkCLISharing(local: local, other: mini.peerID)
        let servers = [office, mini]
        // An unrelated pairing can be edited without stopping a live VPN.
        func restriction(_ peer: Peer, selection: Bool = true, idle: Bool = false,
                         active: Set<String>? = [mini.id], onDemand: Bool = true) -> String? {
            PairingPolicy.editRestriction(peer, changesSelection: selection, idle: idle,
                                          active: active, saved: [mini.id], onDemand: onDemand)
        }
        precondition(restriction(office) == nil)
        precondition(restriction(office, active: nil) != nil)
        precondition(restriction(office, active: [office.id]) != nil)
        precondition(restriction(mini, selection: false) != nil)
        precondition(restriction(mini, selection: false, active: [office.id]) == nil)
        precondition(restriction(mini, active: [office.id], onDemand: false) != nil)
        precondition(restriction(mini, idle: true) != nil)
        precondition(restriction(mini, idle: true, onDemand: false) == nil)
        var aliased = office
        aliased.localName = "desk"
        let localNames = OnDemand.distinguish([aliased], suffixed: [office.id])
        precondition(localNames[0].hostname == "desk.qcat.internal")
        let policy = try OnDemand(servers: servers)
        try checkPeerChanges(local: local, mini: mini, office: office)
        precondition(policy.domains == ["mini.qcat.internal", "my-office.qcat.internal"])
        let longName = String(repeating: "A", count: 62) + "-0"
        precondition(OnDemand.hostname(for: longName) == String(repeating: "a", count: 62) + ".qcat.internal")
        let conflict = Peer(name: "MY-office", peerID: mini.peerID, address: mini.address, descriptor: Data())
        precondition((try? OnDemand(servers: [conflict, office])) == nil)
        precondition((try? OnDemand(servers: [])) == nil)

        let manager = NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        let configuration: [String: Any] = ["identityID": local, "peerIDs": servers.map(\.peerID),
                                             "peerHosts": policy.hosts]
        let selection = TunnelSelection(configuration: configuration)!
        proto.providerConfiguration = configuration
        manager.protocolConfiguration = proto
        manager.isEnabled = true
        policy.apply(to: manager, enabled: true)
        let rule = manager.onDemandRules?.first as! NEOnDemandRuleEvaluateConnection
        let action = rule.connectionRules?.first
        precondition(manager.isOnDemandEnabled && manager.onDemandRules?.count == 1)
        precondition(rule.connectionRules?.count == 1 && action?.action == .connectIfNeeded)
        precondition(action?.matchDomains == policy.domains && action?.useDNSServers == ["::1"])
        precondition(policy.matches(manager))
        precondition(policy.verifyOrDisable(manager, selection: selection, identity: local))
        precondition(manager.isOnDemandEnabled)
        let choices = try ServerReadiness.selected(in: manager, pins: servers, identity: local)
        precondition(choices.map(\.peerID) == servers.map(\.peerID))
        precondition((try? ServerReadiness.selected(in: manager, pins: servers, identity: mini.peerID)) == nil)
        precondition((try? ServerReadiness.selected(in: manager, pins: [mini], identity: local)) == nil)
        let renamed = Peer(name: "new", peerID: mini.peerID, address: mini.address, descriptor: Data())
        precondition((try? ServerReadiness.selected(in: manager, pins: [office, renamed], identity: local)) == nil)
        let manual = try ServerReadiness.request(for: mini, in: manager, identity: local)
        let manualPolicy = try manual.validatedPolicy(for: local)
        precondition(manualPolicy.hosts == [mini.peerID: mini.hostname])
        precondition(policy.matches(manager))
        manager.isEnabled = false
        precondition(!policy.matches(manager) && policy.matchesRules(manager))
        precondition(!manualPolicy.matchesRules(manager))
        precondition((try? ServerReadiness.request(for: mini, in: manager, identity: local)) == nil)
        manager.isEnabled = true
        precondition(policy.matches(manager))
        precondition((try? ServerReadiness.request(for: renamed, in: manager, identity: local)) == nil)
        precondition((try? ServerReadiness.request(for: office, in: manager, identity: mini.peerID)) == nil)
        let archived = try NSKeyedArchiver.archivedData(withRootObject: rule, requiringSecureCoding: true)
        let restored = try NSKeyedUnarchiver.unarchivedObject(ofClass: NEOnDemandRuleEvaluateConnection.self,
                                                              from: archived)!
        manager.onDemandRules = [restored]
        precondition(policy.matches(manager))
        manager.onDemandRules = []
        precondition(!policy.matches(manager))
        precondition((try? ServerReadiness.selected(in: manager, pins: servers, identity: local)) == nil)
        let restricted = NEOnDemandRuleEvaluateConnection()
        restricted.connectionRules = [NEEvaluateConnectionRule(matchDomains: policy.domains, andAction: .connectIfNeeded)]
        manager.onDemandRules = [restricted]
        precondition(!policy.matches(manager)) // Missing private evaluation resolver.
        precondition(!policy.verifyOrDisable(manager, selection: selection, identity: local))
        precondition(!manager.isOnDemandEnabled && (manager.onDemandRules ?? []).isEmpty)
        precondition(manager.isEnabled) // Manual connections stay available.
        policy.apply(to: manager, enabled: true)
        precondition(!policy.verifyOrDisable(manager, selection: selection, identity: mini.peerID))
        precondition(!manager.isOnDemandEnabled && (manager.onDemandRules ?? []).isEmpty)
        policy.apply(to: manager, enabled: true)
        let stale = TunnelSelection(configuration: ["identityID": local, "peerIDs": [office.peerID]])!
        precondition(!policy.verifyOrDisable(manager, selection: stale, identity: local))
        precondition(!manager.isOnDemandEnabled && (manager.onDemandRules ?? []).isEmpty)
        policy.apply(to: manager, enabled: true)
        print("Passed rollback of unverifiable On Demand rules and preservation of manual VPN access.")
        restricted.connectionRules = rule.connectionRules
        restricted.interfaceTypeMatch = .wiFi
        manager.onDemandRules = [restricted]
        precondition(!policy.matches(manager))
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        precondition(!policy.matches(manager))
        manager.onDemandRules = [rule, NEOnDemandRuleConnect()]
        precondition(!policy.matches(manager))
        let single = try OnDemand(servers: [mini])
        single.apply(to: manager, enabled: true)
        precondition(!policy.matches(manager) && !single.matches(manager))
        proto.providerConfiguration = ["identityID": local, "peerIDs": [mini.peerID], "peerHosts": single.hosts]
        manager.protocolConfiguration = proto
        precondition(single.matches(manager))
        let selectedOnly = try ServerReadiness.selected(in: manager, pins: servers, identity: local)
        precondition(selectedOnly.map(\.peerID) == [mini.peerID])
        let updated = manager.onDemandRules?.first as? NEOnDemandRuleEvaluateConnection
        precondition(updated?.connectionRules?.first?.matchDomains == [mini.hostname])
        single.apply(to: manager, enabled: false)
        precondition(!single.matches(manager))
        precondition((try? ServerReadiness.selected(in: manager, pins: servers, identity: local)) == nil)
        precondition(!manager.isOnDemandEnabled && (manager.onDemandRules ?? []).isEmpty)
        print("Passed shortcut selection, missing pins, mismatched identity, renamed hosts and disabled rules.")

        // Legacy phone profiles launch from Settings without visiting the app.
        for old in [["identityID": local, "peerID": mini.peerID] as [String: Any],
                    ["identityID": local, "peerIDs": servers.map(\.peerID)]] {
            let selected = TunnelSelection(configuration: old)!
            let oldPolicy = try OnDemand.saved(configuration: old, selection: selected)
            precondition(oldPolicy == nil)
            var corrupted = old
            corrupted["peerHosts"] = "broken"
            do {
                _ = try OnDemand.saved(configuration: corrupted, selection: selected)
                preconditionFailure("Invalid host map accepted as a legacy profile")
            } catch is QCatError {}
        }
        let decoded = try OnDemand.saved(configuration: configuration, selection: selection)!
        precondition(decoded.hosts == policy.hosts)
        for invalid in ["", "qcat.internal", ".qcat.internal", "a.b.qcat.internal", "*.qcat.internal",
                        "example.org", "xn_.qcat.internal", mini.hostname] {
            let bad = ["peerHosts": [mini.peerID: mini.hostname, office.peerID: invalid]]
            precondition((try? OnDemand(configuration: bad, selection: selection)) == nil)
        }
        precondition((try? OnDemand(configuration: ["peerHosts": single.hosts], selection: selection)) == nil)
        print("Passed opt-in policy, rule replacement, removal, collision and profile checks.")

        let source = "fd7a:7163:6174::1"
        let dns = try TunnelDNS(policy: decoded, local: source,
                                sessions: servers.map { ($0.peerID, $0.name, $0.address) })
        precondition((try? TunnelDNS(policy: decoded, local: source,
                                     sessions: [(mini.peerID, office.name, mini.address)])) == nil)
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ip = NEIPv6Settings(addresses: [source], networkPrefixLengths: [128])
        ip.includedRoutes = [NEIPv6Route(destinationAddress: office.address, networkPrefixLength: 128)]
        dns.configure(settings, ip: ip)
        precondition(settings.dnsSettings?.matchDomainsNoSearch == true)
        precondition(settings.dnsSettings?.matchDomains == policy.domains)
        precondition(settings.dnsSettings?.servers == ["fd7a:7163:6175::53"])
        precondition(ip.includedRoutes?.map(\.destinationAddress) == [office.address, "fd7a:7163:6175::53"])
        precondition(ip.includedRoutes?.allSatisfy { $0.destinationNetworkPrefixLength == 128 } == true)
        func query(_ name: String, type: UInt8 = 28) -> Data {
            var packet = PeerDNSTests.query(name, type: type)
            packet.replaceSubrange(8..<24, with: IPv6Address(source)!.rawValue)
            packet.replaceSubrange(24..<40, with: TunnelDNS.resolver.rawValue)
            return Data(PeerDNSTests.seal(packet))
        }
        try checkLiveDNS(source: source, mini: mini, office: office, query: { query($0) })
        let late: Set = [mini.peerID]
        let first: Set = [office.peerID]
        let both = first.union(late)
        // iOS keeps same-name pairings. A suffix belongs to the peer, even
        // when that peer is selected alone or the other pin is removed.
        let named = OnDemand.distinguish([office, conflict], suffixed: [])
        let alternate = named[1].hostname
        precondition(named[0].hostname == office.hostname && alternate != office.hostname)
        let remembered: Set = [conflict.peerID]
        let reversed = OnDemand.distinguish([conflict, office], suffixed: remembered)
        precondition(reversed.map(\.hostname) == [alternate, office.hostname])
        precondition(OnDemand.distinguish([conflict], suffixed: remembered)[0].hostname == alternate)
        let colliding = try OnDemand(servers: named)
        let aliases = try TunnelDNS(policy: colliding, local: source, sessions: named.map { ($0.peerID, $0.name, $0.address) })
        for peer in named {
            let result = aliases.reply(to: query(peer.hostname), ready: both, installed: both, starting: [])
            precondition(result?.suffix(16) == IPv6Address(peer.address)!.rawValue)
        }
        let forged = ["peerHosts": [office.peerID: office.hostname,
                                    mini.peerID: OnDemand.hostname(for: conflict.name, suffixFor: office.peerID)]]
        let wrongIdentity = try OnDemand(configuration: forged, selection: selection)
        precondition((try? TunnelDNS(policy: wrongIdentity, local: source,
                                     sessions: [(mini.peerID, conflict.name, mini.address)])) == nil)
        print("Passed legacy iOS profiles, stable matching names and paired identity checks.")

        let request = query(mini.hostname)
        precondition(dns.reply(to: request, ready: first, installed: first, starting: late) == nil)
        precondition(dns.drain(ready: both, installed: first, starting: []).isEmpty)
        let initial = dns.drain(ready: both, installed: both, starting: [])
        precondition(initial.count == 1 && initial[0].suffix(16) == IPv6Address(mini.address)!.rawValue)
        precondition(dns.drain(ready: both, installed: both, starting: []).isEmpty)
        let samePort = dns.reply(to: query(office.hostname), ready: both, installed: both, starting: [])
        precondition(samePort?.suffix(16) == IPv6Address(office.address)!.rawValue)
        for name in ["sub." + mini.hostname, "unknown.qcat.internal", "example.com"] {
            let result = dns.reply(to: query(name), ready: both, installed: both, starting: [])
            precondition(result?[51] == 3)
        }
        precondition(dns.reply(to: request, ready: first, installed: both, starting: [])?[51] == 3)
        for _ in 0..<100 {
            precondition(dns.reply(to: request, ready: first, installed: first, starting: late) == nil)
        }
        let failed = dns.drain(ready: first, installed: first, starting: [])
        precondition(failed.count == 64 && failed.allSatisfy { $0[51] == 3 })
        #if DEBUG
        // Retrying a queued request must not count as another incoming datagram.
        precondition(dns.counts.packets == 106 && dns.counts.aaaaQueries == 106)
        precondition(dns.counts.aaaaAnswers == 2 && dns.counts.rejected == 36)
        for type: UInt8 in [1, 65] {
            _ = dns.reply(to: query(mini.hostname, type: type), ready: both, installed: both, starting: [])
        }
        _ = dns.reply(to: request.dropLast(), ready: both, installed: both, starting: [])
        precondition(dns.counts.packets == 109 && dns.counts.rejected == 37)
        precondition(dns.counts.aQueries == 1 && dns.counts.otherQueries == 1)
        precondition(dns.counts.aaaaAnswers == 2 && dns.counts.writeFailures == 0)
        print("Passed debug DNS counters, queued requests and malformed packets.")
        #endif
        print("Passed split DNS, exact names, pending and failed peers, route installation and queue bounds.")
    }
}
