import Foundation
import Network
import NetworkExtension

extension OnDemandTests {
    static func checkLiveDNS(source: String, mini: Peer, office: Peer, query: (String) -> Data) throws {
        let dns = try TunnelDNS(policy: OnDemand(servers: [mini]), local: source,
                                sessions: [(mini.peerID, mini.name, mini.address)])
        let first: Set = [mini.peerID]
        let second: Set = [office.peerID]
        let both = first.union(second)
        let miniQuery = query(mini.hostname)
        let officeQuery = query(office.hostname)
        let miniIP = IPv6Address(mini.address)!.rawValue
        let officeIP = IPv6Address(office.address)!.rawValue
        func bindOffice() throws {
            try dns.bind(id: office.peerID, name: office.name, address: office.address, hostname: office.hostname)
        }

        // While the first lookup is queued, reject a duplicate normalized name,
        // an unrelated name and a suffix belonging to another identity.
        precondition(dns.reply(to: miniQuery, ready: [], installed: [], starting: first) == nil)
        for (name, hostname) in [("MINI", mini.hostname), (office.name, "other.qcat.internal"),
                                 (office.name, OnDemand.hostname(for: office.name, suffixFor: mini.peerID))] {
            precondition((try? dns.bind(id: office.peerID, name: name, address: office.address, hostname: hostname)) == nil)
        }
        precondition(dns.domains == [mini.hostname])
        try bindOffice()
        precondition(dns.domains == [mini.hostname, office.hostname].sorted())
        let adding = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let live = NEIPv6Settings(addresses: [source], networkPrefixLengths: [128])
        live.includedRoutes = [NEIPv6Route(destinationAddress: mini.address, networkPrefixLength: 128)]
        dns.configure(adding, ip: live)
        precondition(adding.dnsSettings?.matchDomains == dns.domains)
        precondition(live.includedRoutes?.map(\.destinationAddress) == [mini.address, TunnelDNS.resolver.debugDescription])
        precondition(dns.reply(to: officeQuery, ready: [], installed: [], starting: both) == nil)
        dns.remove(id: office.peerID)
        let cancelled = dns.drain(ready: first, installed: [], starting: [])
        precondition(cancelled.count == 1 && cancelled[0][51] == 3) // NXDOMAIN for office.
        let resumed = dns.drain(ready: first, installed: first, starting: [])
        precondition(resumed.count == 1 && resumed[0].suffix(16) == miniIP)
        precondition(dns.drain(ready: first, installed: first, starting: []).isEmpty)
        #if DEBUG
        precondition(dns.counts.packets == 2 && dns.counts.aaaaQueries == 2 && dns.counts.aaaaAnswers == 1)
        #endif

        // Removing the original server must preserve the new binding. Even
        // stale route state must not produce a positive answer for the old one.
        try bindOffice()
        precondition(dns.reply(to: miniQuery, ready: both, installed: both, starting: [])?.suffix(16) == miniIP)
        dns.remove(id: mini.peerID)
        precondition(dns.domains == [office.hostname])
        precondition(dns.reply(to: miniQuery, ready: both, installed: both, starting: [])?[51] == 3)
        precondition(dns.reply(to: officeQuery, ready: second, installed: second, starting: [])?.suffix(16) == officeIP)
        dns.remove(id: office.peerID)
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ip = NEIPv6Settings(addresses: [source], networkPrefixLengths: [128])
        dns.configure(settings, ip: ip)
        precondition(dns.domains.isEmpty && settings.dnsSettings == nil && (ip.includedRoutes ?? []).isEmpty)
        print("Passed live DNS changes, isolated pending queries, pin checks and removal of the final DNS route.")
    }

    static func checkPeerChanges(local: String, mini: Peer, office: Peer) throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        let hosts = [mini.peerID: mini.hostname, office.peerID: office.hostname]
        let connect = PeerChange.connect(identity: local, hosts: hosts)
        let request = try decoder.decode(PeerChange.self, from: encoder.encode(connect))
        let validated = try request.validatedPolicy(for: local).hosts
        precondition(validated == hosts)
        precondition((try? request.validatedPolicy(for: mini.peerID)) == nil)
        for invalid in [[:], [local: mini.hostname], ["bad": mini.hostname], [mini.peerID: "example.org"],
                        [mini.peerID: mini.hostname, office.peerID: mini.hostname]] {
            let change = PeerChange.connect(identity: local, hosts: invalid)
            precondition((try? change.validatedPolicy(for: local)) == nil)
        }
        let disconnect = PeerChange.disconnect(identity: local, peer: office.peerID)
        let removal = try decoder.decode(PeerChange.self, from: encoder.encode(disconnect))
        guard case let .disconnect(identity, peer) = removal else { preconditionFailure("Lost disconnect request") }
        precondition(identity == local && peer == office.peerID)
        precondition((try? removal.validatedPolicy(for: local)) == nil)

        // A path may be temporarily unavailable while the session owns a route.
        var report = ConnectionReport(path: "Unavailable", network: nil, lastRenewal: nil, usingEnclave: true)
        precondition(!report.isMember)
        report.participating = true
        let reply = PeerChangeReply(reports: [mini.peerID: report], error: "Office unavailable")
        let result = try decoder.decode(PeerChangeReply.self, from: encoder.encode(reply))
        precondition(!result.stop && result.error == reply.error && result.reports.count == 1)
        precondition(result.reports[mini.peerID]?.isMember == true)
        // An unsuccessful startup remains in reports. Shortcuts must be
        // able to try that peer again, without starting the live peer twice.
        let failed = ConnectionReport(path: "Unavailable", network: nil, lastRenewal: nil,
                                      usingEnclave: true, participating: false)
        let stop = PeerChangeReply(reports: [mini.peerID: failed, office.peerID: report], stop: true)
        let final = try decoder.decode(PeerChangeReply.self, from: encoder.encode(stop))
        precondition(final.reports.memberIDs == [office.peerID])
        precondition(final.shouldStop(after: removal))
        precondition(!final.shouldStop(after: connect))
        precondition(!final.shouldStop(after: .disconnect(identity: local, peer: mini.peerID)))
        precondition(!PeerChangeReply(reports: [:], stop: true).shouldStop(after: removal))
        let both = [mini.peerID: report, office.peerID: report]
        // The app last saw a failed mini, but a Shortcut has since added it.
        // Only the fresh response can authorize a pairing edit.
        func canReplaceMini(_ data: Data?) -> Bool {
            PairingPolicy.editRestriction(mini, changesSelection: false, idle: false,
                                          active: PairingPolicy.liveReports(data)?.memberIDs,
                                          saved: [mini.id], onDemand: true) == nil
        }
        let before = try encoder.encode(final.reports)
        let after = try encoder.encode(both)
        precondition(canReplaceMini(before) && !canReplaceMini(after))
        precondition(!canReplaceMini(nil) && !canReplaceMini(Data("{}".utf8)) && !canReplaceMini(Data("bad".utf8)))
        precondition(!PeerChangeReply(reports: both, stop: true).shouldStop(after: removal))
        precondition(!PeerChangeReply(reports: final.reports).shouldStop(after: removal))
        precondition(!PeerChangeReply(reports: final.reports, stop: true, error: "Busy").shouldStop(after: removal))
        print("Passed peer change validation, live membership and last-server reply checks.")
    }
}
