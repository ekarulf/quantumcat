import Foundation
import NetworkExtension

extension Peer {
    var hostname: String { OnDemand.hostname(for: name) }
}

// The pinned peer name is ASCII and begins with an alphanumeric character.
// Preserve ordinary labels, fold case, and keep the result within DNS limits.
// Resolve no collisions implicitly. A name must never move to a different
// server merely because the selection or the order of the pins changed.
struct OnDemand {
    static func hostname(for name: String) -> String {
        let parts = name.lowercased().split { $0 == "_" || $0 == "-" }
        let label = parts.joined(separator: "-").prefix(63)
        return (label.last == "-" ? String(label.dropLast()) : String(label)) + ".qcat.internal"
    }

    let hosts: [String: String] // Peer ID to hostname.
    var domains: [String] { hosts.values.sorted() }

    init(servers: [Peer]) throws {
        var hosts: [String: String] = [:]
        var names = Set<String>()
        guard !servers.isEmpty else { throw QCatError("Choose at least one server.") }
        for server in servers {
            let name = server.hostname
            guard hosts[server.peerID] == nil, names.insert(name).inserted else {
                throw QCatError("Two servers would use \(name). Choose a unique Name in the public server descriptor before pairing.")
            }
            hosts[server.peerID] = name
        }
        self.hosts = hosts
    }

    // A profile can outlive a pin. Never trust it to supply arbitrary resolver
    // domains. Check the namespace here and the binding to each opened pin in
    // TunnelDNS before installing any routes.
    init(configuration: [String: Any]?, selection: TunnelSelection) throws {
        guard let hosts = configuration?["peerHosts"] as? [String: String],
              Set(hosts.keys) == Set(selection.peers), Set(hosts.values).count == hosts.count,
              hosts.values.allSatisfy({ host in
                  host.wholeMatch(of: #/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.qcat\.internal/#) != nil
              }) else {
            throw QCatError("Open QuantumCat and save the selected servers again.")
        }
        self.hosts = hosts
    }

    func apply(to profile: NETunnelProviderManager, enabled: Bool) {
        if enabled {
            let connection = NEEvaluateConnectionRule(matchDomains: domains, andAction: .connectIfNeeded)
            // Evaluate these private names on loopback, never by sending the
            // evaluation query to the current network's DNS servers.
            connection.useDNSServers = ["::1"]
            let evaluate = NEOnDemandRuleEvaluateConnection()
            evaluate.connectionRules = [connection]
            profile.onDemandRules = [evaluate]
        } else {
            profile.onDemandRules = nil
        }
        profile.isOnDemandEnabled = enabled
    }
}
