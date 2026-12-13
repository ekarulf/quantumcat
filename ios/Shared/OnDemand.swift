import Foundation
import NetworkExtension

extension Peer {
    var hostname: String { OnDemand.hostname(for: name, suffixFor: needsHostnameSuffix ? peerID : nil) }
}

// The pinned peer name is ASCII and begins with an alphanumeric character.
// Preserve ordinary labels, fold case, and keep the result within DNS limits.
struct OnDemand {
    static func hostname(for name: String, suffixFor id: String? = nil) -> String {
        let parts = name.lowercased().split { $0 == "_" || $0 == "-" }
        // A double hyphen cannot occur in a normalized unsuffixed label.
        let suffix = id.map { "-id--" + $0.suffix(12).lowercased() } ?? ""
        let label = parts.joined(separator: "-").prefix(63 - suffix.count)
        return (label.last == "-" ? String(label.dropLast()) : String(label)) + suffix + ".qcat.internal"
    }

    // Older iOS versions allowed matching names. Assign against the entire
    // pairing list, before filtering by selection. Remember the suffix even
    // after the original server is removed so existing bookmarks keep working.
    static func distinguish(_ servers: [Peer], suffixed: Set<String>) -> [Peer] {
        var used = Set<String>()
        return servers.map { server in
            var peer = server
            peer.needsHostnameSuffix = suffixed.contains(server.peerID) || !used.insert(hostname(for: peer.name)).inserted
            return peer
        }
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

    // Profiles saved before iOS supported DNS are still usable from Settings.
    // An invalid mapping must never silently become a legacy profile.
    static func saved(configuration: [String: Any]?, selection: TunnelSelection) throws -> OnDemand? {
        guard configuration?["peerHosts"] != nil else { return nil }
        return try OnDemand(configuration: configuration, selection: selection)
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
