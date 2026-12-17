import Foundation
import NetworkExtension

enum PairingPolicy {
    static func liveReports(_ data: Data?) -> [String: ConnectionReport]? {
        guard let data, let reports = try? JSONDecoder().decode([String: ConnectionReport].self, from: data),
              !reports.isEmpty else { return nil }
        return reports
    }

    // A file edit for an unselected server needs no VPN preference changes.
    // nil membership means a live tunnel has not yet confirmed its selection.
    static func editRestriction(_ pin: Peer, changesSelection: Bool, idle: Bool,
                                active: Set<String>?, saved: [String], onDemand: Bool) -> String? {
        if !idle {
            guard let active else { return "Wait for the VPN to finish checking connected servers." }
            if active.contains(pin.id) { return "Disconnect \(pin.effectiveName) before editing its pairing." }
        }
        if changesSelection && saved.contains(pin.id) {
            if onDemand { return "Turn off VPN On Demand before changing its saved list of hostnames." }
            if !idle { return "Disconnect the VPN before changing its saved list of hostnames." }
        }
        return nil
    }
}

extension Peer {
    var hostname: String {
        OnDemand.hostname(for: effectiveName, suffixFor: localName == nil && needsHostnameSuffix ? peerID : nil)
    }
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
            let sticky = server.localName == nil && suffixed.contains(server.peerID)
            peer.needsHostnameSuffix = sticky || !used.insert(hostname(for: peer.effectiveName)).inserted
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

    // The enabled flag alone doesn't tell us which names the system saved.
    // Check the profile read back from preferences, including its DNS bindings.
    func matches(_ profile: NETunnelProviderManager) -> Bool {
        profile.isEnabled && matchesRules(profile)
    }

    // Enabling a different VPN can leave this profile's saved rules dormant.
    func matchesRules(_ profile: NETunnelProviderManager) -> Bool {
        guard profile.isOnDemandEnabled,
              let config = profile.protocolConfiguration as? NETunnelProviderProtocol,
              let selection = TunnelSelection(configuration: config.providerConfiguration),
              Set(selection.peers) == Set(hosts.keys),
              config.providerConfiguration?["peerHosts"] as? [String: String] == hosts,
              let rules = profile.onDemandRules, rules.count == 1,
              let evaluate = rules.first as? NEOnDemandRuleEvaluateConnection,
              evaluate.interfaceTypeMatch == .any, evaluate.probeURL == nil,
              (evaluate.ssidMatch ?? []).isEmpty, (evaluate.dnsSearchDomainMatch ?? []).isEmpty,
              (evaluate.dnsServerAddressMatch ?? []).isEmpty,
              let actions = evaluate.connectionRules, actions.count == 1,
              let action = actions.first else { return false }
        return action.action == .connectIfNeeded && action.matchDomains.sorted() == domains
            && action.useDNSServers == ["::1"] && action.probeURL == nil
    }

    // Only call immediately after saving an enabled rule. If the OS changes
    // the selection or evaluation policy, clear the rule before reporting
    // failure. The caller persists the change on that same profile.
    func verifyOrDisable(_ profile: NETunnelProviderManager, selection: TunnelSelection?, identity: String) -> Bool {
        guard let selection, selection.identity == identity, Set(selection.peers) == Set(hosts.keys),
              matches(profile) else {
            apply(to: profile, enabled: false)
            return false
        }
        return true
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

// The saved VPN profile is the default for a future system start. A user
// action in a running tunnel changes only the named peers, never that profile.
enum PeerChange: Codable {
    case connect(identity: String, hosts: [String: String])
    case disconnect(identity: String, peer: String)

    static let startOption = "QuantumCatManualSelection"

    func validatedPolicy(for local: String) throws -> OnDemand {
        guard case let .connect(identity, hosts) = self, identity == local,
              let selection = TunnelSelection(configuration: [
                  "identityID": identity, "peerIDs": Array(hosts.keys)
              ]) else { throw QCatError("Check the requested server identities.") }
        return try OnDemand(configuration: ["peerHosts": hosts], selection: selection)
    }
}

struct PeerChangeReply: Codable {
    let reports: [String: ConnectionReport]
    var stop = false
    var error: String?

    func shouldStop(after request: PeerChange) -> Bool {
        guard stop, error == nil, case let .disconnect(_, id) = request else { return false }
        return reports.memberIDs == [id]
    }
}
