import Foundation

// Report only transport health. No peer addresses, keys or application data.
struct ConnectionReport: Codable {
    let path: String
    let network: String?
    let lastRenewal: Date?
    let usingEnclave: Bool
    #if DEBUG
    var directAttempts: Int64?
    var outboundTCPSYNs: Int?
    // Resolver counts cover the entire tunnel, even with multiple peers.
    var resolver: ResolverCounts?

    struct ResolverCounts: Codable {
        var packets = 0
        var rejected = 0
        var aQueries = 0
        var aaaaQueries = 0
        var otherQueries = 0
        var aaaaAnswers = 0
        var writeFailures = 0
    }
    #endif

    var available: Bool {
        switch path {
        case "Direct", "DERP relay", "Peer relay", "Idle": true
        default: false
        }
    }
}

// The old profile used a single peerID. Profiles carry references only.
// PacketSession resolves every reference to a separately verified local pin.
struct TunnelSelection {
    let identity: String
    let peers: [String]

    init?(configuration: [String: Any]?) {
        guard let configuration, let identity = configuration["identityID"] as? String else { return nil }
        let peers: [String]
        if let list = configuration["peerIDs"] as? [String] {
            peers = list
        } else if configuration["peerIDs"] == nil, let peer = configuration["peerID"] as? String {
            peers = [peer]
        } else {
            return nil
        }
        guard !peers.isEmpty, Set(peers).count == peers.count, !peers.contains(identity),
              ([identity] + peers).allSatisfy({ id in
                  id.utf8.count == 58 && id.hasPrefix("qpeer:") &&
                  id.utf8.dropFirst(6).allSatisfy { (65...90).contains($0) || (50...55).contains($0) }
              }) else { return nil }
        self.identity = identity
        self.peers = peers
    }

    // Keep the saved order and selection. Only verified pins supply metadata.
    // nil leaves the profile alone, while an empty list removes it.
    func reconciledServers(local: Peer, trusted: [Peer]) -> [Peer]? {
        guard identity == local.peerID else { return nil }
        let remaining = peers.compactMap { id in trusted.first { $0.peerID == id } }
        return remaining.count == peers.count ? nil : remaining
    }
}
