import Foundation

// One snapshot from the Go bridge. State also covers idle and recovery,
// independently of the transport's selected send path.
struct SessionStatus: Decodable {
    let state: String
    let transport: TransportStatus?
}

struct TransportStatus: Codable {
    let path: String
    let publicKey: String
    let currentAddress: String?
    let relay: String?
    let peerRelay: String?
    let active: Bool
    let rxBytes: Int64
    let txBytes: Int64
    // The bridge uses Unix seconds. ConnectionReport.lastRenewal retains
    // the original Swift Date encoding for compatibility with older providers.
    let lastWrite: TimeInterval?
    let lastHandshake: TimeInterval?
    let inMagicSock: Bool
    let inEngine: Bool
    let localAddresses: [String]?
    let localRelay: String?
}

struct ConnectionReport: Codable {
    let path: String
    let network: String?
    let lastRenewal: Date?
    let usingEnclave: Bool
    // Local app-to-provider messages only. Older providers omit this field.
    var transport: TransportStatus?
    // A session with a temporarily unavailable path still owns its route.
    // Older extensions report only a path.
    var participating: Bool?
    var isMember: Bool { participating ?? (path != "Unavailable") }
    #if DEBUG
    var usbReport: Self {
        var report = self
        report.transport = nil
        report.participating = nil
        return report
    }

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

extension Dictionary where Key == String, Value == ConnectionReport {
    // A failed peer can still have a report. It can be retried and must
    // not keep the last working server from stopping the tunnel.
    var memberIDs: Set<String> { Set(compactMap { $0.value.isMember ? $0.key : nil }) }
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
