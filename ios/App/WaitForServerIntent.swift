import AppIntents
import CryptoKit
import Foundation

// Store a reference to this pairing in Shortcuts. Reusing a hostname for a
// different server must never silently retarget an existing shortcut.
struct ShortcutServer: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "QuantumCat Server"
    static let defaultQuery = ShortcutServerQuery()
    let id: String
    let hostname: String
    var displayRepresentation: DisplayRepresentation { .init(title: "\(hostname)") }

    init(_ peer: Peer) {
        hostname = peer.hostname
        id = SHA256.hash(data: Data("\(peer.peerID)\0\(hostname)".utf8)).map {
            String(format: "%02x", $0)
        }.joined()
    }
}

struct ShortcutServerQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [ShortcutServer] {
        let choices = try await suggestedEntities()
        return identifiers.compactMap { id in choices.first { $0.id == id } }
    }

    func suggestedEntities() async throws -> [ShortcutServer] {
        try await TunnelController().shortcutServers().map(ShortcutServer.init)
    }
}

struct WaitForServerIntent: AppIntent {
    static let title: LocalizedStringResource = "Wait for QuantumCat Server"
    static let description = IntentDescription(
        "Connect this server without interrupting other servers, then wait until it’s reachable. Enable VPN On Demand in QuantumCat first."
    )
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @Parameter(title: "Server") var server: ShortcutServer
    static var parameterSummary: some ParameterSummary { Summary("Wait for \(\.$server)") }

    @MainActor
    func perform() async throws -> some IntentResult {
        let tunnel = TunnelController()
        let peers = try await tunnel.shortcutServers()
        guard let peer = peers.first(where: { ShortcutServer($0).id == server.id }) else {
            throw QCatError("Select this server in QuantumCat and enable VPN On Demand.")
        }
        try await tunnel.waitForServer(peer)
        return .result()
    }
}
