import Combine
import Foundation
import NetworkExtension

@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .disconnected
    @Published private(set) var reports: [String: ConnectionReport] = [:]
    @Published private(set) var configuredIDs: [String] = []
    @Published private(set) var busy = false
    @Published var errorMessage: String?

    private var manager: NETunnelProviderManager?
    private var pathRequest = 0
    private var stopping = false
    #if DEBUG
    private var requestedTest = false
    #endif
    private var providerID: String { Bundle.main.bundleIdentifier! + ".PacketTunnel" }

    var idle: Bool { status == .invalid || status == .disconnected }
    var statusLabel: String {
        switch status {
        case .connecting: "Connecting"
        case .connected: "Connected"
        case .reasserting: "Reconnecting"
        case .disconnecting: "Disconnecting"
        default: "Disconnected"
        }
    }

    func label(for id: String) -> String {
        guard !idle, configuredIDs.contains(id) else { return "Disconnected" }
        guard status == .connected else { return statusLabel }
        guard let report = reports[id] else { return "Checking tunnel…" }
        guard report.available else { return report.path }
        return ["Connected", report.path, report.network].compactMap { $0 }.joined(separator: " · ")
    }

    private func selection(_ manager: NETunnelProviderManager) -> TunnelSelection? {
        guard let config = manager.protocolConfiguration as? NETunnelProviderProtocol,
              config.providerBundleIdentifier == providerID else { return nil }
        return TunnelSelection(configuration: config.providerConfiguration)
    }

    // Keep a running tunnel stoppable even when a pin is damaged or removed.
    // Only reuse inactive profiles with this device's identity and known pins.
    private func profile(for servers: [Peer], local: Peer) async throws -> NETunnelProviderManager? {
        #if targetEnvironment(simulator)
        // The simulator can exercise enrollment but has no usable packet VPN.
        return nil
        #else
        let known = Set(servers.map(\.peerID))
        let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
        let matches = profiles.filter { profile in
            guard let selection = selection(profile), selection.identity == local.peerID else { return false }
            return Set(selection.peers).isSubset(of: known) ||
                (profile.connection.status != .disconnected && profile.connection.status != .invalid)
        }
        return matches.first { $0.connection.status != .disconnected && $0.connection.status != .invalid }
            ?? matches.first
        #endif
    }

    private func adopt(_ profile: NETunnelProviderManager?) {
        manager = profile
        configuredIDs = profile.flatMap { selection($0)?.peers } ?? []
        readStatus()
    }

    func refresh(servers: [Peer], local: Peer) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            adopt(try await profile(for: servers, local: local))
        } catch {
            errorMessage = "Couldn’t read VPN settings. \(error.localizedDescription)"
        }
    }

    private func save(_ profile: NETunnelProviderManager, servers: [Peer], local: Peer, enable: Bool) async throws {
        guard let first = servers.first else { throw QCatError("Choose at least one server.") }
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = providerID
        config.serverAddress = first.address
        config.providerConfiguration = ["peerIDs": servers.map(\.peerID), "identityID": local.peerID]
        profile.protocolConfiguration = config
        profile.localizedDescription = servers.count == 1
            ? "QuantumCat · \(first.name)" : "QuantumCat · \(servers.count) servers"
        // Editing a disabled profile must not displace another VPN.
        if enable { profile.isEnabled = true }
        try await profile.saveToPreferences()
        try await profile.loadFromPreferences()
    }

    func connect(servers: [Peer], selected: Set<String>, local: Peer) async {
        guard idle, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let chosen = servers.filter { selected.contains($0.peerID) }
            guard chosen.count == selected.count, !chosen.isEmpty else { throw QCatError("Check the selected servers.") }
            let profile = try await profile(for: servers, local: local) ?? NETunnelProviderManager()
            adopt(profile)
            guard idle else { return }
            if Set(configuredIDs) != selected || !profile.isEnabled {
                try await save(profile, servers: chosen, local: local, enable: true)
                adopt(profile)
            }
            guard idle else { return }
            guard let current = selection(profile), current.identity == local.peerID,
                  Set(current.peers) == selected, profile.isEnabled else {
                throw QCatError("The VPN configuration changed. Review the selected servers and try again.")
            }
            stopping = false
            try profile.connection.startVPNTunnel()
            status = .connecting
        } catch {
            errorMessage = "Couldn’t start the VPN. \(error.localizedDescription)"
        }
    }

    func disconnect() {
        guard !idle, !busy, let manager else { return }
        stopping = true
        manager.connection.stopVPNTunnel()
        status = .disconnecting
        reports = [:]
        if manager.connection.status == .disconnected || manager.connection.status == .invalid {
            readStatus()
        }
    }

    func remove(server: Peer, servers: [Peer], local: Peer) async -> Bool {
        guard idle, !busy else { return false }
        busy = true
        defer { busy = false }
        do {
            adopt(try await profile(for: servers, local: local))
            guard idle else { throw QCatError("Disconnect the VPN before removing a pairing.") }
            if let manager, configuredIDs.contains(server.peerID) {
                let remaining = servers.filter { configuredIDs.contains($0.peerID) && $0.peerID != server.peerID }
                if remaining.isEmpty {
                    try await manager.removeFromPreferences()
                    adopt(nil)
                } else {
                    try await save(manager, servers: remaining, local: local, enable: false)
                    adopt(manager)
                }
            }
            try Pairing.removeServer(server)
            return true
        } catch {
            errorMessage = "Couldn’t remove this pairing. \(error.localizedDescription)"
            return false
        }
    }

    func statusChanged(_ notification: Notification) {
        guard let connection = notification.object as? NEVPNConnection,
              connection === manager?.connection else { return }
        readStatus()
    }

    private func readStatus() {
        let wasActive = !idle
        status = manager?.connection.status ?? .disconnected
        pathRequest += 1
        reports = [:]
        if status == .connected { pollPath() }
        guard idle, wasActive, let connection = manager?.connection else { return }
        guard !stopping else { stopping = false; return }
        let identifier = ObjectIdentifier(connection)
        connection.fetchLastDisconnectError { [weak self] error in
            Task { @MainActor in
                guard let self, self.idle, let current = self.manager?.connection,
                      ObjectIdentifier(current) == identifier else { return }
                self.errorMessage = error?.localizedDescription
                    ?? "The VPN disconnected. Check that qcat serve is running and this device is authorized."
            }
        }
    }

    // The transport path can change without a VPN status notification.
    // Never show a stale provider reply after a disconnect or profile change.
    func pollPath() {
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else { return }
        pathRequest += 1
        let request = pathRequest
        do {
            try session.sendProviderMessage(Data("status".utf8)) { [weak self] data in
                Task { @MainActor in
                    guard let self, self.pathRequest == request, self.status == .connected else { return }
                    guard let data, let reports = try? JSONDecoder().decode([String: ConnectionReport].self, from: data) else {
                        self.reports = [:]
                        return
                    }
                    self.reports = reports.filter { self.configuredIDs.contains($0.key) }
                    #if DEBUG
                    if self.reports.values.contains(where: { $0.available }) && !self.requestedTest && CommandLine.arguments.contains("--test-locked-renewal") {
                        self.requestedTest = true
                        try? session.sendProviderMessage(Data("test-renewal".utf8)) { _ in }
                    }
                    if !self.reports.isEmpty, CommandLine.arguments.contains("--usb-report") {
                        let url = URL.documentsDirectory.appendingPathComponent("tunnel-report.json")
                        // Keep the original single-server USB format. Never export peer IDs.
                        let values = self.configuredIDs.compactMap { self.reports[$0] }
                        let encoder = JSONEncoder()
                        let payload = values.count == 1 ? try? encoder.encode(values[0]) : try? encoder.encode(values)
                        try? payload?.write(to: url, options: [.atomic, .completeFileProtection])
                    }
                    #endif
                }
            }
        } catch {
            reports = [:]
        }
    }
}
