import Combine
import Foundation
import NetworkExtension

@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .disconnected
    @Published private(set) var report: ConnectionReport?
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
    var available: Bool { status == .connected && report?.available == true }
    private var connectionLabel: String {
        guard let report else { return "Checking tunnel…" }
        guard report.available else { return report.path }
        return ["Connected", report.path, report.network].compactMap { $0 }.joined(separator: " · ")
    }
    var statusLabel: String {
        switch status {
        case .connecting: "Connecting"
        case .connected: connectionLabel
        case .reasserting: "Reconnecting"
        case .disconnecting: "Disconnecting"
        default: "Disconnected"
        }
    }

    // Only adopt the exact configuration for this pair. Profiles provisioned
    // by other clients, earlier pairings or an administrator are left alone.
    private func profile(for server: Peer, local: Peer) async throws -> NETunnelProviderManager? {
        let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
        return profiles.first { profile in
            guard let config = profile.protocolConfiguration as? NETunnelProviderProtocol else { return false }
            return config.providerBundleIdentifier == providerID
                && config.providerConfiguration?["peerID"] as? String == server.peerID
                && config.providerConfiguration?["identityID"] as? String == local.peerID
        }
    }

    func refresh(server: Peer, local: Peer) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            manager = try await profile(for: server, local: local)
            readStatus()
        } catch {
            errorMessage = "Couldn’t read VPN settings. \(error.localizedDescription)"
        }
    }

    func connect(server: Peer, local: Peer) async {
        guard idle, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let saved = try await profile(for: server, local: local)
            let profile = saved ?? NETunnelProviderManager()
            if saved == nil {
                let config = NETunnelProviderProtocol()
                config.providerBundleIdentifier = providerID
                config.serverAddress = server.address
                config.providerConfiguration = ["peerID": server.peerID, "identityID": local.peerID]
                profile.protocolConfiguration = config
                profile.localizedDescription = "QuantumCat · \(server.name)"
            }
            if saved == nil || !profile.isEnabled {
                profile.isEnabled = true
                try await profile.saveToPreferences()
                try await profile.loadFromPreferences()
            }
            manager = profile
            readStatus()
            guard idle else { return }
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
        report = nil
        if manager.connection.status == .disconnected || manager.connection.status == .invalid {
            readStatus()
        }
    }

    func remove(server: Peer, local: Peer) async -> Bool {
        guard idle, !busy else { return false }
        busy = true
        defer { busy = false }
        do {
            manager = try await profile(for: server, local: local)
            readStatus()
            guard idle else {
                errorMessage = "Disconnect the VPN before removing this pairing."
                return false
            }
            if let manager { try await manager.removeFromPreferences() }
            manager = nil
            try Pairing.removeServer()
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
        report = nil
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
                    self.report = data.flatMap { try? JSONDecoder().decode(ConnectionReport.self, from: $0) }
                    #if DEBUG
                    if self.available && !self.requestedTest && CommandLine.arguments.contains("--test-locked-renewal") {
                        self.requestedTest = true
                        try? session.sendProviderMessage(Data("test-renewal".utf8)) { _ in }
                    }
                    if let data, self.report != nil, CommandLine.arguments.contains("--usb-report") {
                        let url = URL.documentsDirectory.appendingPathComponent("tunnel-report.json")
                        try? data.write(to: url, options: [.atomic, .completeFileProtection])
                    }
                    #endif
                }
            }
        } catch {
            report = nil
        }
    }
}
