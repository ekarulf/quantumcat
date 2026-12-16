import Combine
import Foundation
import NetworkExtension

private extension NEVPNStatus {
    var idle: Bool { self == .invalid || self == .disconnected }
}

@MainActor
final class TunnelController: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .disconnected
    @Published private(set) var reports: [String: ConnectionReport] = [:]
    @Published private(set) var configuredIDs: [String] = []
    @Published private(set) var onDemandEnabled = false
    @Published private(set) var busy = false
    @Published var errorMessage: String?

    private var manager: NETunnelProviderManager?
    private var pathRequest = 0
    private var pathRequestStarted: ContinuousClock.Instant?
    private var stopping = false
    private var pendingRepairIdentity: String?
    #if DEBUG
    private var requestedTest = false
    #endif
    private var providerID: String { Bundle.main.bundleIdentifier! + ".PacketTunnel" }

    var idle: Bool { status.idle }
    var needsRuleRepair: Bool {
        guard onDemandEnabled else { return false }
        guard let manager, let saved = selection(manager),
              let config = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let policy = try? OnDemand(configuration: config.providerConfiguration, selection: saved)
        else { return true }
        return !policy.matches(manager)
    }

    var hasLegacyRoutes: Bool {
        guard !idle, let config = manager?.protocolConfiguration as? NETunnelProviderProtocol else { return false }
        return config.providerConfiguration?["peerHosts"] == nil
    }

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
        if idle && onDemandEnabled && configuredIDs.contains(id) {
            return needsRuleRepair ? "Check On Demand settings" : "On Demand"
        }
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

    // A stale selection still belongs to this device. Connect replaces it with
    // the checked, paired servers instead of creating another VPN profile.
    private func loadProfile(for local: Peer, pruningTo trusted: [Peer]? = nil) async throws -> NETunnelProviderManager? {
        #if targetEnvironment(simulator)
        // The simulator can exercise enrollment but has no usable packet VPN.
        return nil
        #else
        let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
        let matches = profiles.filter { selection($0)?.identity == local.peerID }
        // An active tunnel must stay stoppable even with missing pins.
        if let active = matches.first(where: { !$0.connection.status.idle }) { return active }
        var kept: [NETunnelProviderManager] = []
        for profile in matches {
            // Settings may have started a tunnel while saving a previous profile.
            guard profile.connection.status.idle else { return profile }
            if let trusted, let remaining = selection(profile)?.reconciledServers(local: local, trusted: trusted) {
                if remaining.isEmpty {
                    try await profile.removeFromPreferences()
                    continue
                }
                try await save(profile, servers: remaining, local: local, enable: false)
            }
            kept.append(profile)
        }
        return kept.first(where: \.isEnabled) ?? kept.first
        #endif
    }

    private func adopt(_ profile: NETunnelProviderManager?) {
        manager = profile
        onDemandEnabled = profile?.isEnabled == true && profile?.isOnDemandEnabled == true
        configuredIDs = profile.flatMap { selection($0)?.peers } ?? []
        readStatus()
    }

    #if os(iOS)
    // A shortcut owns its own controller. Never edit preferences or enroll
    // a new key while resolving a Shortcuts parameter.
    func shortcutServers() async throws -> [Peer] {
        let (local, pins) = try await Task.detached { () throws -> (Peer, [Peer]) in
            guard let key = try DeviceIdentity.load(in: Pairing.directory()) else {
                throw QCatError("Open QuantumCat and pair a server first.")
            }
            let suffixes = Set(UserDefaults.standard.stringArray(forKey: "server.hostnameSuffixes") ?? [])
            return try (Pairing.descriptor(for: key), OnDemand.distinguish(Pairing.loadServers(), suffixed: suffixes))
        }.value
        guard let profile = try await loadProfile(for: local), profile.isEnabled, profile.isOnDemandEnabled
        else { throw QCatError("Enable VPN On Demand in QuantumCat first.") }
        let servers = try ServerReadiness.selected(in: profile, pins: pins, identity: local.peerID)
        adopt(profile)
        return servers
    }

    func waitForServer(_ peer: Peer) async throws {
        guard let manager, configuredIDs.contains(peer.peerID), onDemandEnabled, !needsRuleRepair
        else { throw QCatError("Review the selected servers in QuantumCat.") }
        try Task.checkCancellation()
        let began = ContinuousClock.now
        let deadline = began + .seconds(24)
        let connection = manager.connection
        var awaitingStart = connection.status == .disconnected
        if awaitingStart { try connection.startVPNTunnel() }

        // Shortcuts can run without a foreground view to observe VPN status.
        // Connecting a different peer is insufficient to declare success.
        while ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(250))
            if connection.status != status { readStatus() }
            // The status change may arrive after startVPNTunnel returns.
            if awaitingStart && status == .disconnected && ContinuousClock.now < began + .seconds(3) { continue }
            awaitingStart = false
            switch status {
            case .connected:
                if let report = reports[peer.peerID] {
                    if report.path == "Unavailable" { throw QCatError("This server is unavailable.") }
                    if report.available, try await ServerReadiness.check(peer, until: deadline),
                       connection.status == .connected { return }
                }
                pollPath()
            case .connecting, .reasserting: continue
            default: throw QCatError("The VPN stopped. Check the connection in QuantumCat.")
            }
        }
        throw QCatError("Timed out waiting for the server. Check its status in QuantumCat.")
    }
    #endif

    func refresh(servers: [Peer]?, local: Peer) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        // nil means a failed load. Only a complete load can authorize pruning,
        // including the empty list after discarding the last pin.
        let trusted = pendingRepairIdentity == local.peerID ? servers : nil
        do {
            adopt(try await loadProfile(for: local, pruningTo: trusted))
            if trusted != nil, idle { pendingRepairIdentity = nil }
        } catch {
            errorMessage = "Couldn’t \(trusted == nil ? "read" : "update") VPN settings. \(error.localizedDescription)"
        }
    }

    private func save(_ profile: NETunnelProviderManager, servers: [Peer], local: Peer, enable: Bool,
                      onDemand: Bool? = nil) async throws {
        guard let first = servers.first else { throw QCatError("Choose at least one server.") }
        let config = NETunnelProviderProtocol()
        config.providerBundleIdentifier = providerID
        config.serverAddress = first.address
        let policy = try OnDemand(servers: servers)
        config.providerConfiguration = [
            "peerIDs": servers.map(\.peerID), "identityID": local.peerID, "peerHosts": policy.hosts
        ]
        let enableRules = onDemand ?? (profile.isEnabled && profile.isOnDemandEnabled)
        profile.protocolConfiguration = config
        policy.apply(to: profile, enabled: enableRules)
        profile.localizedDescription = servers.count == 1
            ? "QuantumCat · \(first.name)" : "QuantumCat · \(servers.count) servers"
        // Editing a disabled profile must not displace another VPN.
        if enable { profile.isEnabled = true }
        try await profile.saveToPreferences()
        do {
            try await profile.loadFromPreferences()
            if !enableRules || policy.verifyOrDisable(profile, selection: selection(profile), identity: local.peerID) {
                return
            }
        } catch {
            guard enableRules else { throw error }
            policy.apply(to: profile, enabled: false)
        }
        do {
            try await saveDisabledRules(profile)
        } catch {
            throw QCatError("Couldn’t verify or turn off VPN On Demand. Check the VPN settings on this device. \(error.localizedDescription)")
        }
        throw QCatError("The saved VPN rules couldn’t be verified. VPN On Demand was turned off.")
    }

    private func saveDisabledRules(_ profile: NETunnelProviderManager) async throws {
        try await profile.saveToPreferences()
        try await profile.loadFromPreferences()
        guard !profile.isOnDemandEnabled else { throw QCatError("On Demand is still enabled.") }
    }

    // Save rules without dialing. A later connection by name can start the extension
    // through the system even if the app has quit. Turning the feature off must
    // work even if a selected peer can no longer be loaded.
    @discardableResult
    func setOnDemand(_ enabled: Bool, servers: [Peer], selected: Set<String>, local: Peer) async -> Bool {
        // Allow opt-out before disconnecting. A background connection could
        // otherwise start the tunnel again before the user can disable it.
        guard !busy, !enabled || idle else { return false }
        busy = true
        defer { busy = false }
        do {
            let existing = try await loadProfile(for: local)
            adopt(existing)
            if enabled {
                guard idle else { throw QCatError("Disconnect the VPN before enabling On Demand.") }
                let chosen = servers.filter { selected.contains($0.peerID) }
                guard chosen.count == selected.count, !chosen.isEmpty else {
                    throw QCatError("Check the selected servers.")
                }
                let profile = existing ?? NETunnelProviderManager()
                try await save(profile, servers: chosen, local: local, enable: true, onDemand: true)
                adopt(profile)
            } else if let profile = existing {
                profile.isOnDemandEnabled = false
                profile.onDemandRules = nil
                try await saveDisabledRules(profile)
                adopt(profile)
            }
            return true
        } catch {
            if let current = try? await loadProfile(for: local) { adopt(current) }
            errorMessage = "Couldn’t update VPN On Demand. \(error.localizedDescription)"
            return false
        }
    }

    func connect(servers: [Peer], selected: Set<String>, local: Peer) async {
        guard idle, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let chosen = servers.filter { selected.contains($0.peerID) }
            guard chosen.count == selected.count, !chosen.isEmpty else { throw QCatError("Check the selected servers.") }
            let profile = try await loadProfile(for: local) ?? NETunnelProviderManager()
            adopt(profile)
            guard idle else { return }
            var needsUpdate = Set(configuredIDs) != selected || !profile.isEnabled
            let saved = (profile.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
            let policy = try OnDemand(servers: chosen)
            if saved?["peerHosts"] as? [String: String] != policy.hosts { needsUpdate = true }
            if needsUpdate && onDemandEnabled {
                throw QCatError("Turn off On Demand before changing the selected servers.")
            }
            if needsUpdate {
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
        if manager.connection.status.idle { readStatus() }
    }

    func discard(_ pin: RejectedServerPin, local: Peer?) async throws {
        guard idle, !busy else { throw QCatError("Disconnect the VPN before removing a pairing.") }
        busy = true
        defer { busy = false }
        if let local {
            adopt(try await loadProfile(for: local))
            guard idle else { throw QCatError("Disconnect the VPN before removing a pairing.") }
        }
        try await Task.detached { try Pairing.discardRejectedServer(pin) }.value
        pendingRepairIdentity = local?.peerID
    }

    func remove(server: Peer, servers: [Peer], local: Peer) async -> Bool {
        guard idle, !busy else { return false }
        busy = true
        defer { busy = false }
        do {
            let remaining = servers.filter { $0.peerID != server.peerID }
            adopt(try await loadProfile(for: local, pruningTo: remaining))
            guard idle else { throw QCatError("Disconnect the VPN before removing a pairing.") }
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
        pathRequestStarted = nil
        reports = [:]
        if status == .connected { pollPath() }
        guard idle, wasActive, let connection = manager?.connection else { return }
        guard !stopping else { stopping = false; return }
        let identifier = ObjectIdentifier(connection)
        connection.fetchLastDisconnectError { [weak self] error in
            guard let error else { return }
            Task { @MainActor in
                guard let self, self.idle, let current = self.manager?.connection,
                      ObjectIdentifier(current) == identifier else { return }
                self.errorMessage = error.localizedDescription
            }
        }
    }

    // Provider message time includes scheduling and IPC. Only the extension
    // measures RTT, and only its one-second echo timeout counts as loss.
    func ping6(_ id: String) async -> Ping6Result {
        guard !Task.isCancelled, status == .connected, configuredIDs.contains(id),
              reports[id]?.available == true,
              let session = manager?.connection as? NETunnelProviderSession,
              let request = try? JSONEncoder().encode(Ping6Request(ping6: id)) else { return .unavailable }
        let (stream, response) = AsyncStream<Double>.makeStream()
        do {
            try session.sendProviderMessage(request) { data in
                if let data, let result = try? JSONDecoder().decode(Double.self, from: data) {
                    response.yield(result)
                }
                response.finish()
            }
        } catch {
            return .unavailable
        }
        // A provider that stops or fails to answer must not stall the chart.
        let watchdog = Task {
            try await Task.sleep(for: .seconds(3))
            response.finish()
        }
        defer { watchdog.cancel() }
        var answers = stream.makeAsyncIterator()
        let value = await answers.next()
        guard !Task.isCancelled, status == .connected, manager?.connection === session,
              configuredIDs.contains(id) else { return .unavailable }
        return Ping6Result(value)
    }

    // The transport path can change without a VPN status notification.
    // Never show a stale provider reply after a disconnect or profile change.
    func pollPath() {
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else { return }
        // Fast polling from Shortcuts must not invalidate every slow reply.
        if let started = pathRequestStarted {
            guard ContinuousClock.now >= started + .seconds(3) else { return }
            reports = [:]
        }
        pathRequestStarted = .now
        pathRequest += 1
        let request = pathRequest
        do {
            try session.sendProviderMessage(Data("status".utf8)) { [weak self] data in
                Task { @MainActor in
                    guard let self, self.pathRequest == request, self.status == .connected else { return }
                    self.pathRequestStarted = nil
                    guard let data, let reports = try? JSONDecoder().decode([String: ConnectionReport].self, from: data) else {
                        self.reports = [:]
                        return
                    }
                    self.reports = reports.filter { self.configuredIDs.contains($0.key) }
                    #if DEBUG && os(iOS)
                    if self.reports.values.contains(where: { $0.available }) && !self.requestedTest && CommandLine.arguments.contains("--test-locked-renewal") {
                        self.requestedTest = true
                        try? session.sendProviderMessage(Data("test-renewal".utf8)) { _ in }
                    }
                    if !self.reports.isEmpty, CommandLine.arguments.contains("--usb-report") {
                        let url = URL.documentsDirectory.appendingPathComponent("tunnel-report.json")
                        // Keep the original USB format. Omit peer IDs and local transport details.
                        let values = self.configuredIDs.compactMap { self.reports[$0]?.usbReport }
                        let encoder = JSONEncoder()
                        let payload = values.count == 1 ? try? encoder.encode(values[0]) : try? encoder.encode(values)
                        try? payload?.write(to: url, options: [.atomic, .completeFileProtection])
                    }
                    #endif
                }
            }
        } catch {
            pathRequestStarted = nil
            reports = [:]
        }
    }
}
