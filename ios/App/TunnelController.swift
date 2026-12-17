import Combine
import Foundation
import NetworkExtension

private extension NEVPNStatus {
    var idle: Bool { self == .invalid || self == .disconnected }
}

// Freeze the exact hosts in the confirmation, even if focus or VPN status changes.
struct ConnectionApproval {
    enum Action { case start, add, onDemand }
    let action: Action
    let targets: [Peer]

    var title: String {
        if action == .onDemand { return "Enable VPN On Demand?" }
        if let only = targets.first, targets.count == 1 { return "Connect to \(only.effectiveName)?" }
        return "Connect to \(targets.count) servers?"
    }

    var message: String {
        let names = targets.map(\.hostname).joined(separator: "\n")
        let effect: String
        switch action {
        case .start:
            effect = "Starting QuantumCat may disconnect another VPN. Any paused VPN On Demand rules will resume."
        case .add:
            effect = "Your other server connections will stay open."
        case .onDemand:
            effect = "When an app uses one of these names or a subdomain, the VPN can connect all listed servers. This may disconnect another VPN."
        }
        return "\(names)\n\n\(effect) All apps on this device can reach the connected servers’ published ports."
    }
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
    // A single NETunnelProviderSession can survive a stop and restart.
    private var connectionGeneration = 0
    private var pathRequest = 0
    private var pathRequestStarted: ContinuousClock.Instant?
    private var stopping = false
    private var pendingRepairIdentity: String?
    #if DEBUG
    private var requestedTest = false
    #endif
    private var providerID: String { Bundle.main.bundleIdentifier! + ".PacketTunnel" }

    var idle: Bool { status.idle }
    // Both apps can change peers without resaving the profile. On relaunch,
    // learn the actual membership from the extension before allowing edits.
    @Published private var startingIDs: Set<String>?
    var liveSelectionKnown: Bool { status == .connected && !reports.isEmpty }
    var canChangePeers: Bool { !busy && (idle || liveSelectionKnown) }
    var canConnect: Bool { canChangePeers && !hasLegacyRoutes }
    var activeIDs: Set<String> {
        guard !idle else { return [] }
        if status == .connecting { return startingIDs ?? [] }
        return reports.memberIDs
    }
    var onDemandPaused: Bool { onDemandEnabled && manager?.isEnabled == false }
    var needsRuleRepair: Bool {
        guard onDemandEnabled, !onDemandPaused else { return false }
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
            if onDemandPaused { return "On Demand paused" }
            return needsRuleRepair ? "Check On Demand settings" : "On Demand"
        }
        if (status == .connected && !liveSelectionKnown) || (status == .connecting && startingIDs == nil)
            || status == .reasserting || status == .disconnecting { return "Checking tunnel…" }
        if status == .connected && reports[id]?.isMember == false { return "Unavailable" }
        guard !idle, activeIDs.contains(id) else { return "Disconnected" }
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
    // the requested paired servers instead of creating another VPN profile.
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
        onDemandEnabled = profile?.isOnDemandEnabled == true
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
        guard let manager, let identity = selection(manager)?.identity
        else { throw QCatError("Review the selected servers in QuantumCat.") }
        let request = try ServerReadiness.request(for: peer, in: manager, identity: identity)
        try Task.checkCancellation()
        let began = ContinuousClock.now
        let deadline = began + .seconds(24)
        let connection = manager.connection
        var awaitingStart = connection.status == .disconnected
        var canAddMissing = !awaitingStart
        if awaitingStart { try startManual(request, using: connection) }

        // Shortcuts can run without a foreground view to observe VPN status.
        // Connecting a different peer is insufficient to declare success.
        while ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(250))
            if connection.status != status { readStatus() }
            // The status change may arrive after startTunnel returns.
            if awaitingStart && status == .disconnected && ContinuousClock.now < began + .seconds(3) { continue }
            awaitingStart = false
            switch status {
            case .connected:
                // A running tunnel may contain only a manual subset. Ask
                // once, never undo a later disconnect while waiting.
                if liveSelectionKnown, canAddMissing {
                    canAddMissing = false
                    if !activeIDs.contains(peer.peerID) {
                        await changePeers(request, until: deadline)
                        if let errorMessage { throw QCatError(errorMessage) }
                    }
                }
                if let report = reports[peer.peerID] {
                    guard report.isMember else { throw QCatError("This server is unavailable.") }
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
            ? "QuantumCat · \(first.effectiveName)" : "QuantumCat · \(servers.count) servers"
        // Editing a disabled profile must not displace another VPN.
        if enable { profile.isEnabled = true }
        try await persist(profile, verifying: enableRules ? policy : nil, identity: local.peerID)
    }

    private func persist(_ profile: NETunnelProviderManager, verifying policy: OnDemand?, identity: String) async throws {
        try await profile.saveToPreferences()
        do {
            try await profile.loadFromPreferences()
            guard let policy else { return }
            if policy.verifyOrDisable(profile, selection: selection(profile), identity: identity) {
                return
            }
        } catch {
            guard let policy else { throw error }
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

    func approve(_ request: ConnectionApproval, servers: [Peer], local: Peer) async {
        guard canConnect, idle == (request.action != .add) else {
            errorMessage = "The VPN status changed. Check the connection and try again."
            return
        }
        let ids = Set(request.targets.map(\.peerID))
        guard !ids.isEmpty, request.targets.allSatisfy({ target in
            servers.contains { $0.peerID == target.peerID && $0.hostname == target.hostname }
        }) else {
            errorMessage = "The server list changed. Review the hostnames and try again."
            return
        }
        if request.action == .onDemand {
            await setOnDemand(true, servers: servers, selected: ids, local: local)
        } else {
            let pending = ids.subtracting(activeIDs)
            if !pending.isEmpty { await connect(servers: servers, selected: pending, local: local) }
        }
    }

    private func startManual(_ request: PeerChange, using connection: NEVPNConnection) throws {
        guard let session = connection as? NETunnelProviderSession else {
            throw QCatError("The QuantumCat tunnel provider is unavailable.")
        }
        try session.startTunnel(options: [PeerChange.startOption: try JSONEncoder().encode(request)])
    }

    private func connect(servers: [Peer], selected: Set<String>, local: Peer) async {
        if status == .connected {
            let chosen = servers.filter { selected.contains($0.peerID) }
            guard chosen.count == selected.count, !chosen.isEmpty else { return }
            do {
                let hosts = try OnDemand(servers: chosen).hosts
                await changePeers(.connect(identity: local.peerID, hosts: hosts))
            } catch { errorMessage = error.localizedDescription }
            return
        }
        guard idle, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let chosen = servers.filter { selected.contains($0.peerID) }
            guard chosen.count == selected.count, !chosen.isEmpty else { throw QCatError("Check the selected servers.") }
            let profile = try await loadProfile(for: local) ?? NETunnelProviderManager()
            adopt(profile)
            guard idle else { return }
            let policy = try OnDemand(servers: chosen)
            if onDemandEnabled {
                // One manual start must never replace a user's automatic
                // triggers, or silently bring up the whole On Demand group.
                if !profile.isEnabled {
                    // Another VPN can disable this profile without removing
                    // its rules. Re-enable only the verified saved selection.
                    let automatic = try OnDemand(servers: servers.filter { configuredIDs.contains($0.peerID) })
                    guard automatic.matchesRules(profile) else {
                        throw QCatError("Check the saved servers or turn off VPN On Demand before connecting.")
                    }
                    profile.isEnabled = true
                    try await persist(profile, verifying: automatic, identity: local.peerID)
                    adopt(profile)
                    guard idle else { return }
                }
                let change = PeerChange.connect(identity: local.peerID, hosts: policy.hosts)
                stopping = false
                try startManual(change, using: profile.connection)
                startingIDs = selected
                status = .connecting
                return
            }
            let saved = (profile.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
            if !profile.isEnabled || Set(configuredIDs) != selected || saved?["peerHosts"] as? [String: String] != policy.hosts {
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
            startingIDs = selected
            status = .connecting
        } catch {
            errorMessage = "Couldn’t start the VPN. \(error.localizedDescription)"
        }
    }

    func disconnect(peerID: String) async {
        guard let manager, let local = selection(manager)?.identity else { return }
        await changePeers(.disconnect(identity: local, peer: peerID))
    }

    private func providerReply(to message: Data, via session: NETunnelProviderSession,
                               until deadline: ContinuousClock.Instant) async throws -> Data? {
        let (stream, response) = AsyncStream<Data>.makeStream()
        try session.sendProviderMessage(message) { data in
            if let data { response.yield(data) }
            response.finish()
        }
        let watchdog = Task {
            try await Task.sleep(until: deadline, clock: .continuous)
            response.finish()
        }
        defer { watchdog.cancel() }
        var iterator = stream.makeAsyncIterator()
        let data = await iterator.next()
        return ContinuousClock.now < deadline ? data : nil
    }

    // Only the provider can decide that the requested peer is the last one.
    // A stale snapshot in the app must never tear down another live session.
    private func changePeers(_ change: PeerChange, until limit: ContinuousClock.Instant? = nil) async {
        guard !busy, liveSelectionKnown,
              let session = manager?.connection as? NETunnelProviderSession, session.status == .connected else { return }
        let generation = connectionGeneration
        let connectedDate = session.connectedDate
        busy = true
        defer { busy = false }
        do {
            let timeout = ContinuousClock.now + .seconds(8)
            let deadline = min(limit ?? timeout, timeout)
            guard ContinuousClock.now < deadline, !Task.isCancelled else { return }
            let data = try await providerReply(to: JSONEncoder().encode(change), via: session, until: deadline)
            guard !Task.isCancelled, manager?.connection === session, status == .connected,
                  session.status == .connected, connectionGeneration == generation,
                  session.connectedDate == connectedDate else { return }
            // Invalidate a status request sent before or during this edit.
            pathRequest += 1
            pathRequestStarted = nil
            guard let data,
                  let reply = try? JSONDecoder().decode(PeerChangeReply.self, from: data) else {
                pollPath()
                throw QCatError("The VPN didn’t confirm the change. Check the server status and try again.")
            }
            reports = reply.reports
            if let error = reply.error { throw QCatError(error) }
            if reply.shouldStop(after: change) { stopTunnel() }
        } catch { errorMessage = error.localizedDescription }
    }

    func disconnect() {
        guard !busy else { return }
        stopTunnel()
    }

    private func stopTunnel() {
        guard !idle, let manager else { return }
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

    enum PairingEdit {
        case useCloud(Peer)
        case rename(String?)
    }

    func removalRestriction(_ pin: Peer) -> String? {
        PairingPolicy.editRestriction(pin, changesSelection: true, idle: idle,
                                      active: liveSelectionKnown ? activeIDs : nil,
                                      saved: configuredIDs, onDemand: onDemandEnabled)
    }

    // Re-read preferences before editing, including when the user confirmed
    // a dialog that was open across a connection or On Demand change.
    private func editableProfile(for pin: Peer, local: Peer,
                                 changesSelection: Bool) async throws -> NETunnelProviderManager? {
        let profile = try await loadProfile(for: local)
        try Task.checkCancellation()
        let inactive = idle && profile?.connection.status.idle != false
        var members: Set<String>?
        // A Shortcut can add a peer between polls without restarting the VPN.
        // Never authorize a file change from the UI's cached membership.
        if !inactive, status == .connected, let session = manager?.connection as? NETunnelProviderSession,
           session.status == .connected, profile?.connection.status == .connected,
           let started = session.connectedDate, profile?.connection.connectedDate == started {
            let generation = connectionGeneration
            let data = try await providerReply(to: Data("status".utf8), via: session, until: .now + .seconds(3))
            try Task.checkCancellation()
            if manager?.connection === session, generation == connectionGeneration,
               status == .connected, session.status == .connected, session.connectedDate == started,
               let current = PairingPolicy.liveReports(data) {
                pathRequest += 1
                pathRequestStarted = nil
                reports = current
                members = current.memberIDs
            }
        }
        if let reason = PairingPolicy.editRestriction(
            pin, changesSelection: changesSelection, idle: inactive,
            active: members, saved: profile.flatMap(selection)?.peers ?? [],
            onDemand: profile?.isOnDemandEnabled == true
        ) { throw QCatError(reason) }
        return profile
    }

    func edit(_ pin: Peer, change: PairingEdit, servers: [Peer], local: Peer) async throws -> [Peer] {
        guard !busy, pin.id != local.id else {
            throw QCatError("Check the server and VPN status, then try again.")
        }
        var candidate = pin
        switch change {
        case .useCloud(let copy):
            guard copy.id == pin.id else { throw QCatError("Verify the new server separately.") }
            candidate = copy
            candidate.localName = pin.localName
        case .rename(let alias):
            candidate.localName = try Pairing.normalizedLocalName(alias ?? "")
        }
        #if os(iOS)
        // Preserve other servers' names even if the replacement sorts first.
        let suffixes = Set(servers.filter(\.needsHostnameSuffix).map(\.id))
        candidate = OnDemand.distinguish(servers.filter { $0.id != pin.id } + [candidate],
                                         suffixed: suffixes).last ?? candidate
        #endif
        busy = true
        defer { busy = false }
        let profile = try await editableProfile(for: pin, local: local, changesSelection: pin.hostname != candidate.hostname)
        let saved = profile.flatMap(selection)?.peers ?? []
        let rename = saved.contains(pin.id) && pin.hostname != candidate.hostname
        var updated: [Peer]
        switch change {
        case .useCloud(let copy): updated = try Pairing.replaceServer(pin, with: copy)
        case .rename: updated = try Pairing.renameServer(pin, to: candidate.localName)
        }
        #if os(iOS)
        updated = OnDemand.distinguish(updated.filter { $0.id != pin.id } + [candidate],
                                       suffixed: suffixes)
        #endif
        if rename, let profile {
            // Refresh the saved manual start too. A stale hostname would
            // prevent the extension from starting via System Settings.
            let chosen = saved.compactMap { id in updated.first { $0.id == id } }
            do {
                try await save(profile, servers: chosen, local: local, enable: false, onDemand: false)
                adopt(profile)
            } catch {
                errorMessage = "The pairing was updated. Connect from QuantumCat to refresh the saved VPN hostname. \(error.localizedDescription)"
            }
        }
        return updated
    }

    func remove(server: Peer, servers: [Peer], local: Peer) async -> Bool {
        guard !busy else { return false }
        busy = true
        defer { busy = false }
        do {
            let profile = try await editableProfile(for: server, local: local, changesSelection: true)
            if profile.flatMap(selection)?.peers.contains(server.id) == true {
                let remaining = servers.filter { $0.peerID != server.peerID }
                adopt(try await loadProfile(for: local, pruningTo: remaining))
                guard idle else { throw QCatError("Disconnect the VPN before removing a pairing.") }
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
        connectionGeneration += 1
        let wasActive = !idle
        status = manager?.connection.status ?? .disconnected
        if status != .connecting { startingIDs = nil }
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
        guard !Task.isCancelled, status == .connected, activeIDs.contains(id),
              reports[id]?.available == true,
              let session = manager?.connection as? NETunnelProviderSession,
              let request = try? JSONEncoder().encode(Ping6Request(ping6: id)) else { return .unavailable }
        let generation = connectionGeneration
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
              generation == connectionGeneration, activeIDs.contains(id) else { return .unavailable }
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
                    guard let reports = PairingPolicy.liveReports(data) else {
                        self.reports = [:]
                        return
                    }
                    self.reports = reports
                    #if DEBUG && os(iOS)
                    if self.reports.values.contains(where: { $0.available }) && !self.requestedTest && CommandLine.arguments.contains("--test-locked-renewal") {
                        self.requestedTest = true
                        try? session.sendProviderMessage(Data("test-renewal".utf8)) { _ in }
                    }
                    if !self.reports.isEmpty, CommandLine.arguments.contains("--usb-report") {
                        let url = URL.documentsDirectory.appendingPathComponent("tunnel-report.json")
                        // Keep the original USB format. Omit peer IDs and local transport details.
                        let added = Set(self.reports.keys).subtracting(self.configuredIDs).sorted()
                        let values = (self.configuredIDs + added).compactMap { self.reports[$0]?.usbReport }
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
