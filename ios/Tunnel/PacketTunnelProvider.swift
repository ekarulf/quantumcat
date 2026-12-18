import Foundation
import Network
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    // Only control modifies state, delivers packets to the system or completes a start.
    private let control = DispatchQueue(label: "qcat.control")
    private let readers = DispatchQueue(label: "qcat.receive", attributes: .concurrent)
    private let closing = DispatchGroup()
    private var active: PacketGroup?
    private var dns: TunnelDNS?
    private var pending: ((Error?) -> Void)?
    // A startup deadline belongs to one connection attempt. Reopening it
    // during a handoff keeps the deadline, a new user request gets its own.
    private var attempts: [String: UUID] = [:]
    private var starting: Set<String> { Set(attempts.keys) }
    private var ready = Set<String>()
    private var installed = Set<String>()
    private var pinging = Set<UInt64>()
    private var updatingRoutes = false
    // Compare handle generations as well as IDs. A peer can be removed and
    // re-added while the OS is still installing the previous route set.
    private struct Routes: Equatable {
        var handles: [String: UInt64] = [:]
        var domains: [String] = []
    }
    private var published = Routes()
    private var retryingRoutes = false
    private var edit: UUID?
    private var monitor: NWPathMonitor?
    private var interface: NWInterface?
    private var route = PhysicalRoute()
    private var rebind: DispatchWorkItem?
    #if DEBUG
    private var renewalScheduled = false
    private var outboundTCPSYNs: [String: Int] = [:]
    #endif

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        control.async {
            guard self.active == nil else {
                completionHandler(QCatError("A QuantumCat session is already running."))
                return
            }
            guard let proto = self.protocolConfiguration as? NETunnelProviderProtocol, !proto.includeAllNetworks,
                  let selection = TunnelSelection(configuration: proto.providerConfiguration) else {
                completionHandler(QCatError("Open QuantumCat and select the servers again."))
                return
            }
            do {
                #if QCAT_SIGNED_REKEY
                let group = try SignedRekey.open()
                SignedRekey.observe(on: self.control, group: group) { [weak provider = self, weak group] in
                    guard let provider, let group, provider.active === group else { return nil }
                    return (provider.virtualInterface?.name, provider.reports(for: group).values.first)
                }
                #else
                var peers = selection.peers
                var policy = try OnDemand.saved(configuration: proto.providerConfiguration, selection: selection)
                if let option = options?[PeerChange.startOption] {
                    guard let data = option as? Data else { throw QCatError("Invalid manual connection request.") }
                    let request = try JSONDecoder().decode(PeerChange.self, from: data)
                    let manual = try request.validatedPolicy(for: selection.identity)
                    peers = manual.hosts.keys.sorted()
                    policy = manual
                }
                let group = try PacketGroup(peerIDs: peers, identityID: selection.identity)
                if let policy {
                    self.dns = try TunnelDNS(policy: policy, local: group.local, sessions: group.sessions.map {
                        ($0.peerID, $0.name, $0.remote)
                    })
                }
                #endif
                self.active = group
                self.pending = completionHandler
                for session in group.sessions { self.beginAttempt(session, in: group) }
                self.watchPath(group)
                self.scheduleNetworkTimeout(group)
            } catch {
                completionHandler(error)
            }
        }
    }

    private func scheduleNetworkTimeout(_ group: PacketGroup) {
        control.asyncAfter(deadline: .now() + 10) { [weak self, weak group] in
            guard let self, let group, self.active === group, !self.route.hasStarted else { return }
            self.fail(QCatError("No usable network. Check your connection and try again."))
        }
    }

    private func beginAttempt(_ session: PacketSession, in group: PacketGroup) {
        let id = session.peerID
        let attempt = UUID()
        attempts[id] = attempt
        control.asyncAfter(deadline: .now() + 45) { [weak self, weak group] in
            guard let self, let group, self.active === group, self.attempts[id] == attempt,
                  let current = group.sessions.first(where: { $0.peerID == id }) else { return }
            self.startFailed(current, error: QCatError("Timed out connecting to the server."))
        }
    }

    private func start(_ session: PacketSession, in group: PacketGroup) {
        let generation = route.generation
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result { try session.start() }
            self.control.async {
                guard self.active === group, self.route.generation == generation,
                      group.contains(session), self.attempts[session.peerID] != nil else { return }
                switch result {
                case .success:
                    self.attempts[session.peerID] = nil
                    self.ready.insert(session.peerID)
                    self.updateRoutes(group)
                case .failure(let error):
                    self.startFailed(session, error: error)
                }
            }
        }
    }

    private func startFailed(_ session: PacketSession, error: Error) {
        attempts[session.peerID] = nil
        // Keep its verified name in split DNS. Pending lookups now get
        // NXDOMAIN instead of falling back to the physical network.
        flushDNS()
        if starting.isEmpty && ready.isEmpty {
            fail(error)
        } else {
            close(session)
        }
    }

    private func cancelStarting(_ group: PacketGroup) {
        for session in group.sessions where attempts[session.peerID] != nil {
            close(session)
        }
    }

    // Publish authenticated peers as they become ready. An unreachable peer
    // does not hold up an unrelated service. Serialize settings changes.
    private func updateRoutes(_ group: PacketGroup) {
        guard !updatingRoutes, !retryingRoutes, active === group else { return }
        let sessions = group.sessions.filter { ready.contains($0.peerID) }
        let target = Routes(handles: Dictionary(uniqueKeysWithValues: sessions.map { ($0.peerID, $0.handle) }),
                            domains: dns?.domains ?? [])
        guard target != published else { return }
        updatingRoutes = true
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ip = NEIPv6Settings(addresses: [group.local], networkPrefixLengths: [128])
        ip.includedRoutes = sessions.map {
            NEIPv6Route(destinationAddress: $0.remote, networkPrefixLength: 128)
        }
        dns?.configure(settings, ip: ip)
        settings.ipv6Settings = ip
        settings.mtu = 1280
        setTunnelNetworkSettings(settings) { error in
            self.control.async {
                guard self.active === group else { return }
                self.updatingRoutes = false
                if let error {
                    guard self.pending == nil else { self.fail(error); return }
                    // Keep existing readers and streams on the last good
                    // settings. Only fail additions in this rejected update.
                    for session in sessions where group.contains(session) && !self.installed.contains(session.peerID) {
                        guard self.ready.remove(session.peerID) != nil else { continue }
                        self.startFailed(session, error: error)
                    }
                    guard self.active === group else { return }
                    self.retryRoutes(group)
                    return
                }
                self.published = target
                for session in sessions where group.contains(session) && self.ready.contains(session.peerID) {
                    if self.installed.insert(session.peerID).inserted {
                        self.receiveFromPeer(session, group: group)
                    }
                }
                self.flushDNS()
                if let done = self.pending {
                    self.pending = nil
                    self.readFromSystem(group)
                    done(nil)
                }
                // Both forwarding directions must be running before a
                // renewal can open a socket on this peer's installed /128.
                for session in sessions where group.contains(session) && self.installed.contains(session.peerID) {
                    RenewalSocket.install(session, provider: self)
                }
                self.updateRoutes(group)
            }
        }
    }

    private func retryRoutes(_ group: PacketGroup) {
        retryingRoutes = true
        control.asyncAfter(deadline: .now() + 2) { [weak self, weak group] in
            guard let self, let group, self.active === group else { return }
            self.retryingRoutes = false
            self.updateRoutes(group)
        }
    }

    private func flushDNS() {
        guard let replies = dns?.drain(ready: ready, installed: installed, starting: starting),
              !replies.isEmpty else { return }
        writeDNS(replies)
    }

    private func writeDNS(_ replies: [Data]) {
        let packets = replies.map { NEPacket(data: $0, protocolFamily: sa_family_t(AF_INET6)) }
        if !packetFlow.writePacketObjects(packets) {
            #if DEBUG
            dns?.counts.writeFailures += 1
            #endif
        }
    }

    private func readFromSystem(_ group: PacketGroup) {
        packetFlow.readPacketObjects { [weak self, weak group] packets in
            guard let self, let group else { return }
            self.control.async {
                guard self.active === group else { return }
                for packet in packets where packet.protocolFamily == sa_family_t(AF_INET6) {
                    let data = packet.data
                    guard let session = group.destination(for: data) else {
                        if let reply = self.dns?.reply(to: data, ready: self.ready, installed: self.installed,
                                                       starting: self.starting) {
                            self.writeDNS([reply])
                        }
                        continue
                    }
                    guard self.ready.contains(session.peerID), self.installed.contains(session.peerID) else { continue }
                    data.withUnsafeBytes { bytes in
                        #if DEBUG
                        // Plain IPv6/TCP only. Count SYN (including retries), excluding SYN+ACK.
                        if bytes.count >= 60, bytes[6] == 6, bytes[53] & 0x12 == 0x02 {
                            self.outboundTCPSYNs[session.peerID, default: 0] += 1
                        }
                        #endif
                        qc_send(session.handle, bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count))
                    }
                }
                self.readFromSystem(group)
            }
        }
    }

    private func receiveFromPeer(_ session: PacketSession, group: PacketGroup) {
        // Each blocking receive has its own worker. Synchronous delivery
        // keeps backpressure and bounds queued memory to one packet per peer.
        readers.async { [weak self] in
            let capacity = qc_receive_capacity()
            var buffer = [UInt8](repeating: 0, count: Int(capacity))
            var delivery = PacketDelivery()
            while true {
                let n = qc_receive(session.handle, &buffer, capacity)
                guard n > 0, let self else { break }
                let written: Bool? = autoreleasepool {
                    let packet = NEPacket(data: Data(buffer.prefix(Int(n))), protocolFamily: sa_family_t(AF_INET6))
                    return self.control.sync {
                        guard self.active === group, group.contains(session),
                              self.ready.contains(session.peerID) else { return nil }
                        return self.packetFlow.writePacketObjects([packet])
                    }
                }
                guard let written else { return }
                guard let pause = delivery.record(written: written) else { break }
                // Back off only this peer's worker, never the provider control queue.
                if pause > 0 { Thread.sleep(forTimeInterval: pause) }
            }
            guard let self else { return }
            self.control.async {
                guard self.active === group, group.contains(session) else { return }
                self.ready.remove(session.peerID)
                self.installed.remove(session.peerID)
                if self.ready.isEmpty && self.starting.isEmpty {
                    self.fail(QCatError("No servers remain connected. Check the pairings and reconnect."))
                } else {
                    self.close(session)
                    self.updateRoutes(group)
                }
            }
        }
    }

    private func watchPath(_ group: PacketGroup) {
        let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.loopback, .other])
        monitor.pathUpdateHandler = { [weak self, weak group] path in
            guard let self, let group, self.active === group else { return }
            guard path.status == .satisfied,
                  let link = path.availableInterfaces.first(where: { path.usesInterfaceType($0.type) }) else {
                self.rebind?.cancel()
                self.rebind = nil
                if self.interface != nil {
                    self.route.lostPath()
                    self.cancelStarting(group)
                }
                self.interface = nil
                return
            }
            self.interface = link
            let action = self.route.update(name: link.name, index: link.index, gateways: path.gateways)
            // Install the physical interface hint before any worker opens sockets.
            for session in group.sessions { qc_network(session.handle, link.name, 0) }
            switch action {
            case .start:
                for session in group.sessions { self.start(session, in: group) }
            case .handoff:
                // The Go maintenance loop starts only after authentication.
                // Replace unfinished starts while keeping live sessions intact.
                self.cancelStarting(group)
                self.scheduleRebind(group)
            case .unchanged:
                break
            }
        }
        self.monitor = monitor
        monitor.start(queue: control)
    }

    // Roaming can change the effective path while the device still calls it
    // en0. Coalesce quick transitions and keep the existing inner sockets.
    // A wake alone need not invalidate a working path. Go already checks
    // for sleep gaps and failed encrypted probes.
    private func scheduleRebind(_ group: PacketGroup) {
        rebind?.cancel()
        let cancelled = attempts
        let item = DispatchWorkItem { [weak self, weak group] in
            guard let self, let group, self.active === group, let link = self.interface else { return }
            self.rebind = nil
            for session in group.sessions {
                if self.ready.contains(session.peerID) {
                    qc_network(session.handle, link.name, 1)
                } else if let attempt = self.attempts[session.peerID] {
                    if cancelled[session.peerID] == attempt {
                        self.reopen(session, in: group, attempt: attempt)
                    } else {
                        // A peer added during the debounce has not started yet.
                        qc_network(session.handle, link.name, 0)
                        self.start(session, in: group)
                    }
                }
            }
        }
        rebind = item
        control.asyncAfter(deadline: .now() + .milliseconds(350), execute: item)
    }

    // Read the pin and Keychain off control while other peers keep forwarding.
    private func reopen(_ session: PacketSession, in group: PacketGroup, attempt: UUID) {
        let generation = route.generation
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result { try PacketSession(peerID: session.peerID, identityID: session.identityID) }
            self.control.async {
                guard self.active === group, self.route.generation == generation,
                      self.attempts[session.peerID] == attempt, group.contains(session),
                      let link = self.interface else { return }
                do {
                    let fresh = try result.get()
                    try group.replace(session, with: fresh)
                    qc_network(fresh.handle, link.name, 0)
                    self.start(fresh, in: group)
                } catch {
                    self.startFailed(session, error: error)
                }
            }
        }
    }

    private var networkName: String? {
        switch interface?.type {
        case .wifi: "Wi-Fi"
        case .cellular: "Cellular"
        case .wiredEthernet: "Ethernet"
        default: nil
        }
    }

    // Run one bounded echo on a worker. Recheck the session and physical
    // route before reporting a timeout so a handoff doesn't count as loss.
    private func ping6(_ id: String, in group: PacketGroup, completion: @escaping (Data?) -> Void) {
        guard interface != nil, rebind == nil, ready.contains(id), installed.contains(id),
              let session = group.sessions.first(where: { $0.peerID == id }),
              pinging.insert(session.handle).inserted else {
            completion(nil)
            return
        }
        let generation = route.generation
        readers.async { [self] in
            let result = qc_ping6(session.handle)
            control.async { [self] in
                pinging.remove(session.handle)
                guard active === group, generation == route.generation, interface != nil,
                      ready.contains(id), installed.contains(id),
                      group.contains(session) else {
                    completion(nil)
                    return
                }
                completion(try? JSONEncoder().encode(result))
            }
        }
    }

    private func changePeers(_ request: PeerChange, in group: PacketGroup, completion: @escaping (Data?) -> Void) {
        func reply(stop: Bool = false, error: String? = nil) {
            let result = PeerChangeReply(reports: reports(for: group), stop: stop, error: error)
            completion(try? JSONEncoder().encode(result))
        }
        guard edit == nil else { reply(error: "Another server change is in progress."); return }
        switch request {
        case let .disconnect(identity, id):
            guard group.identityID == identity, group.sessions.contains(where: { $0.peerID == id }) else {
                reply(error: "The server selection has changed.")
                return
            }
            if ready.union(starting) == [id] {
                // Only the app can request a normal VPN stop. Never stop a
                // multi-peer tunnel on the basis of the app's cached count.
                // Reserve the last peer until stop or the controller's reply
                // deadline passes, so a Shortcut can't add a peer in between.
                let token = UUID()
                edit = token
                control.asyncAfter(deadline: .now() + 10) { [weak self] in
                    if self?.edit == token { self?.edit = nil }
                }
                reply(stop: true)
                return
            }
            detach(id, from: group)
            flushDNS()
            updateRoutes(group)
            reply()
        case .connect:
            guard let dns, let hosts = try? request.validatedPolicy(for: group.identityID).hosts else {
                reply(error: "Check the paired hostnames and VPN configuration.")
                return
            }
            let ids = Set(hosts.keys).subtracting(ready).subtracting(starting)
            guard !ids.isEmpty else { reply(); return }
            let token = UUID()
            edit = token
            control.asyncAfter(deadline: .now() + 6) {
                guard self.active === group, self.edit == token else { return }
                self.edit = nil
                reply(error: "Timed out opening the server pairings. Try again.")
            }
            // Keychain access and pin I/O must not stall packet delivery.
            let identity = group.identityID
            DispatchQueue.global(qos: .userInitiated).async {
                let opened = ids.sorted().map { id in
                    Result { try PacketSession(peerID: id, identityID: identity) }
                }
                self.control.async {
                    guard self.active === group, self.edit == token else { return }
                    self.edit = nil
                    guard let link = self.interface else {
                        reply(error: "Check the network and try connecting again.")
                        return
                    }
                    var failure: String?
                    for result in opened {
                        do {
                            let session = try result.get()
                            let id = session.peerID
                            guard let host = hosts[id], !self.ready.contains(id), self.attempts[id] == nil else { continue }
                            // Discard a previous failed attempt only after
                            // opening the new verified pin.
                            self.detach(id, from: group)
                            try group.add(session)
                            do {
                                try dns.bind(id: id, name: session.name, address: session.remote, hostname: host)
                            } catch {
                                self.detach(id, from: group)
                                throw error
                            }
                            self.beginAttempt(session, in: group)
                            if self.rebind == nil {
                                qc_network(session.handle, link.name, 0)
                                self.start(session, in: group)
                            }
                        } catch { failure = error.localizedDescription }
                    }
                    // Capture lookups during authentication. The resolver
                    // waits for each peer's own /128 before answering.
                    self.updateRoutes(group)
                    reply(error: failure)
                }
            }
        }
    }

    private func detach(_ id: String, from group: PacketGroup) {
        attempts[id] = nil
        ready.remove(id)
        installed.remove(id)
        dns?.remove(id: id)
        if let session = group.remove(peerID: id) {
            close(session)
        }
    }

    // Withdraw the route before a replacement can be installed. Waiting
    // for Go to release the crypto callbacks must never block control.
    private func close(_ session: PacketSession) {
        // Wake blocking receives before scheduling teardown on their queue.
        qc_cancel(session.handle)
        RenewalSocket.remove(session.handle, group: closing)
        readers.async(group: closing) { session.close() }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        #if QCAT_SIGNED_REKEY
        // The installed host must not edit the fixture or trigger a manual renewal.
        completionHandler?(nil)
        #else
        control.async { [self] in
            guard self.pending == nil, let group = self.active else {
                completionHandler?(nil)
                return
            }
            #if DEBUG
            if messageData == Data("test-renewal".utf8), !self.renewalScheduled {
                self.renewalScheduled = true
                self.control.asyncAfter(deadline: .now() + 60) { [weak self, weak group] in
                    guard let self, let group, self.active === group else { return }
                    for session in group.sessions where self.ready.contains(session.peerID) {
                        qc_request_renewal(session.handle)
                    }
                }
                completionHandler?(Data("scheduled".utf8))
                return
            }
            #endif
            guard messageData == Data("status".utf8) else {
                guard let completionHandler else { return }
                if let change = try? JSONDecoder().decode(PeerChange.self, from: messageData) {
                    changePeers(change, in: group, completion: completionHandler)
                    return
                }
                guard messageData.count <= 128,
                      let request = try? JSONDecoder().decode(Ping6Request.self, from: messageData) else {
                    completionHandler(nil)
                    return
                }
                self.ping6(request.ping6, in: group, completion: completionHandler)
                return
            }
            completionHandler?(try? JSONEncoder().encode(reports(for: group)))
        }
        #endif
    }

    private func reports(for group: PacketGroup) -> [String: ConnectionReport] {
        var reports: [String: ConnectionReport] = [:]
        for id in group.unavailable {
            reports[id] = ConnectionReport(path: "Unavailable", network: self.networkName,
                                           lastRenewal: nil, usingEnclave: group.usingEnclave)
        }
        for session in group.sessions {
            let timestamp = qc_last_renewal(session.handle)
            let path: String
            var transport: TransportStatus?
            // Reading transport status takes the Go client's startup
            // lock. Never wait for an outstanding handshake on control.
            if self.attempts[session.peerID] != nil {
                path = "Connecting"
            } else if !self.ready.contains(session.peerID) {
                path = "Unavailable"
            } else if self.interface == nil {
                path = "Waiting for network"
            } else if !self.installed.contains(session.peerID) {
                path = "Connecting"
            } else if let status: SessionStatus = try? decodeQCat(qc_session_status(session.handle)) {
                path = status.state
                transport = status.transport
            } else {
                path = "Unavailable"
            }
            var report = ConnectionReport(
                path: path, network: self.networkName,
                lastRenewal: timestamp == 0 ? nil : Date(timeIntervalSince1970: Double(timestamp)),
                usingEnclave: session.usingEnclave, transport: transport
            )
            report.participating = attempts[session.peerID] != nil || ready.contains(session.peerID)
            #if DEBUG
            report.directAttempts = qc_direct_attempts(session.handle)
            report.outboundTCPSYNs = outboundTCPSYNs[session.peerID, default: 0]
            report.resolver = dns?.counts
            #endif
            reports[session.peerID] = report
        }
        return reports
    }

    private func shutdown() {
        #if DEBUG
        renewalScheduled = false
        outboundTCPSYNs.removeAll()
        #endif
        rebind?.cancel()
        rebind = nil
        route = PhysicalRoute()
        monitor?.cancel()
        monitor = nil
        interface = nil
        let old = active
        active = nil
        dns = nil
        ready.removeAll()
        installed.removeAll()
        updatingRoutes = false
        attempts.removeAll()
        published = Routes()
        retryingRoutes = false
        edit = nil
        old?.sessions.forEach(close)
    }

    private func fail(_ error: Error) {
        shutdown()
        if let done = pending {
            pending = nil
            done(error)
        } else {
            cancelTunnelWithError(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        control.async {
            self.shutdown()
            let done = self.pending
            self.pending = nil
            done?(CancellationError())
            self.closing.notify(queue: self.control, execute: completionHandler)
        }
    }
}
