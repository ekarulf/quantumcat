import Foundation
import Network
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    // Only control modifies state, delivers packets to the system or completes a start.
    private let control = DispatchQueue(label: "qcat.control")
    private let readers = DispatchQueue(label: "qcat.receive", attributes: .concurrent)
    private var active: PacketGroup?
    private var dns: TunnelDNS?
    private var pending: ((Error?) -> Void)?
    private var starting = Set<String>()
    private var ready = Set<String>()
    private var installed = Set<String>()
    private var pinging = Set<UInt64>()
    private var updatingRoutes = false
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
                let group = try PacketGroup(peerIDs: selection.peers, identityID: selection.identity)
                if let policy = try OnDemand.saved(configuration: proto.providerConfiguration, selection: selection) {
                    self.dns = try TunnelDNS(policy: policy, local: group.local, sessions: group.sessions.map {
                        ($0.peerID, $0.name, $0.remote)
                    })
                }
                self.active = group
                self.pending = completionHandler
                self.starting = Set(group.sessions.map(\.peerID))
                self.watchPath(group)
                self.scheduleStartupTimeouts(group)
            } catch {
                completionHandler(error)
            }
        }
    }

    private func scheduleStartupTimeouts(_ group: PacketGroup) {
        control.asyncAfter(deadline: .now() + 10) { [weak self, weak group] in
            guard let self, let group, self.active === group, !self.route.hasStarted else { return }
            self.fail(QCatError("No usable network. Check your connection and try again."))
        }
        // A flapping network must not restart initial handshakes forever.
        control.asyncAfter(deadline: .now() + 45) { [weak self, weak group] in
            guard let self, let group, self.active === group, !self.starting.isEmpty else { return }
            if self.ready.isEmpty {
                self.fail(QCatError("Timed out connecting to the selected servers."))
            } else {
                self.cancelStarting(group)
                self.starting.removeAll()
                self.flushDNS()
            }
        }
    }

    private func start(_ session: PacketSession, in group: PacketGroup) {
        let generation = route.generation
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result { try session.start() }
            self.control.async {
                guard self.active === group, self.route.generation == generation,
                      self.starting.contains(session.peerID) else { return }
                switch result {
                case .success:
                    self.starting.remove(session.peerID)
                    self.ready.insert(session.peerID)
                    self.updateRoutes(group)
                case .failure(let error):
                    self.startFailed(session, error: error)
                }
            }
        }
    }

    private func startFailed(_ session: PacketSession, error: Error) {
        starting.remove(session.peerID)
        flushDNS()
        if starting.isEmpty && ready.isEmpty {
            fail(error)
        } else {
            readers.async { session.close() }
        }
    }

    private func cancelStarting(_ group: PacketGroup) {
        for session in group.sessions where starting.contains(session.peerID) {
            readers.async { session.close() }
        }
    }

    // Publish authenticated peers as they become ready. An unreachable peer
    // does not hold up an unrelated service. Serialize settings changes.
    private func updateRoutes(_ group: PacketGroup) {
        guard !updatingRoutes, installed != ready else { return }
        let target = ready
        updatingRoutes = true
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ip = NEIPv6Settings(addresses: [group.local], networkPrefixLengths: [128])
        ip.includedRoutes = group.sessions.filter { target.contains($0.peerID) }.map {
            NEIPv6Route(destinationAddress: $0.remote, networkPrefixLength: 128)
        }
        dns?.configure(settings, ip: ip)
        settings.ipv6Settings = ip
        settings.mtu = 1280
        setTunnelNetworkSettings(settings) { error in
            self.control.async {
                guard self.active === group else { return }
                self.updatingRoutes = false
                if let error { self.fail(error); return }
                let added = target.subtracting(self.installed).intersection(self.ready)
                self.installed = target
                self.flushDNS()
                for session in group.sessions where added.contains(session.peerID) {
                    self.receiveFromPeer(session, group: group)
                }
                if let done = self.pending {
                    self.pending = nil
                    self.readFromSystem(group)
                    done(nil)
                }
                self.updateRoutes(group)
            }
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
                        guard self.active === group, self.ready.contains(session.peerID) else { return nil }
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
                guard self.active === group else { return }
                self.ready.remove(session.peerID)
                if self.ready.isEmpty && self.starting.isEmpty {
                    self.fail(QCatError("No servers remain connected. Check the pairings and reconnect."))
                } else {
                    self.readers.async { session.close() }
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
        let item = DispatchWorkItem { [weak self, weak group] in
            guard let self, let group, self.active === group, let link = self.interface else { return }
            self.rebind = nil
            for session in group.sessions {
                if self.ready.contains(session.peerID) {
                    qc_network(session.handle, link.name, 1)
                } else if self.starting.contains(session.peerID) {
                    do {
                        let fresh = try group.reopen(session)
                        qc_network(fresh.handle, link.name, 0)
                        self.start(fresh, in: group)
                    } catch {
                        self.startFailed(session, error: error)
                    }
                }
            }
        }
        rebind = item
        control.asyncAfter(deadline: .now() + .milliseconds(350), execute: item)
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
                      group.sessions.contains(where: { $0 === session }) else {
                    completion(nil)
                    return
                }
                completion(try? JSONEncoder().encode(result))
            }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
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
                guard messageData.count <= 128,
                      let request = try? JSONDecoder().decode(Ping6Request.self, from: messageData) else {
                    completionHandler(nil)
                    return
                }
                self.ping6(request.ping6, in: group, completion: completionHandler)
                return
            }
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
                if self.starting.contains(session.peerID) {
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
                #if DEBUG
                report.directAttempts = qc_direct_attempts(session.handle)
                report.outboundTCPSYNs = outboundTCPSYNs[session.peerID, default: 0]
                report.resolver = dns?.counts
                #endif
                reports[session.peerID] = report
            }
            completionHandler?(try? JSONEncoder().encode(reports))
        }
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
        starting.removeAll()
        old?.close()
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
            completionHandler()
        }
    }
}
