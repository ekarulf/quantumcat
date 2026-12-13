import Foundation
import Network
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    // Only control modifies state, delivers packets to iOS or completes a start.
    private let control = DispatchQueue(label: "qcat.control")
    private let readers = DispatchQueue(label: "qcat.receive", attributes: .concurrent)
    private var active: PacketGroup?
    private var pending: ((Error?) -> Void)?
    private var starting = Set<String>()
    private var ready = Set<String>()
    private var installed = Set<String>()
    private var updatingRoutes = false
    private var monitor: NWPathMonitor?
    private var interface: NWInterface?
    private var observedPath = false
    private var route = PhysicalRoute()
    private var rebind: DispatchWorkItem?
    #if DEBUG
    private var renewalScheduled = false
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
                self.active = group
                self.pending = completionHandler
                self.starting = Set(selection.peers)
                self.watchPath(group)
                for session in group.sessions {
                    DispatchQueue.global(qos: .userInitiated).async {
                        let result = Result { try session.start() }
                        self.control.async {
                            guard self.active === group else { return }
                            self.starting.remove(session.peerID)
                            switch result {
                            case .success:
                                self.ready.insert(session.peerID)
                                self.updateRoutes(group)
                            case .failure(let error):
                                if self.starting.isEmpty && self.ready.isEmpty {
                                    self.fail(error)
                                } else {
                                    self.readers.async { session.close() }
                                }
                            }
                        }
                    }
                }
            } catch {
                completionHandler(error)
            }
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
        settings.ipv6Settings = ip
        settings.mtu = 1280
        setTunnelNetworkSettings(settings) { error in
            self.control.async {
                guard self.active === group else { return }
                self.updatingRoutes = false
                if let error { self.fail(error); return }
                let added = target.subtracting(self.installed).intersection(self.ready)
                self.installed = target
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

    private func readFromSystem(_ group: PacketGroup) {
        packetFlow.readPacketObjects { [weak self, weak group] packets in
            guard let self, let group else { return }
            self.control.async {
                guard self.active === group else { return }
                for packet in packets where packet.protocolFamily == sa_family_t(AF_INET6) {
                    let data = packet.data
                    guard let session = group.destination(for: data),
                          self.ready.contains(session.peerID), self.installed.contains(session.peerID) else { continue }
                    data.withUnsafeBytes { bytes in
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
            var buffer = [UInt8](repeating: 0, count: 1280)
            while true {
                let n = qc_receive(session.handle, &buffer, 1280)
                guard n > 0, let self else { break }
                let written = autoreleasepool {
                    let packet = NEPacket(data: Data(buffer.prefix(Int(n))), protocolFamily: sa_family_t(AF_INET6))
                    return self.control.sync {
                        guard self.active === group, self.ready.contains(session.peerID) else { return false }
                        return self.packetFlow.writePacketObjects([packet])
                    }
                }
                if !written { break }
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
            let initial = !self.observedPath
            self.observedPath = true
            guard path.status == .satisfied,
                  let link = path.availableInterfaces.first(where: { path.usesInterfaceType($0.type) }) else {
                self.rebind?.cancel()
                self.interface = nil
                return
            }
            let wasOffline = !initial && self.interface == nil
            self.interface = link
            // Give netmon the new interface immediately. Debounce only the
            // disruptive socket rebind while iOS finishes changing routes.
            for session in group.sessions { qc_network(session.handle, link.name, 0) }
            if self.route.changed(name: link.name, index: link.index, gateways: path.gateways) || wasOffline {
                self.scheduleRebind(group)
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
            for session in group.sessions { qc_network(session.handle, link.name, 1) }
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
            guard messageData == Data("status".utf8) else { completionHandler?(nil); return }
            var reports: [String: ConnectionReport] = [:]
            for session in group.sessions {
                let timestamp = qc_last_renewal(session.handle)
                let path: String
                // Reading transport status takes the Go client's startup
                // lock. Never wait for an outstanding handshake on control.
                if self.starting.contains(session.peerID) {
                    path = "Connecting"
                } else if !self.ready.contains(session.peerID) {
                    path = "Unavailable"
                } else if self.observedPath && self.interface == nil {
                    path = "Waiting for network"
                } else if !self.installed.contains(session.peerID) {
                    path = "Connecting"
                } else if let status = qc_status(session.handle) {
                    defer { qc_free(status) }
                    path = String(cString: status)
                } else {
                    path = "Unavailable"
                }
                var report = ConnectionReport(
                    path: path, network: self.networkName,
                    lastRenewal: timestamp == 0 ? nil : Date(timeIntervalSince1970: Double(timestamp)),
                    usingEnclave: session.usingEnclave
                )
                #if DEBUG
                report.directAttempts = qc_direct_attempts(session.handle)
                #endif
                reports[session.peerID] = report
            }
            completionHandler?(try? JSONEncoder().encode(reports))
        }
    }

    private func shutdown() {
        #if DEBUG
        renewalScheduled = false
        #endif
        rebind?.cancel()
        rebind = nil
        observedPath = false
        route = PhysicalRoute()
        monitor?.cancel()
        monitor = nil
        interface = nil
        let old = active
        active = nil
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
