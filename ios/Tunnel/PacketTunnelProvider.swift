import Foundation
import Network
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    // Only control modifies the active session or completes a startup.
    private let control = DispatchQueue(label: "qcat.control")
    private let receiver = DispatchQueue(label: "qcat.receiver", qos: .userInitiated)
    private var active: PacketSession?
    private var pending: ((Error?) -> Void)?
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
            guard let proto = self.protocolConfiguration as? NETunnelProviderProtocol,
                  let peer = proto.providerConfiguration?["peerID"] as? String,
                  let identity = proto.providerConfiguration?["identityID"] as? String else {
                completionHandler(QCatError("Open QuantumCat and pair the server again."))
                return
            }
            do {
                let session = try PacketSession(peerID: peer, identityID: identity)
                self.active = session
                self.pending = completionHandler
                self.watchPath(session)
                // Keep control available for stopTunnel during a blocked handshake.
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = Result { try session.start() }
                    self.control.async {
                        guard self.active === session else { return }
                        switch result {
                        case .success: self.installRoute(session)
                        case .failure(let error): self.fail(error)
                        }
                    }
                }
            } catch {
                completionHandler(error)
            }
        }
    }

    private func installRoute(_ session: PacketSession) {
        // The transport has no fixed outer IP. Its UDP and DERP paths can
        // change. Only the authenticated peer's inner address is routed.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ip = NEIPv6Settings(addresses: [session.local], networkPrefixLengths: [128])
        ip.includedRoutes = [NEIPv6Route(destinationAddress: session.remote, networkPrefixLength: 128)]
        settings.ipv6Settings = ip
        settings.mtu = 1280
        setTunnelNetworkSettings(settings) { error in
            self.control.async {
                guard self.active === session else { return }
                if let error { self.fail(error); return }
                self.readFromSystem(session)
                self.receiveFromPeer(session)
                let done = self.pending
                self.pending = nil
                done?(nil)
            }
        }
    }

    private func readFromSystem(_ session: PacketSession) {
        packetFlow.readPacketObjects { [weak self, weak session] packets in
            guard let self, let session else { return }
            self.control.async {
                guard self.active === session else { return }
                for packet in packets where packet.protocolFamily == sa_family_t(AF_INET6) {
                    packet.data.withUnsafeBytes { bytes in
                        qc_send(session.handle, bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count))
                    }
                }
                self.readFromSystem(session)
            }
        }
    }

    private func receiveFromPeer(_ session: PacketSession) {
        receiver.async { [weak self] in
            var buffer = [UInt8](repeating: 0, count: 1280)
            while true {
                let n = qc_receive(session.handle, &buffer, 1280)
                guard n > 0 else { break }
                let written = autoreleasepool {
                    let packet = NEPacket(data: Data(buffer.prefix(Int(n))), protocolFamily: sa_family_t(AF_INET6))
                    return self?.packetFlow.writePacketObjects([packet]) ?? false
                }
                if !written { break }
            }
            guard let self else { return }
            self.control.async {
                guard self.active === session else { return }
                self.fail(QCatError("Packet tunnel ended. Check the pairing and reconnect."))
            }
        }
    }

    private func watchPath(_ session: PacketSession) {
        let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.loopback, .other])
        monitor.pathUpdateHandler = { [weak self, weak session] path in
            guard let self, let session, self.active === session else { return }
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
            qc_network(session.handle, link.name, 0)
            if self.route.changed(name: link.name, index: link.index, gateways: path.gateways) || wasOffline {
                self.scheduleRebind(session)
            }
        }
        self.monitor = monitor
        monitor.start(queue: control)
    }

    // Roaming can change the effective path while the device still calls it
    // en0. Coalesce quick transitions and keep the existing inner sockets.
    // A wake alone need not invalidate a working path. Go already checks
    // for sleep gaps and failed encrypted probes.
    private func scheduleRebind(_ session: PacketSession) {
        rebind?.cancel()
        let item = DispatchWorkItem { [weak self, weak session] in
            guard let self, let session, self.active === session, let link = self.interface else { return }
            qc_network(session.handle, link.name, 1)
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
            guard self.pending == nil, let session = self.active else {
                completionHandler?(nil)
                return
            }
            #if DEBUG
            // One explicit test per session. The provider owns the deadline
            // so it can renew after the app has been suspended or locked.
            if messageData == Data("test-renewal".utf8), !self.renewalScheduled {
                self.renewalScheduled = true
                self.control.asyncAfter(deadline: .now() + 60) { [weak self, weak session] in
                    guard let self, let session, self.active === session else { return }
                    qc_request_renewal(session.handle)
                }
                completionHandler?(Data("scheduled".utf8))
                return
            }
            #endif
            guard messageData == Data("status".utf8), let status = qc_status(session.handle) else {
                completionHandler?(nil)
                return
            }
            defer { qc_free(status) }
            let timestamp = qc_last_renewal(session.handle)
            var report = ConnectionReport(
                path: self.observedPath && self.interface == nil ? "Waiting for network" : String(cString: status),
                network: self.networkName,
                lastRenewal: timestamp == 0 ? nil : Date(timeIntervalSince1970: Double(timestamp)),
                usingEnclave: session.usingEnclave
            )
            #if DEBUG
            report.directAttempts = qc_direct_attempts(session.handle)
            #endif
            completionHandler?(try? JSONEncoder().encode(report))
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
