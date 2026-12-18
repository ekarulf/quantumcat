import Foundation
import Network

// This macOS executable exercises the extension's real Swift crypto callbacks
// and C archive without an App Group, Keychain, or installed VPN configuration.
@main
struct BridgeSmoke {
    static let keyMode: KeyMode = CommandLine.arguments.dropFirst().first == "--enclave" ? .enclave : .testFile
    static let directory: URL = {
        if let path = ProcessInfo.processInfo.environment["QCAT_TEST_APP_DIRECTORY"] {
            return URL(fileURLWithPath: path, isDirectory: true)
        }
        return FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    }()

    static func main() async {
        do {
            if ProcessInfo.processInfo.environment["QCAT_TEST_APP_DIRECTORY"] != nil {
                // Only the Go integration test's temporary directory is
                // shared between these short-lived test processes.
                switch CommandLine.arguments.last {
                case "--prepare":
                    let key = try DeviceIdentity.create(in: directory, mode: keyMode)
                    let server = try Pairing.parseServer(FileHandle.standardInput.readDataToEndOfFile())
                    try Pairing.saveServer(server)
                    print(try Pairing.descriptor(for: key).peerID)
                case "--set-alias":
                    let pins = try Pairing.loadServers()
                    guard pins.count == 1, let peer = pins.first,
                          let name = String(data: FileHandle.standardInput.readDataToEndOfFile(), encoding: .utf8)
                    else { throw QCatError("Expected one test pin and a local name.") }
                    _ = try Pairing.renameServer(peer, to: Pairing.normalizedLocalName(name))
                case "--enable", "--disable":
                    guard let key = try DeviceIdentity.load(in: directory) else { throw QCatError("No test identity") }
                    try CLISharing.setEnabled(CommandLine.arguments.last == "--enable",
                                              for: Pairing.descriptor(for: key).peerID)
                case "--qcat-cli-helper-v1": CLIHelper.run()
                default: throw QCatError("Unknown helper test command.")
                }
                return
            }
            try await run()
            print("PASS: Swift/Go bridge")
        } catch {
            fputs("Bridge test failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    static func checkPathChanges() throws {
        var route = PhysicalRoute()
        let a = NWEndpoint.hostPort(host: "192.0.2.1", port: 1)
        let b = NWEndpoint.hostPort(host: "2001:db8::1", port: 1)
        route.lostPath()
        guard !route.hasStarted, route.generation == 0,
              route.update(name: "en0", index: 4, gateways: [a, b]) == .start else {
            throw QCatError("Startup did not wait for the first available interface.")
        }
        let initial = route.generation
        for _ in 0..<100 {
            guard route.update(name: "en0", index: 4, gateways: []) == .unchanged,
                  route.update(name: "en0", index: 4, gateways: [b, a]) == .unchanged,
                  route.generation == initial else {
                throw QCatError("A duplicate path update restarted direct discovery.")
            }
        }
        guard route.update(name: "pdp_ip0", index: 7, gateways: []) == .handoff,
              route.generation != initial,
              route.update(name: "pdp_ip0", index: 7, gateways: []) == .unchanged,
              route.update(name: "en0", index: 4, gateways: [a]) == .handoff,
              route.update(name: "en0", index: 4, gateways: [b]) == .handoff,
              route.update(name: "en0", index: 5, gateways: [b]) == .handoff else {
            throw QCatError("Missed a network transition.")
        }
        let beforeLoss = route.generation
        route.lostPath()
        guard route.generation != beforeLoss,
              route.update(name: "en0", index: 5, gateways: [b]) == .handoff else {
            throw QCatError("Reused a stale bootstrap after the network returned.")
        }
        print("Verified initial route, duplicate events, handoffs and offline recovery.")
    }

    static func checkStatus(_ session: PacketSession) throws -> String {
        let snapshot: SessionStatus = try decodeQCat(qc_session_status(session.handle))
        guard let transport = snapshot.transport, transport.path == "derp",
              snapshot.state == "DERP relay", transport.publicKey.hasPrefix("nodekey:"),
              transport.inMagicSock, transport.inEngine,
              transport.rxBytes > 0, transport.txBytes > 0,
              transport.lastHandshake != nil, transport.lastWrite != nil else {
            throw QCatError("Expected a live relay path and WireGuard counters after the echo.")
        }
        return transport.publicKey
    }

    static func destination(_ session: PacketSession, in group: PacketGroup) -> PacketSession? {
        var packet = Data(repeating: 0, count: 40)
        packet[0] = 0x60
        packet.replaceSubrange(24..<40, with: IPv6Address(session.remote)!.rawValue)
        return group.destination(for: packet)
    }

    // Repeated calls for the same handle reuse the original TCP connection.
    static func echo(_ session: PacketSession, in group: PacketGroup) throws {
        guard group.contains(session), destination(session, in: group) === session else {
            throw QCatError("A live TCP stream lost its route to the original session.")
        }
        if let failure = qc_test_echo(session.handle, group.local) {
            defer { qc_free(failure) }
            throw QCatError(String(cString: failure))
        }
    }

    static func checkPacketDelivery() throws {
        var delivery = PacketDelivery()
        guard let first = delivery.record(written: false), first > 0,
              delivery.record(written: true) == 0,
              delivery.record(written: false) == first else {
            throw QCatError("A single failed packet write disrupted the next packet.")
        }
        for _ in 2...7 {
            guard let delay = delivery.record(written: false), delay > 0 && delay <= 0.25 else {
                throw QCatError("Unbounded or premature packet delivery backoff.")
            }
        }
        guard delivery.record(written: false) == nil else {
            throw QCatError("Persistent packet write failures were ignored.")
        }
        print("Verified isolated and repeated packet write failures.")
    }

    static func checkRenewalSocket(_ session: PacketSession, other: PacketSession) throws {
        func probe(_ peer: PacketSession, routed: Bool) throws {
            if let failure = qc_test_renewal_stream(peer.handle, routed ? 1 : 0) {
                defer { qc_free(failure) }
                throw QCatError(String(cString: failure))
            }
        }
        let raw = qc_test_renewal_port()
        guard raw != 0, let port = NWEndpoint.Port(rawValue: raw) else {
            throw QCatError("Failed to open the IPv6 renewal fixture.")
        }
        try probe(session, routed: false)
        RenewalSocket.installTestRoute(session.handle) { nil } // Interface vanished.
        try probe(session, routed: false)
        RenewalSocket.installTestRoute(session.handle) {
            NWConnection(host: .ipv6(.loopback), port: port, using: .tcp)
        }
        try probe(other, routed: false)
        try probe(session, routed: true)
        RenewalSocket.remove(session.handle)
        try probe(session, routed: false)
        print("Verified native renewal stream I/O, route removal and peer isolation on IPv6 loopback.")
    }

    static func startServer(for client: Peer) throws -> Peer {
        let descriptor = client.descriptor.withUnsafeBytes { bytes in
            qc_test_server(bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count))
        }
        guard let descriptor else { throw QCatError("Missing server descriptor.") }
        defer { qc_free(descriptor) }
        let data = Data(bytes: descriptor, count: strlen(descriptor))
        if let failure = try? JSONDecoder().decode([String: String].self, from: data),
           let error = failure["error"] { throw QCatError(error) }
        return try Pairing.parseServer(data)
    }

    static func run() async throws {
        try checkPathChanges()
        try checkPacketDelivery()
        let files = FileManager.default
        try files.createDirectory(at: directory, withIntermediateDirectories: false,
                                  attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: directory) }
        let keys = try DeviceIdentity.create(in: directory, mode: keyMode)
        guard let loaded = try DeviceIdentity.load(in: directory),
              loaded.mode == keyMode, loaded.publicKey == keys.publicKey else {
            throw QCatError("The test identity did not reload with the requested key provider.")
        }
        print(keyMode == .enclave ? "Reloaded a fresh Secure Enclave identity." : "Reloaded a fresh software identity.")
        let client = try Pairing.descriptor(for: keys)

        defer { qc_test_stop() }
        let server = try startServer(for: client)
        let other = try startServer(for: client)
        try await checkPeerSync(server, other, client: client)
        try checkPinRecovery(server)
        try checkPairings(server, other)
        let ids = [server.peerID, other.peerID]
        guard TunnelSelection(configuration: ["identityID": client.peerID, "peerID": server.peerID])?.peers == [server.peerID],
              TunnelSelection(configuration: ["identityID": client.peerID, "peerIDs": ids])?.peers == ids else {
            throw QCatError("Failed to load a saved VPN configuration.")
        }
        for invalid in [[], [server.peerID, server.peerID], [client.peerID], ["../file"]] {
            guard TunnelSelection(configuration: ["identityID": client.peerID, "peerIDs": invalid]) == nil else {
                throw QCatError("Accepted an invalid server list.")
            }
        }

        if let unexpected = try? PacketSession(peerID: client.peerID, identityID: client.peerID) {
            unexpected.close()
            throw QCatError("The bridge accepted a mismatched server pin.")
        }
        try checkPartialStartup(client, server, other)
        let pins = try Pairing.renameServer(server, to: "alias-test")
        let named = try PacketSession(peerID: server.peerID, identityID: client.peerID)
        named.close()
        guard named.name == "alias-test", let renamed = pins.first(where: { $0.id == server.id }) else {
            throw QCatError("The tunnel did not use the local hostname.")
        }
        _ = try Pairing.renameServer(renamed, to: nil)
        let group = try PacketGroup(peerIDs: [server.peerID, other.peerID], identityID: client.peerID)
        defer { group.close() }
        let session = group.sessions[0]
        // Simulate a handoff while the second bootstrap is still pending.
        let old = group.sessions[1]
        old.close()
        let second = try PacketSession(peerID: old.peerID, identityID: client.peerID)
        guard (try? group.replace(old, with: session)) == nil, group.contains(old) else {
            throw QCatError("A handoff accepted a replacement for the wrong peer.")
        }
        try group.replace(old, with: second)
        guard !group.contains(old), group.contains(second), destination(old, in: group) === second,
              group.sessions[0] === session, group.local == session.local,
              (try? group.replace(old, with: second)) == nil else {
            throw QCatError("Reopening one bootstrap invalidated an unrelated session.")
        }
        var packet = Data(repeating: 0, count: 40)
        packet[0] = 0x60
        guard group.destination(for: packet) == nil, group.destination(for: packet.prefix(19)) == nil else {
            throw QCatError("Routed a malformed or unknown destination.")
        }
        guard session.remote == server.address, session.remote != session.local else {
            throw QCatError("The tunnel addresses do not match the pairing.")
        }
        print("Exchanged .qpeer files and rejected a mismatched pin.")

        guard qc_ping6(session.handle) == -2 else {
            throw QCatError("A pending tunnel accepted a latency probe.")
        }
        try session.start()
        try second.start()
        try checkRenewalSocket(session, other: second)
        for peer in [session, second] {
            let milliseconds = qc_ping6(peer.handle)
            guard (0..<1000).contains(milliseconds) else {
                throw QCatError("Missing ICMPv6 measurement for a connected peer.")
            }
        }
        print("Verified ping6 latency through each authenticated tunnel.")
        print("Authenticated using CryptoKit ML-DSA-87 and ML-KEM-1024 over a local DERP relay.")
        try echo(session, in: group)
        print("Verified 16 KiB TCP echoes before and after renewal on one connection.")
        let firstKey = try checkStatus(session)

        try Pairing.removeServer(server)
        guard try Pairing.loadServers().map(\.peerID) == [other.peerID] else {
            throw QCatError("Unpairing one server affected another.")
        }
        for _ in 0..<40 {
            guard let status = qc_status(session.handle) else { throw QCatError("Missing status.") }
            defer { qc_free(status) }
            if String(cString: status) == "Disconnected" {
                let stopped: SessionStatus = try decodeQCat(qc_session_status(session.handle))
                guard stopped.state == "Disconnected", stopped.transport == nil,
                      qc_ping6(session.handle) == -2, qc_ping6(second.handle) >= 0 else {
                    throw QCatError("A revoked session still reported transport details.")
                }
                try echo(second, in: group)
                guard try checkStatus(second) != firstKey else {
                    throw QCatError("Two independent servers shared the same status.")
                }
                print("Verified independent live transport reports and cleared the revoked session.")
                print("Removing one pin stopped only its session. The second served TCP over renewal.")
                return
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw QCatError("The tunnel stayed connected after unpairing.")
    }

    static func checkPartialStartup(_ client: Peer, _ a: Peer, _ b: Peer) throws {
        let ids = [b.peerID, a.peerID]
        guard let saved = TunnelSelection(configuration: ["peerIDs": ids, "identityID": client.peerID]),
              saved.reconciledServers(local: client, trusted: [a, b]) == nil,
              saved.reconciledServers(local: b, trusted: [a]) == nil,
              saved.reconciledServers(local: client, trusted: [])?.isEmpty == true else {
            throw QCatError("Invalid VPN profile reconciliation.")
        }
        let url = try Pairing.serverURL(for: b.peerID)
        try Data("damaged test pin".utf8).write(to: url)
        do {
            _ = try Pairing.loadServers()
            throw QCatError("Expected a rejected pin.")
        } catch let pin as RejectedServerPin {
            try Pairing.discardRejectedServer(pin)
        }
        let remaining = saved.reconciledServers(local: client, trusted: try Pairing.loadServers())
        guard remaining?.map(\.peerID) == [a.peerID],
              (try? PacketGroup(peerIDs: [b.peerID], identityID: client.peerID)) == nil,
              (try? PacketGroup(peerIDs: ids, identityID: b.peerID)) == nil else {
            throw QCatError("Failed to isolate a missing pin or reject a wrong local identity.")
        }
        let group = try PacketGroup(peerIDs: saved.peers, identityID: client.peerID)
        defer { group.close() }
        guard group.unavailable == [b.peerID], group.sessions.map(\.peerID) == [a.peerID] else {
            throw QCatError("A stale VPN profile did not keep exactly the healthy peer.")
        }
        let first = group.sessions[0]
        try first.start()
        try echo(first, in: group)
        guard (try? add(b.peerID, to: group)) == nil, group.unavailable == [b.peerID] else {
            throw QCatError("A failed retry silently changed the saved selection.")
        }
        try Pairing.saveServer(b)
        print("Connected the healthy peer after discarding the other saved pin.")
        try checkLiveMembership(group, keeping: first, recovering: b)
    }

    static func add(_ peerID: String, to group: PacketGroup) throws -> PacketSession {
        let session = try PacketSession(peerID: peerID, identityID: group.identityID)
        try group.add(session)
        return session
    }

    static func checkLiveMembership(_ group: PacketGroup, keeping first: PacketSession, recovering peer: Peer) throws {
        let local = group.local
        try echo(first, in: group)
        let added = try add(peer.peerID, to: group)
        guard group.unavailable.isEmpty, (try? add(peer.peerID, to: group)) == nil,
              group.sessions.count == 2, group.local == local else {
            throw QCatError("Live add duplicated a session or changed the system address.")
        }
        try echo(first, in: group) // The new peer is still pending.
        try added.start()
        try echo(first, in: group)
        try echo(added, in: group)

        // Simulate a handoff result delivered after disconnect and reconnect.
        let late = try PacketSession(peerID: first.peerID, identityID: group.identityID)
        // Drop the peer that supplied the system address. Keep the second
        // stream alive while the first is absent and while it reconnects.
        guard group.remove(peerID: first.peerID) === first, !group.contains(first),
              destination(first, in: group) == nil, group.local == local else {
            throw QCatError("Disconnect retained a stale route or renumbered the tunnel.")
        }
        first.close()
        try echo(added, in: group)
        let rejoined = try add(first.peerID, to: group)
        guard rejoined !== first, !group.contains(first), (try? group.replace(first, with: late)) == nil,
              destination(first, in: group) === rejoined, !group.contains(late),
              qc_ping6(first.handle) == -2, group.local == local else {
            throw QCatError("Reconnection accepted a stale session.")
        }
        try echo(added, in: group)
        try rejoined.start()
        try echo(added, in: group)
        try echo(rejoined, in: group)
        print("Verified uninterrupted TCP streams across live add, disconnect and reconnect.")
    }

    static func checkPinReplacement(_ server: Peer, _ other: Peer, collision: Peer) throws {
        let legacy = try Pairing.serverURL()
        let second = try Pairing.serverURL(for: other.peerID)
        let formatted = server.descriptor + Data("\n".utf8)
        try formatted.write(to: legacy)
        guard let saved = try Pairing.loadServer(),
              var fields = try JSONSerialization.jsonObject(with: server.descriptor) as? [String: Any] else {
            throw QCatError("Missing replacement fixture.")
        }
        fields["Name"] = "renamed"
        let renamed = try Pairing.parseServer(JSONSerialization.data(withJSONObject: fields))
        let forged = Peer(name: server.name, peerID: server.peerID, address: server.address, descriptor: renamed.descriptor)
        let invalid = Peer(name: server.name, peerID: server.peerID, address: server.address, descriptor: Data())
        guard (try? Pairing.replaceServer(server, with: renamed)) == nil, // Same ID, different file bytes.
              (try? Pairing.replaceServer(saved, with: other)) == nil,
              (try? Pairing.replaceServer(saved, with: forged)) == nil,
              (try? Pairing.replaceServer(saved, with: invalid)) == nil,
              (try? Pairing.replaceServer(other, with: collision)) == nil,
              try Data(contentsOf: legacy) == formatted, try Data(contentsOf: second) == other.descriptor else {
            throw QCatError("A stale, invalid or conflicting replacement changed a pairing.")
        }

        // A reader with the original file open must still see its complete contents.
        let reader = try FileHandle(forReadingFrom: legacy)
        defer { try? reader.close() }
        let updated = try Pairing.replaceServer(saved, with: renamed)
        guard try reader.readToEnd() == formatted, try Data(contentsOf: legacy) == renamed.descriptor,
              try Pairing.serverURL(for: renamed.peerID) == legacy, try Data(contentsOf: second) == other.descriptor,
              updated.map(\.descriptor) == (try Pairing.loadServers()).map(\.descriptor),
              (try? Pairing.replaceServer(saved, with: server)) == nil else {
            throw QCatError("Replacement lost the legacy path, changed another pin or accepted a stale review.")
        }
        _ = try Pairing.replaceServer(renamed, with: server)
        print("Verified atomic pin replacement, stale reviews, identity and address checks.")
    }

    static func checkLocalNames(_ server: Peer, _ other: Peer) throws {
        let longest = String(repeating: "a", count: 63)
        guard try Pairing.normalizedLocalName(" \n") == nil,
              try Pairing.normalizedLocalName(" 9 ") == "9",
              try Pairing.normalizedLocalName(longest) == longest else {
            throw QCatError("Local name validation rejected valid input.")
        }
        for bad in ["-a", "a-", "a--b", "a_b", "a b", "host.qcat.internal", "../name", "é", "K", longest + "a"] {
            if (try? Pairing.renameServer(server, to: bad)) != nil {
                throw QCatError("Accepted an invalid local name.")
            }
        }
        let legacy = try Pairing.serverURL()
        let files = FileManager.default
        let before = try files.attributesOfItem(atPath: legacy.path)[.systemFileNumber] as? NSNumber
        let updated = try Pairing.renameServer(server, to: "  Rack-A \n")
        guard let alias = try Pairing.loadServer(), alias.name == server.name, alias.localName == "rack-a",
              alias.hostname == "rack-a.qcat.internal", alias.displayName.hasPrefix("rack-a · "),
              updated.first(where: { $0.id == server.id })?.localName == "rack-a",
              try Pairing.localName(for: server.id) == "rack-a", try Pairing.localName(for: other.id) == nil,
              try Data(contentsOf: legacy) == server.descriptor, before != nil,
              try files.attributesOfItem(atPath: legacy.path)[.systemFileNumber] as? NSNumber == before,
              (try? Pairing.renameServer(server, to: "stale")) == nil,
              (try? Pairing.removeServer(server)) == nil,
              (try? Pairing.replaceServer(server, with: server)) == nil,
              (try? Pairing.renameServer(other, to: "RACK-A")) == nil,
              (try? Pairing.renameServer(alias, to: other.name)) == nil else {
            throw QCatError("A local rename altered a pin, accepted a stale operation or collided with another server.")
        }
        guard var fields = try JSONSerialization.jsonObject(with: server.descriptor) as? [String: Any] else {
            throw QCatError("Missing descriptor for local name test.")
        }
        fields["Name"] = "Cloud_Name"
        let copy = try Pairing.parseServer(JSONSerialization.data(withJSONObject: fields))
        _ = try Pairing.replaceServer(alias, with: copy)
        guard let replaced = try Pairing.loadServer(), replaced.localName == "rack-a", replaced.name == copy.name,
              replaced.descriptor == copy.descriptor, (try? Pairing.renameServer(alias, to: nil)) == nil else {
            throw QCatError("An updated public descriptor lost its local name or allowed a stale rename.")
        }
        _ = try Pairing.renameServer(replaced, to: nil)
        guard try Pairing.loadServer()?.hostname == "cloud-name.qcat.internal",
              try Pairing.localName(for: server.id) == nil,
              (try? Pairing.renameServer(other, to: "cloud-name")) == nil else {
            throw QCatError("Resetting a local name failed to restore the normalized public hostname.")
        }
        _ = try Pairing.replaceServer(copy, with: server)
        let second = try Pairing.serverURL(for: other.id)
        _ = try Pairing.renameServer(other, to: "second")
        guard let named = try Pairing.loadPin(at: second), named.localName == "second" else {
            throw QCatError("A local name failed to persist on a non-legacy pairing.")
        }
        try Pairing.removeServer(named)
        guard try Pairing.localName(for: other.id) == nil else { throw QCatError("Unpairing left a local name.") }
        try Pairing.saveServer(other)
        _ = try Pairing.renameServer(other, to: "orphan")
        try files.removeItem(at: second) // Simulate a missing pin with its old sidecar still present.
        try Pairing.saveServer(other)
        guard try Pairing.localName(for: other.id) == nil else { throw QCatError("Reimport revived a stale alias.") }
        print("Verified local DNS names, persistence, conflicts, stale actions, public updates, resets and reimport.")
    }

    static func checkPairings(_ server: Peer, _ other: Peer) throws {
        // Simulate an existing installation. An upgrade must leave this path
        // usable for a running provider, even after a second server is added.
        let legacy = try Pairing.serverURL()
        try server.descriptor.write(to: legacy)
        try Pairing.saveServer(other)
        let second = try Pairing.serverURL(for: other.peerID)
        let pins = try Pairing.loadServers()
        guard server.name == other.name, pins.count == 2,
              Set(pins.map(\.peerID)) == [server.peerID, other.peerID],
              try Pairing.serverURL(for: server.peerID) == legacy, second != legacy,
              try Data(contentsOf: second) == other.descriptor,
              try Pairing.serverURL(for: "../../server").deletingLastPathComponent().path == directory.path,
              (try? Pairing.saveServer(server)) == nil, (try? Pairing.saveServer(other)) == nil else {
            throw QCatError("Multi-server storage did not isolate same-name peers.")
        }

        // Supply two different valid identity keys with one tunnel address.
        try Pairing.removeServer(other)
        guard let a = try JSONSerialization.jsonObject(with: server.descriptor) as? [String: Any],
              var b = try JSONSerialization.jsonObject(with: other.descriptor) as? [String: Any] else {
            throw QCatError("Missing descriptor fields.")
        }
        b["Endpoint"] = a["Endpoint"]
        let collision = try Pairing.parseServer(JSONSerialization.data(withJSONObject: b))
        guard collision.peerID != server.peerID, collision.address == server.address,
              (try? Pairing.saveServer(collision)) == nil else {
            throw QCatError("Accepted two peers with the same tunnel address.")
        }
        let forged = Peer(name: other.name, peerID: other.peerID, address: server.address, descriptor: other.descriptor)
        guard (try? Pairing.saveServer(forged)) == nil else { throw QCatError("Accepted inconsistent metadata.") }

        try Pairing.saveServer(other)
        try checkPinReplacement(server, other, collision: collision)
        try checkLocalNames(server, other)
        try server.descriptor.write(to: second)
        do {
            _ = try Pairing.loadServers()
            throw QCatError("Accepted another peer's descriptor under the wrong filename.")
        } catch let error as RejectedServerPin {
            guard error.url == second else {
                throw QCatError("The rejection identified the wrong pairing file.")
            }
        }
        // Replace the damaged file before confirmation, then verify targeted recovery.
        b["Endpoint"] = "broken"
        let broken = try JSONSerialization.data(withJSONObject: b)
        try broken.write(to: second)
        let rejected: RejectedServerPin
        do {
            _ = try Pairing.loadServers()
            throw QCatError("Loaded a damaged multi-server pairing.")
        } catch let error as RejectedServerPin { rejected = error }
        try collision.descriptor.write(to: second)
        guard rejected.url == second,
              (try? Pairing.discardRejectedServer(rejected)) == nil,
              (try? Pairing.removeServer(other)) == nil,
              try Data(contentsOf: second) == collision.descriptor else {
            throw QCatError("A stale confirmation removed a replacement pin.")
        }
        try broken.write(to: second)
        try Pairing.discardRejectedServer(rejected)
        guard try Pairing.loadServers().map(\.descriptor) == [server.descriptor] else {
            throw QCatError("Recovery removed the wrong server.")
        }
        try Pairing.saveServer(other)
        try Pairing.removeServer(server)
        try Pairing.saveServer(server)
        guard try Pairing.loadServer() == nil, try Pairing.loadServers().count == 2,
              try Pairing.serverURL(for: server.peerID) != legacy else {
            throw QCatError("Re-pairing did not use independent server paths.")
        }
        print("Verified legacy and multi-server pins, duplicate checks and isolated removal.")
    }

    static func checkPinRecovery(_ server: Peer) throws {
        let url = try Pairing.serverURL()
        let invalid = Data("invalid descriptor".utf8)
        try invalid.write(to: url)
        let rejected: RejectedServerPin
        do {
            _ = try Pairing.loadServer()
            throw QCatError("Accepted an invalid saved descriptor.")
        } catch let error as RejectedServerPin { rejected = error }
        for replacement in [Data("changed".utf8), server.descriptor] {
            try replacement.write(to: url)
            if (try? Pairing.discardRejectedServer(rejected)) != nil {
                throw QCatError("A stale confirmation removed a replacement pairing.")
            }
            guard try Data(contentsOf: url) == replacement else {
                throw QCatError("A replacement pairing changed during recovery.")
            }
        }
        try invalid.write(to: url)
        try Pairing.discardRejectedServer(rejected)
        guard try Pairing.loadServer() == nil else { throw QCatError("The rejected pairing remains.") }
        print("Recovered a damaged pin and protected replacements from stale confirmation.")
    }
}
