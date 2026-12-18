import Foundation

enum SignedRekey {
    private static let lock = NSLock()
    private static var connections: [String] = []

    // Called only after Network.framework confirmed no system proxy.
    static func connected(on name: String?) {
        if let name { lock.withLock { connections.append(name) } }
    }

    static func open() throws -> PacketGroup {
        let key = try DeviceIdentity.create(in: BridgeSmoke.directory, mode: .enclave)
        let client = try Pairing.descriptor(for: key)
        try client.descriptor.write(to: BridgeSmoke.file("client"), options: .atomic)
        for _ in 0..<200 {
            if let peer = try Pairing.loadServer() {
                return try PacketGroup(peerIDs: [peer.id], identityID: client.id)
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        throw QCatError("Timed out waiting for signed test server")
    }

    // Snapshot on the provider's serial queue. The caller captures the group
    // and provider weakly and returns nil as soon as this start is obsolete.
    static func observe(on queue: DispatchQueue, group: PacketGroup,
                        read: @escaping () -> (String?, ConnectionReport?)?) {
        let remote = group.sessions[0].remote
        func sample() {
            guard let (name, report) = read() else { return }
            if let name, let report {
                let status: [String: Any] = [
                    "pid": Int(getpid()), "interface": name, "remote": remote,
                    "path": report.transport?.path ?? report.path, "enclave": report.usingEnclave,
                    "handshake": report.transport?.lastHandshake ?? 0,
                    "lastRenewal": Int(report.lastRenewal?.timeIntervalSince1970 ?? 0),
                    "syn": report.outboundTCPSYNs ?? 0,
                    "native": lock.withLock { connections.filter { $0 == name }.count }
                ]
                try? JSONSerialization.data(withJSONObject: status).write(
                    to: BridgeSmoke.file("status"), options: .atomic)
            }
            queue.asyncAfter(deadline: .now() + .milliseconds(200)) { sample() }
        }
        queue.async { sample() }
    }
}
