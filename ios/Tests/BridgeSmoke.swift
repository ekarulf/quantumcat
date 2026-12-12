import Foundation

// This macOS executable exercises the extension's real Swift crypto callbacks
// and C archive without an App Group, Keychain, or installed VPN configuration.
@main
struct BridgeSmoke {
    static let keyMode: KeyMode = CommandLine.arguments.dropFirst().first == "--enclave" ? .enclave : .testFile
    static let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent(UUID().uuidString, isDirectory: true)

    static func main() {
        do {
            try run()
            print("PASS: Swift/Go bridge")
        } catch {
            fputs("Bridge test failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    static func run() throws {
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
        let descriptor = client.descriptor.withUnsafeBytes { bytes in
            qc_test_server(bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count))
        }
        guard let descriptor else { throw QCatError("Missing server descriptor.") }
        defer { qc_free(descriptor) }
        let data = Data(bytes: descriptor, count: strlen(descriptor))
        if let failure = try? JSONDecoder().decode([String: String].self, from: data),
           let error = failure["error"] { throw QCatError(error) }
        let server = try Pairing.parseServer(data)
        try checkPinRecovery(server)
        try Pairing.saveServer(server)
        guard try Pairing.loadServer()?.descriptor == server.descriptor else {
            throw QCatError("Saving the server descriptor changed its contents.")
        }

        if let unexpected = try? PacketSession(peerID: client.peerID, identityID: client.peerID) {
            unexpected.close()
            throw QCatError("The bridge accepted a mismatched server pin.")
        }
        let session = try PacketSession(peerID: server.peerID, identityID: client.peerID)
        defer { session.close() }
        guard session.remote == server.address, session.remote != session.local else {
            throw QCatError("The tunnel addresses do not match the pairing.")
        }
        print("Exchanged .qpeer files and rejected a mismatched pin.")

        try session.start()
        print("Authenticated using CryptoKit ML-DSA-87 and ML-KEM-1024 over a local DERP relay.")
        if let failure = qc_test_echo(session.handle) {
            defer { qc_free(failure) }
            throw QCatError(String(cString: failure))
        }
        print("Verified 16 KiB TCP echoes before and after renewal on one connection.")

        try Pairing.removeServer()
        for _ in 0..<40 {
            guard let status = qc_status(session.handle) else { throw QCatError("Missing status.") }
            defer { qc_free(status) }
            if String(cString: status) == "Disconnected" {
                print("Removing the paired server disconnected the tunnel.")
                return
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        throw QCatError("The tunnel stayed connected after unpairing.")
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
