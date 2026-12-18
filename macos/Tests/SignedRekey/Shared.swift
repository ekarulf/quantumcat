import Foundation

#if !os(macOS) || !DEBUG || !QCAT_BRIDGE_TEST || !QCAT_SIGNED_REKEY
#error("The signed fixture needs the isolated Mac bridge test identity store.")
#endif

// Pairing and DeviceIdentity use the same isolation hooks as run-bridge.sh.
// The runner generates a fresh runID in the staged sources for both targets.
enum BridgeSmoke {
    static let keyMode = KeyMode.enclave
    static let directory: URL = {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "QCatAppGroup") as? String,
              let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { fatalError("Missing test App Group") }
        return root.appendingPathComponent("signed-rekey-\(runID)", isDirectory: true)
    }()

    static func file(_ name: String) -> URL { directory.appendingPathComponent(name) }
}
