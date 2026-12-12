import Foundation

// Report only transport health. No peer addresses, keys or application data.
struct ConnectionReport: Codable {
    let path: String
    let network: String?
    let lastRenewal: Date?
    let usingEnclave: Bool
    #if DEBUG
    var directAttempts: Int64?
    #endif

    var available: Bool {
        switch path {
        case "Direct", "DERP relay", "Peer relay", "Idle": true
        default: false
        }
    }
}
