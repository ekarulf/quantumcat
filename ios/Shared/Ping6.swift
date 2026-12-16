import Foundation

// The app can name a paired server, never an arbitrary address or payload.
struct Ping6Request: Codable {
    let ping6: String
}

enum Ping6Result: Equatable, Sendable {
    case reply(Double) // round-trip milliseconds
    case timeout
    case unavailable

    var milliseconds: Double? {
        if case .reply(let ms) = self { return ms }
        return nil
    }

    init(_ measurement: Double?) {
        guard let measurement, measurement.isFinite else {
            self = .unavailable
            return
        }
        switch measurement {
        case -1: self = .timeout
        case 0...: self = .reply(measurement)
        default: self = .unavailable
        }
    }
}
