import Foundation

// In-memory measurements for one run on one peer. Monotonic timestamps
// keep the two-minute window accurate across pauses and clock changes.
struct PingHistory {
    typealias Instant = ContinuousClock.Instant
    struct Sample: Identifiable {
        let id: Instant
        let result: Ping6Result
        let segment: Int

        func age(at end: Instant) -> Double {
            let elapsed = id.duration(to: end).components
            return Double(elapsed.seconds) + Double(elapsed.attoseconds) / 1e18
        }
    }

    private(set) var samples: [Sample] = []
    private(set) var replies: [Double] = []
    private(set) var lost = 0
    var sent: Int { replies.count + lost }
    var loss: Double? { sent == 0 ? nil : Double(lost) / Double(sent) }
    var average: Double? { replies.isEmpty ? nil : replies.reduce(0, +) / Double(replies.count) }

    mutating func append(_ result: Ping6Result, sentAt time: Instant) {
        var segment = 0
        if let last = samples.last {
            guard time > last.id else { return }
            segment = last.segment
            if last.result.milliseconds == nil || last.id.duration(to: time) >= .seconds(2) {
                segment += 1
            }
        }
        samples.append(Sample(id: time, result: result, segment: segment))
        samples.removeAll { $0.id <= time - .seconds(120) }
        if samples.count > 120 { samples.removeFirst(samples.count - 120) }
        replies = samples.compactMap(\.result.milliseconds)
        lost = samples.count { $0.result == .timeout }
    }
}
