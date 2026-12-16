import Foundation

extension OnDemandTests {
    static func checkPingHistory() {
        let start = ContinuousClock.now
        var history = PingHistory()
        precondition(Ping6Result(nil) == .unavailable && Ping6Result(-2) == .unavailable)
        precondition(Ping6Result(.nan) == .unavailable && Ping6Result(.infinity) == .unavailable)
        precondition(Ping6Result(-1) == .timeout && Ping6Result(0) == .reply(0))
        history.append(.unavailable, sentAt: start)
        precondition(history.sent == 0 && history.loss == nil && history.average == nil)
        history.append(.timeout, sentAt: start + .seconds(1))
        precondition(history.loss == 1 && history.average == nil)
        history.append(.reply(2.5), sentAt: start + .seconds(2))
        history.append(.reply(6.5), sentAt: start + .seconds(3))
        history.append(.timeout, sentAt: start + .seconds(4))
        history.append(.reply(4.5), sentAt: start + .seconds(5))
        precondition(history.sent == 5 && history.lost == 2 && history.loss == 0.4)
        precondition(history.average == 4.5)
        precondition(history.samples[2].segment == history.samples[3].segment)
        precondition(history.samples[3].segment != history.samples[5].segment)
        history.append(.reply(11), sentAt: start + .seconds(121))
        precondition(history.samples.count == 5 && history.lost == 1)
        precondition(history.samples[3].segment != history.samples[4].segment)
        precondition(history.samples[0].age(at: start + .seconds(121)) == 119)
        history.append(.timeout, sentAt: start + .seconds(120))
        precondition(history.lost == 1)
        history.append(.unavailable, sentAt: start + .seconds(241))
        precondition(history.samples.count == 1 && history.loss == nil)
        for n in 1...200 { history.append(.reply(1), sentAt: start + .seconds(241) + .milliseconds(n)) }
        precondition(history.samples.count == 120 && history.sent == 120 && history.loss == 0)
        for n in 0..<60 { history.append(.timeout, sentAt: start + .seconds(400 + n)) }
        precondition(history.sent == 60 && history.lost == 60 && history.loss == 1 && history.average == nil)
        print("Passed ping6 timeouts, packet loss, latency, gaps and window limits.")
    }
}
