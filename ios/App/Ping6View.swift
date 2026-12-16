import Charts
import SwiftUI

struct Ping6View: View {
    @Environment(\.scenePhase) private var phase
    @ObservedObject var tunnel: TunnelController
    let peerID: String
    @State private var running = false
    @State private var history = PingHistory()

    private var sampling: Bool { running && phase == .active }
    private var available: Bool { tunnel.reports[peerID]?.available == true }

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Ping6", systemImage: "waveform.path.ecg").font(.headline)
                    Spacer()
                    Button(running ? "Stop" : "Start", systemImage: running ? "stop.fill" : "play.fill") {
                        if !running { history = PingHistory() }
                        running.toggle()
                    }
                    .buttonStyle(.bordered)
                    .disabled(!running && !available)
                    .accessibilityLabel(running ? "Stop ping6" : "Start ping6")
                    .accessibilityIdentifier("ping6.toggle")
                }
                if history.samples.isEmpty {
                    Text(running ? "Waiting for the first reply…" : "Track latency and packet loss over the last two minutes with one ping per second.")
                        .font(.subheadline).foregroundStyle(.secondary)
                } else {
                    Ping6Chart(history: history, live: sampling, running: running)
                }
            }
            .padding(.vertical, 4)
            .task(id: sampling) {
                guard sampling else { return }
                while !Task.isCancelled {
                    let started = ContinuousClock.now
                    let result = await tunnel.ping6(peerID)
                    guard !Task.isCancelled else { return }
                    history.append(result, sentAt: started)
                    // Wait from the start of this probe. Never replay missed
                    // ticks or run concurrent requests when a reply is slow.
                    try? await Task.sleep(until: started + .seconds(1), clock: .continuous)
                }
            }
        }
    }
}

struct Ping6Chart: View {
    let history: PingHistory
    let live: Bool
    let running: Bool
    @State private var selection: Double?

    private func duration(_ value: Double) -> String {
        value.formatted(.number.precision(.fractionLength(1))) + " ms"
    }

    private func latency(_ result: Ping6Result) -> String {
        switch result {
        case .reply(let ms): duration(ms)
        case .timeout: "Timeout"
        case .unavailable: "—"
        }
    }

    private var loss: String {
        history.loss?.formatted(.percent.precision(.fractionLength(0...1))) ?? "—"
    }

    private func metric(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.headline).monospacedDigit()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    var body: some View {
        if let last = history.samples.last {
            let values = Group {
                metric("Latest", latency(last.result))
                metric("Average", history.average.map(duration) ?? "—")
                metric("Packet loss", loss)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 16) { values }.lineLimit(1)
                VStack(alignment: .leading) { values }
            }
            plot(ending: last)
            HStack(spacing: 6) {
                Image(systemName: "square.fill").foregroundStyle(.orange).accessibilityHidden(true)
                Text("\(history.lost) lost of \(history.sent) sent")
                Spacer()
                if let selection, let sample = history.samples.min(by: {
                    abs($0.age(at: last.id) + selection) < abs($1.age(at: last.id) + selection)
                }), abs(sample.age(at: last.id) + selection) <= 0.8 {
                    Text("−\(Int(sample.age(at: last.id).rounded()))s · \(latency(sample.result))")
                } else {
                    Text(live ? "1 s timeout" : (running ? "Paused" : "Stopped"))
                }
            }
            .font(.caption).monospacedDigit().foregroundStyle(.secondary)
            if last.result == .unavailable {
                Text("Waiting for the tunnel. Skipped checks don’t count as loss.")
                    .font(.caption).foregroundStyle(.secondary)
            } else if history.sent >= 3 && history.replies.isEmpty {
                Text("No echo replies. The server may still be reachable if it doesn’t support ping6.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    // The strip below zero shows every completed ping. A timeout has
    // no latency value, so the line breaks and the strip marks it in orange.
    private func plot(ending last: PingHistory.Sample) -> some View {
        let age = history.samples.first?.age(at: last.id) ?? 0
        let span: Double = age <= 15 ? 15 : age <= 30 ? 30 : age <= 60 ? 60 : 120
        let peak = history.replies.max() ?? 0
        let ceiling = [5.0, 10, 20, 50, 100, 200, 500, 1000].first { $0 >= peak } ?? 1000
        return Chart {
            ForEach(history.samples) { sample in
                let x = -sample.age(at: last.id)
                if case .reply(let ms) = sample.result {
                    LineMark(x: .value("Seconds", x), y: .value("Latency (ms)", ms),
                             series: .value("Segment", sample.segment))
                        .foregroundStyle(Color.accentColor)
                        .lineStyle(.init(lineWidth: 2, lineJoin: .round))
                    PointMark(x: .value("Seconds", x), y: .value("Latency (ms)", ms))
                        .symbolSize(sample.id == last.id ? 32 : 7)
                        .foregroundStyle(Color.accentColor)
                }
                if sample.result != .unavailable {
                    RectangleMark(xStart: .value("Start", x - 0.46), xEnd: .value("End", x + 0.46),
                                  yStart: .value("Bottom", -ceiling * 0.19), yEnd: .value("Top", -ceiling * 0.1))
                        .foregroundStyle(sample.result == .timeout ? Color.orange : Color.accentColor.opacity(0.3))
                        .accessibilityLabel(sample.result == .timeout ? "Lost" : "Received")
                }
            }
            if let selection {
                RuleMark(x: .value("Selected", selection)).foregroundStyle(.secondary)
            }
        }
        .chartXScale(domain: (-span - 0.5)...0.5)
        .chartYScale(domain: (-ceiling * 0.21)...(ceiling * 1.08))
        .chartYAxis {
            AxisMarks(position: .trailing, values: [0, ceiling / 2, ceiling]) { mark in
                AxisGridLine()
                if let ms = mark.as(Double.self) { AxisValueLabel { Text("\(ms, format: .number) ms") } }
            }
        }
        .chartXAxis {
            AxisMarks(values: [-span, -span * 2 / 3, -span / 3, 0]) { mark in
                if let seconds = mark.as(Double.self) {
                    AxisValueLabel(centered: false, anchor: seconds == -span ? .topLeading : seconds == 0 ? .topTrailing : .top) {
                        Text(seconds == 0 ? (live ? "Now" : "Last") : "−\(Int(-seconds))s")
                    }
                }
            }
        }
        .chartXSelection(value: $selection)
        .frame(height: 140)
        .accessibilityIdentifier("ping6.chart")
    }
}
