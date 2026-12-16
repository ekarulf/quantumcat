import SwiftUI

// Used by both apps. The provider polls the engine once for each server,
// including idle sessions that still have a selected send path.
struct TransportStatusView: View {
    let status: TransportStatus

    private var sendPath: String {
        switch status.path {
        case "direct": "Direct"
        case "derp": "DERP relay"
        case "peer-relay": "Peer relay"
        default: "Unknown"
        }
    }

    var body: some View {
        Section("Tunnel activity") {
            LabeledContent("Send path", value: sendPath)
            if status.inEngine {
                LabeledContent("Received") {
                    Text(status.rxBytes, format: .byteCount(style: .file)).monospacedDigit()
                }
                LabeledContent("Sent") {
                    Text(status.txBytes, format: .byteCount(style: .file)).monospacedDigit()
                }
                timestamp("Last handshake", status.lastHandshake)
            } else {
                LabeledContent("WireGuard statistics", value: "Unavailable")
            }
            if status.inMagicSock {
                timestamp("Last packet sent", status.lastWrite)
            }
            DisclosureGroup("Transport details") {
                if status.inMagicSock {
                    LabeledContent("Recently active", value: status.active ? "Yes" : "No")
                }
                if status.inEngine {
                    LabeledContent("Bytes received", value: status.rxBytes.formatted())
                    LabeledContent("Bytes sent", value: status.txBytes.formatted())
                }
                if let relay = status.relay { LabeledContent("Server home relay", value: relay) }
                if let relay = status.localRelay { LabeledContent("Local home relay", value: relay) }
                LabeledContent("In magicsock", value: status.inMagicSock ? "Yes" : "No")
                LabeledContent("In WireGuard engine", value: status.inEngine ? "Yes" : "No")
                if let address = status.currentAddress { field("Direct endpoint", address) }
                if let relay = status.peerRelay { field("Peer relay", relay) }
                if let addresses = status.localAddresses, !addresses.isEmpty {
                    field("Local endpoints", addresses.joined(separator: "\n"))
                }
                field("Server WireGuard public key", status.publicKey)
            }
        }
    }

    private func timestamp(_ title: LocalizedStringKey, _ seconds: TimeInterval?) -> some View {
        LabeledContent(title) {
            if let seconds {
                Text(Date(timeIntervalSince1970: seconds), format: .dateTime.month().day().hour().minute().second())
                    .monospacedDigit()
            } else {
                Text("Not yet")
            }
        }
    }

    private func field(_ title: LocalizedStringKey, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
            Text(verbatim: value)
                .font(.system(.callout, design: .monospaced))
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
                .privacySensitive()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 5)
    }
}
