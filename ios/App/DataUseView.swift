import SwiftUI

/// Show before identity creation and keep available after pairing.
struct DataUseView: View {
    @State private var showingNotices = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Your signing key stays on this device. Paired servers use your public ID to authorize access and can see the destinations you request.")
            Text("Relays help set up connections and can carry encrypted traffic. Relay operators can see your IP address, port and server ID.")
            Text("When you check a pairing link or QR code, discover.qcat.dev sees your IP address and the server ID. You can pair offline with a public server file.")
            Text("For new link and QR pairings, connecting can refresh a stale relay map. The map provider sees your IP address. QuantumCat leaves out the server ID, skips discovery and uses saved relays if the check fails.")
            Text("Requesting pairing with a private invitation sends your public identity and device type to the server in an encrypted request. Keep the invitation private.")
            Text("The VPN routes only paired servers and their private names. Other apps can try to reach published services. VPN On Demand can reconnect automatically.")
            if PeerCloud.configured {
                Text("If you enable iCloud sync, your private iCloud database stores server names, IDs, public keys and network endpoints.")
            }
            Text("This protocol is experimental. Use test services and keep sensitive traffic off the tunnel.")
                .fontWeight(.medium)
            Button("Third-Party Notices") { showingNotices = true }
                .buttonStyle(.borderless)
                .sheet(isPresented: $showingNotices) { LicenseSheet() }
        }
        .font(.footnote)
        .fixedSize(horizontal: false, vertical: true)
    }
}

private struct LicenseSheet: View {
    @Environment(\.dismiss) private var dismiss

    private let notices = Bundle.main.url(forResource: "ThirdPartyNotices", withExtension: "txt")
        .flatMap { try? String(contentsOf: $0, encoding: .utf8) }

    var body: some View {
        NavigationStack {
            ScrollView {
                Text(verbatim: notices ?? "Couldn’t load the bundled notices.")
                    .font(.footnote.monospaced())
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .navigationTitle("Third-Party Notices")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 540, minHeight: 420)
        #endif
    }
}
