import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

@main
struct QuantumCatApp: App {
    var body: some Scene {
        WindowGroup { HomeView() }
    }
}

private struct PublicDescriptor: Transferable {
    let data: Data
    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: UTType(exportedAs: "dev.quantumcat.qpeer")) { item in
            let url = FileManager.default.temporaryDirectory.appendingPathComponent("phone.qpeer")
            try item.data.write(to: url, options: .atomic)
            return SentTransferredFile(url)
        }
    }
}

private struct Candidate: Identifiable {
    let peer: Peer
    var id: String { peer.peerID }

    static let limit = 128 * 1024

    static func read(_ url: URL) throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let info = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
        guard info.isRegularFile == true, let size = info.fileSize, (1...limit).contains(size) else {
            throw CocoaError(.fileReadTooLarge)
        }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        guard let bytes = try file.read(upToCount: limit + 1), bytes.count == size else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return bytes
    }
}

private struct HomeView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.scenePhase) private var phase
    @StateObject private var tunnel = TunnelController()
    @State private var mode = KeyMode.enclave
    @State private var local: Peer?
    @State private var server: Peer?
    @State private var candidate: Candidate?
    @State private var picking = false
    @State private var approving = false
    @State private var removing = false
    @State private var working = false
    @State private var loaded = false
    @State private var loadError: String?
    @State private var rejectedPin: RejectedServerPin?
    @State private var confirmingDiscard = false

    private var activeConnection: Bool { phase == .active && tunnel.status == .connected }

    var body: some View {
        NavigationStack {
            List {
                if let loadError {
                    Section("Couldn’t read this device’s pairing") {
                        Text(loadError)
                        Button("Try again") { Task { await reload() } }
                        if rejectedPin != nil {
                            Button("Remove invalid server file", role: .destructive) { confirmingDiscard = true }
                        }
                    }
                } else if !loaded {
                    ProgressView("Checking this device…")
                } else if let local, let server {
                    connection(server)
                    ServicesView(server: server, connected: tunnel.available)
                    Section("Pairing") {
                        DisclosureGroup("Device and server IDs") {
                            identityDetails(local)
                            CopyValue(title: "Server ID", value: server.peerID)
                        }
                        Button("Remove pairing", role: .destructive) { removing = true }
                            .disabled(!tunnel.idle || tunnel.busy)
                    }
                } else {
                    setup
                }
                Section("Privacy and testing") {
                    Text("QuantumCat routes only the paired IPv6 address. Any app on this device can try its published services. Your server sees destinations and a relay can see connection metadata.")
                    Text("This protocol is experimental. Use test services and keep sensitive traffic off this tunnel.")
                }
                .font(.footnote)
                .foregroundStyle(.secondary)
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle("QuantumCat")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarVisibility(server == nil ? .hidden : .visible, for: .navigationBar)
            .disabled(working)
            .overlay { if working && loaded { ProgressView().controlSize(.large) } }
            .task(id: phase) {
                guard phase == .active else { return }
                await reload()
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) {
                tunnel.statusChanged($0)
            }
            .task(id: activeConnection) {
                while activeConnection && !Task.isCancelled {
                    tunnel.pollPath()
                    try? await Task.sleep(for: .seconds(5))
                }
            }
            .fileImporter(isPresented: $picking, allowedContentTypes: [.data]) { result in
                Task {
                    working = true
                    defer { working = false }
                    do {
                        let url = try result.get()
                        let bytes = try await Task.detached { try Candidate.read(url) }.value
                        try review(bytes)
                    } catch {
                        tunnel.errorMessage = "Choose a public .qpeer file up to 128 KiB exported by qcat serve. \(error.localizedDescription)"
                    }
                }
            }
            .sheet(item: $candidate) { pending in
                VerificationView(server: pending.peer) {
                    do {
                        try Pairing.saveServer(pending.peer)
                        server = pending.peer
                        if let local {
                            Task { await tunnel.refresh(server: pending.peer, local: local) }
                        }
                    } catch {
                        tunnel.errorMessage = "Couldn’t save this server. \(error.localizedDescription)"
                    }
                    candidate = nil
                }
            }
            .alert("Enable QuantumCat VPN?", isPresented: $approving) {
                Button("Connect") {
                    if let server, let local { Task { await tunnel.connect(server: server, local: local) } }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Only this server’s IPv6 address will use the tunnel. All apps can reach its published ports. Enabling this VPN may disconnect another VPN.")
            }
            .alert("Remove invalid server file?", isPresented: $confirmingDiscard, presenting: rejectedPin) { pin in
                Button("Remove file", role: .destructive) {
                    Task {
                        guard !working else { return }
                        working = true
                        do {
                            try await Task.detached { try Pairing.discardRejectedServer(pin) }.value
                            server = nil
                            ServicesView.clearBookmark()
                        } catch {
                            tunnel.errorMessage = error.localizedDescription
                        }
                        working = false
                        await reload()
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text("Your device identity will stay on this device. Import the server file again to pair. An old QuantumCat VPN profile may remain in Settings.")
            }
            .alert("Remove this pairing?", isPresented: $removing) {
                Button("Remove", role: .destructive) {
                    Task {
                        if let server, let local, await tunnel.remove(server: server, local: local) {
                            self.server = nil
                            ServicesView.clearBookmark()
                        }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This removes the VPN profile and server from this device. Your identity remains. To revoke access, also remove this peer on the server.")
            }
            .alert("QuantumCat", isPresented: Binding(
                get: { tunnel.errorMessage != nil },
                set: { if !$0 { tunnel.errorMessage = nil } }
            )) {
                Button("OK") { tunnel.errorMessage = nil }
            } message: { Text(tunnel.errorMessage ?? "") }
        }
    }

    @ViewBuilder private var setup: some View {
        Group {
            if let url = Bundle.main.url(forResource: scheme == .dark ? "logo-dark" : "logo-light", withExtension: "png"),
               let logo = UIImage(contentsOfFile: url.path) {
                Image(uiImage: logo)
                    .resizable()
                    .aspectRatio(3, contentMode: .fit)
                    .frame(maxWidth: 460, maxHeight: 150)
                    .clipShape(RoundedRectangle(cornerRadius: 20))
                    .accessibilityLabel("QuantumCat")
            } else {
                Text("QuantumCat").font(.largeTitle.bold())
            }
        }
        .frame(maxWidth: .infinity)
        .listRowInsets(EdgeInsets())
        .listRowBackground(Color.clear)
        if let local {
            Section {
                identityDetails(local)
                Text("Send phone.qpeer to your server over a trusted channel. Compare the full ID before authorizing this device.")
                CopyValue(title: "Run on the server", value: "qcat peer add phone phone.qpeer")
            } header: {
                Label("Authorize this device", systemImage: "1.circle.fill")
            }
            Section {
                Text("Publish the services you want, then bring the exported file back to this device.")
                CopyValue(title: "Example for SSH", value: "qcat serve --tcp 22=127.0.0.1:22 --export server.qpeer")
                Button { picking = true } label: {
                    Label("Import server.qpeer", systemImage: "folder")
                }
                PasteButton(payloadType: String.self) { strings in
                    guard let text = strings.first else { return }
                    do {
                        guard text.utf8.count <= Candidate.limit else { throw CocoaError(.fileReadTooLarge) }
                        try review(Data(text.utf8))
                    } catch {
                        tunnel.errorMessage = "Paste the public server descriptor. \(error.localizedDescription)"
                    }
                }
                .accessibilityLabel("Paste server descriptor")
            } header: {
                Label("Pair the server", systemImage: "2.circle.fill")
            }
        } else {
            Section("Set up this device") {
                Text("Reach services on your computer from SSH clients, browsers and other apps. First, create a signing key on this device.")
                #if DEBUG
                Toggle("Use a test key file", isOn: Binding(
                    get: { mode == .testFile },
                    set: { mode = $0 ? .testFile : .enclave }
                ))
                .accessibilityIdentifier("identity.testFile")
                if mode == .testFile {
                    Text("Debug only. The private key will be stored in a file outside the Secure Enclave.")
                        .font(.footnote).foregroundStyle(.orange)
                }
                #endif
                Button { Task { await loadIdentity(create: mode) } } label: {
                    Label(mode == .enclave ? "Create Secure Enclave identity" : "Create test identity",
                          systemImage: "key.fill")
                        .frame(maxWidth: .infinity)
                }
                .accessibilityIdentifier("identity.create")
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
        }
    }

    @ViewBuilder private func identityDetails(_ local: Peer) -> some View {
        Label(mode == .enclave ? "Secure Enclave" : "Test key file",
              systemImage: mode == .enclave ? "key.fill" : "exclamationmark.triangle")
        CopyValue(title: "This device’s ID", value: local.peerID)
            .accessibilityIdentifier("identity.peerID")
            .accessibilityValue(local.peerID)
        ShareLink(item: PublicDescriptor(data: local.descriptor), preview: SharePreview("phone.qpeer")) {
            Label("Share public identity", systemImage: "square.and.arrow.up")
        }
    }

    private func connection(_ server: Peer) -> some View {
        Section {
            HStack(spacing: 14) {
                Image(systemName: "server.rack")
                    .font(.title)
                    .foregroundStyle(tunnel.available ? Color.green : Color.accentColor)
                VStack(alignment: .leading) {
                    Text(server.name).font(.headline)
                    Text(tunnel.statusLabel).font(.subheadline).foregroundStyle(.secondary)
                }
                Spacer()
                if tunnel.busy || (!tunnel.idle && tunnel.status != .connected) { ProgressView() }
            }
            .padding(.vertical, 4)
            Button {
                if tunnel.idle { approving = true } else { tunnel.disconnect() }
            } label: {
                Label(tunnel.idle ? "Connect" : "Disconnect", systemImage: "power")
                    .font(.headline).frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .accessibilityIdentifier("tunnel.connect")
            .disabled(tunnel.busy || tunnel.status == .disconnecting)
            CopyValue(title: "Server IPv6 address", value: server.address)
            if let report = tunnel.report {
                DisclosureGroup("Tunnel details") {
                    LabeledContent("Signing key", value: report.usingEnclave ? "Secure Enclave" : "Test key file")
                    if let renewal = report.lastRenewal {
                        LabeledContent("Last verified renewal") {
                            Text(renewal, format: .dateTime.hour().minute().second())
                        }
                    } else {
                        Text("The session renews automatically every 45 minutes.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func reload() async {
        if !loaded { await loadIdentity() }
        if loaded, let server, let local { await tunnel.refresh(server: server, local: local) }
    }

    private func loadIdentity(create: KeyMode? = nil) async {
        guard !working else { return }
        working = true
        defer { working = false }
        loadError = nil
        rejectedPin = nil
        var creating = create != nil
        do {
            let identity = try await Task.detached { () throws -> DeviceIdentity? in
                let directory = try Pairing.directory()
                if let create { return try DeviceIdentity.create(in: directory, mode: create) }
                return try DeviceIdentity.load(in: directory)
            }.value
            creating = false
            if let identity {
                mode = identity.mode
                local = try Pairing.descriptor(for: identity)
            }
            server = try await Task.detached { try Pairing.loadServer() }.value
            loaded = true
            #if DEBUG
            // Optional USB handoff for a development phone. The public files
            // stay in the app sandbox, separate from the extension's pins.
            if let local, CommandLine.arguments.contains("--usb-pairing") {
                do {
                    let documents = URL.documentsDirectory
                    try local.descriptor.write(to: documents.appendingPathComponent("phone.qpeer"),
                                               options: [.atomic, .completeFileProtection])
                    let incoming = documents.appendingPathComponent("incoming.qpeer")
                    if server == nil, FileManager.default.fileExists(atPath: incoming.path) {
                        try review(Candidate.read(incoming))
                    }
                } catch {
                    tunnel.errorMessage = "USB pairing failed. \(error.localizedDescription)"
                }
            }
            #endif
        } catch {
            if creating {
                tunnel.errorMessage = "Couldn’t create a key. \(error.localizedDescription)"
            } else {
                loaded = false
                rejectedPin = error as? RejectedServerPin
                loadError = error.localizedDescription
            }
        }
    }

    private func review(_ data: Data) throws {
        let peer = try Pairing.parseServer(data)
        guard peer.peerID != local?.peerID else {
            tunnel.errorMessage = "Choose the server’s identity instead of this device’s identity."
            return
        }
        candidate = Candidate(peer: peer)
    }
}

private struct VerificationView: View {
    let server: Peer
    let confirm: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var verified = false

    var body: some View {
        NavigationStack {
            Form {
                Section(server.name) {
                    CopyValue(title: "Server ID", value: server.peerID)
                    CopyValue(title: "Server IPv6 address", value: server.address)
                }
                Section {
                    Text("On the server, run qcat identity show. Compare the full PeerID over a separate trusted channel. Cancel if any character differs.")
                    Toggle("I verified the entire server ID", isOn: $verified)
                    Button("Pair server", action: confirm)
                        .disabled(!verified)
                }
            }
            .navigationTitle("Verify server")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }
}
