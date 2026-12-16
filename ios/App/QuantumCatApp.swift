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
    @State private var servers: [Peer] = []
    @State private var included: Set<String> = []
    @AppStorage("server.focus") private var focusID = ""
    @State private var adding = false
    private var server: Peer? { servers.first { $0.peerID == focusID } ?? servers.first }
    private var selectionLocked: Bool { !tunnel.idle || tunnel.onDemandEnabled }
    private var selected: Set<String> { selectionLocked ? Set(tunnel.configuredIDs) : included }
    private var chosen: [Peer] { servers.filter { selected.contains($0.peerID) } }
    private var canStart: Bool { !chosen.isEmpty && chosen.count == selected.count }
    @State private var candidate: Candidate?
    @State private var picking = false
    @State private var approving = false
    @State private var enablingOnDemand = false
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
                        if !tunnel.idle {
                            Button("Disconnect") { tunnel.disconnect() }
                                .disabled(tunnel.busy || tunnel.status == .disconnecting)
                        }
                        if let local, tunnel.onDemandEnabled {
                            Button("Turn off VPN On Demand") { disableOnDemand(local) }
                                .disabled(tunnel.busy)
                        }
                        if rejectedPin != nil {
                            Button("Remove invalid server file", role: .destructive) { confirmingDiscard = true }
                                .disabled(tunnel.busy || !tunnel.idle)
                        }
                    }
                } else if !loaded {
                    ProgressView("Checking this device…")
                } else if let local, let server {
                    serverList(local)
                    serverDetails(server, local: local)
                        .id(server.peerID)
                } else {
                    if let local, selectionLocked {
                        Section("Saved VPN") {
                            if !tunnel.idle { Button("Disconnect") { tunnel.disconnect() } }
                            if tunnel.onDemandEnabled {
                                Button("Turn off VPN On Demand") { disableOnDemand(local) }
                            }
                        }
                        .disabled(tunnel.busy)
                    }
                    setup
                }
                Section("Privacy and testing") {
                    Text("QuantumCat routes traffic to the connected servers and resolves their private hostnames. Other traffic uses your usual connection. Any app on this device can try their published services. Servers see destinations and a relay can see connection metadata.")
                    Text("This protocol is experimental. Use test services and keep sensitive traffic off this tunnel.")
                }
                .font(.footnote)
                .foregroundStyle(.secondary)
            }
            .onChange(of: included) { _, ids in
                UserDefaults.standard.set(ids.sorted(), forKey: "server.included")
            }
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
            .sheet(item: $candidate, onDismiss: { Task { await reload() } }) { pending in
                VerificationView(server: pending.peer) {
                    do {
                        try Pairing.saveServer(pending.peer)
                        updateServers(servers + [pending.peer])
                        focusID = pending.peer.peerID
                        if !tunnel.onDemandEnabled { included.insert(focusID) }
                        adding = false
                    } catch {
                        tunnel.errorMessage = "Couldn’t save this server. \(error.localizedDescription)"
                    }
                    candidate = nil
                }
            }
            .alert(enablingOnDemand ? "Enable VPN On Demand?" : "Enable QuantumCat VPN?", isPresented: $approving) {
                Button(enablingOnDemand ? "Enable" : "Connect") {
                    guard let local, canStart else { return }
                    let ids = selected
                    let enable = enablingOnDemand
                    Task {
                        if enable {
                            await tunnel.setOnDemand(true, servers: servers, selected: ids, local: local)
                        } else {
                            await tunnel.connect(servers: servers, selected: ids, local: local)
                        }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                let action = enablingOnDemand
                    ? "An app that connects by name to one of these hosts or its subdomains can start the VPN for all checked servers."
                    : "Connect to the checked servers?"
                Text("\(action)\n\n\(chosen.map(\.hostname).joined(separator: ", "))\n\nAll apps can reach their published ports. This may disconnect another VPN.")
            }
            .alert("Remove invalid server file?", isPresented: $confirmingDiscard, presenting: rejectedPin) { pin in
                Button("Remove file", role: .destructive) {
                    Task {
                        guard !working, !tunnel.busy, tunnel.idle else { return }
                        working = true
                        do {
                            try await tunnel.discard(pin, local: local)
                            loaded = false
                        } catch {
                            tunnel.errorMessage = error.localizedDescription
                        }
                        working = false
                        await reload()
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text("Your device identity stays on this device. QuantumCat will remove missing pairings from its saved VPN settings. To pair again, import and verify the server file.")
            }
            .alert("Remove this pairing?", isPresented: $removing) {
                Button("Remove", role: .destructive) {
                    Task {
                        if let server, let local, await tunnel.remove(server: server, servers: servers, local: local) {
                            servers.removeAll { $0.peerID == server.peerID }
                            included.remove(server.peerID)
                            focusID = servers.first?.peerID ?? ""
                        }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Remove \(server?.displayName ?? "this server") from this device? Your identity and other pairings stay in place. To revoke access, also remove this device on the server.")
            }
            .alert("QuantumCat", isPresented: Binding(
                get: { candidate == nil && tunnel.errorMessage != nil },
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
                importActions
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

    @ViewBuilder private var importActions: some View {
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
    }

    @ViewBuilder private func identityDetails(_ local: Peer) -> some View {
        Label(mode == .enclave ? "Secure Enclave" : "Test key file",
              systemImage: mode == .enclave ? "key.fill" : "exclamationmark.triangle")
        CopyValue(title: "This device’s ID", value: local.peerID)
            .accessibilityIdentifier("identity.peerID")
        ShareLink(item: PublicDescriptor(data: local.descriptor), preview: SharePreview("phone.qpeer")) {
            Label("Share public identity", systemImage: "square.and.arrow.up")
        }
    }

    @ViewBuilder private func serverList(_ local: Peer) -> some View {
        Section {
            ForEach(servers) { peer in
                let checked = selected.contains(peer.peerID)
                let focused = server?.peerID == peer.peerID
                HStack(spacing: 10) {
                    Button {
                        if checked { included.remove(peer.peerID) } else { included.insert(peer.peerID) }
                    } label: {
                        Image(systemName: checked ? "checkmark.circle.fill" : "circle")
                            .font(.title2).frame(width: 36, height: 44)
                            .foregroundStyle(checked ? Color.accentColor : Color.secondary)
                    }
                    .accessibilityIdentifier("server.include.\(peer.peerID)")
                    .accessibilityLabel("Include \(peer.name) in VPN")
                    .accessibilityAddTraits(checked ? .isSelected : [])
                    .disabled(selectionLocked || tunnel.busy)
                    Button {
                        focusID = peer.peerID
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(peer.name).font(.headline)
                                    Text(String(peer.peerID.suffix(8))).font(.caption.monospaced()).foregroundStyle(.secondary)
                                }
                                HStack(spacing: 5) {
                                    if tunnel.reports[peer.peerID]?.available == true {
                                        Circle().fill(.green).frame(width: 7, height: 7)
                                    }
                                    Text(tunnel.label(for: peer.peerID)).font(.subheadline).foregroundStyle(.secondary)
                                }
                            }
                            Spacer(minLength: 4)
                            Image(systemName: focused ? "chevron.down" : "chevron.right")
                                .font(.footnote.bold()).foregroundStyle(focused ? Color.accentColor : Color.secondary)
                        }
                        .contentShape(Rectangle())
                    }
                    .accessibilityIdentifier("server.select.\(peer.peerID)")
                    .accessibilityAddTraits(focused ? .isSelected : [])
                    .accessibilityHint("Show hostname, address, SOCKS5 settings and pairing details")
                }
                .buttonStyle(.plain)
                .listRowBackground(focused ? Color.accentColor.opacity(0.09) : Color(uiColor: .secondarySystemGroupedBackground))
            }
            Button {
                if tunnel.idle {
                    enablingOnDemand = false
                    approving = true
                } else {
                    tunnel.disconnect()
                }
            } label: {
                Label(tunnel.idle ? (chosen.count > 1 ? "Connect to \(chosen.count) servers" : "Connect")
                                  : "Disconnect", systemImage: "power")
                    .font(.headline).frame(maxWidth: .infinity)
                    .overlay(alignment: .trailing) {
                        if tunnel.busy || (!tunnel.idle && tunnel.status != .connected) { ProgressView() }
                    }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .accessibilityIdentifier("tunnel.connect")
            .disabled(tunnel.busy || tunnel.status == .disconnecting || (tunnel.idle && !canStart))

            Toggle(isOn: Binding(
                get: { tunnel.onDemandEnabled },
                set: { enabled in
                    if enabled {
                        enablingOnDemand = true
                        approving = true
                    } else {
                        disableOnDemand(local)
                    }
                }
            )) {
                Label("VPN On Demand", systemImage: "bolt.horizontal.circle")
            }
            .accessibilityIdentifier("tunnel.onDemand")
            .disabled(tunnel.busy || (!tunnel.onDemandEnabled && (!tunnel.idle || !canStart)))

            DisclosureGroup(isExpanded: $adding) {
                Text("Authorize this device on the new server, then import its public .qpeer file.")
                    .font(.footnote).foregroundStyle(.secondary)
                ShareLink(item: PublicDescriptor(data: local.descriptor), preview: SharePreview("phone.qpeer")) {
                    Label("Share public identity", systemImage: "square.and.arrow.up")
                }
                importActions
            } label: {
                Label("Add server", systemImage: "plus")
            }
        } header: {
            Text("Servers")
        } footer: {
            if tunnel.onDemandEnabled && !canStart {
                Text("A saved server is missing. Turn off VPN On Demand to update the selection.")
            } else if tunnel.needsRuleRepair {
                Text("The saved VPN rules don’t match the selected hostnames. Turn off VPN On Demand, disconnect and enable it again.")
            } else if tunnel.onDemandEnabled {
                Text("Apps that connect by name can start the VPN. Apps that resolve names separately may need you to connect first. To change servers, turn off VPN On Demand and disconnect.")
            } else if tunnel.idle {
                Text("Tap a server for its hostname. VPN On Demand lets compatible apps start the VPN by connecting to a checked hostname.")
            } else {
                Text("Disconnect to change servers or enable VPN On Demand.")
            }
        }
    }

    private func disableOnDemand(_ local: Peer) {
        let ids = selected
        Task {
            if await tunnel.setOnDemand(false, servers: servers, selected: ids, local: local), loaded {
                included = ids.intersection(servers.map(\.peerID))
            }
        }
    }

    @ViewBuilder private func serverDetails(_ server: Peer, local: Peer) -> some View {
        Section {
            if tunnel.hasLegacyRoutes {
                Text("This connection uses an older VPN profile. Reconnect from QuantumCat to use hostnames.")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                CopyValue(title: "Server hostname", value: server.hostname)
                    .accessibilityIdentifier("server.hostname")
            }
            CopyValue(title: "Server IPv6 address", value: server.address)
                .accessibilityIdentifier("server.address")
            DisclosureGroup("SOCKS5 proxy") {
                CopyValue(title: "Proxy host", value: server.address)
                    .accessibilityIdentifier("server.proxyHost")
                LabeledContent("TCP port", value: "1")
                LabeledContent("Authentication", value: "None")
                Text("Choose SOCKS5 in your app and use proxy DNS for hostnames. The server accepts TCP CONNECT only for destinations it allows.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            if let report = tunnel.reports[server.peerID] {
                if report.path == "Unavailable" {
                    Text("This server is unavailable. Check its pairing and reconnect to retry.")
                        .font(.footnote).foregroundStyle(.orange)
                }
                DisclosureGroup("Tunnel details") {
                    LabeledContent("Signing key", value: report.usingEnclave ? "Secure Enclave" : "Test key file")
                    if let renewal = report.lastRenewal {
                        LabeledContent("Last verified renewal") {
                            Text(renewal, format: .dateTime.hour().minute().second())
                        }
                    } else if report.available {
                        Text("The session renews automatically every 45 minutes.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
            DisclosureGroup("Pairing details") {
                identityDetails(local)
                CopyValue(title: "Server ID", value: server.peerID)
                    .accessibilityIdentifier("server.peerID")
                Button("Remove this server", role: .destructive) { removing = true }
                    .disabled(selectionLocked || tunnel.busy)
            }
        } header: {
            Text(server.displayName)
        }
        if tunnel.status == .connected, tunnel.configuredIDs.contains(server.peerID) {
            Ping6View(tunnel: tunnel, peerID: server.peerID)
        }
        if let status = tunnel.reports[server.peerID]?.transport {
            TransportStatusView(status: status)
        }
    }

    private func updateServers(_ pins: [Peer]) {
        let key = "server.hostnameSuffixes"
        let saved = Set(UserDefaults.standard.stringArray(forKey: key) ?? [])
        let named = OnDemand.distinguish(pins, suffixed: saved)
        let assigned = Set(named.filter(\.needsHostnameSuffix).map(\.peerID))
        if assigned != saved { UserDefaults.standard.set(assigned.sorted(), forKey: key) }
        servers = named.sorted { ($0.name, $0.peerID) < ($1.name, $1.peerID) }
    }

    private func reload() async {
        if !loaded { await loadIdentity() }
        if candidate == nil, let local {
            await tunnel.refresh(servers: loaded ? servers : nil, local: local)
        }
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
            } else {
                local = nil
            }
            let pins = try await Task.detached { try Pairing.loadServers() }.value
            updateServers(pins)
            let known = Set(pins.map(\.peerID))
            if let saved = UserDefaults.standard.stringArray(forKey: "server.included") {
                included = known.intersection(saved)
            } else {
                included = known
            }
            loaded = true
            #if DEBUG
            #if targetEnvironment(simulator)
            // Test fixtures go through the same manual verification sheet.
            if local != nil, let fixture = ProcessInfo.processInfo.environment["QCAT_SIMULATOR_PEER"] {
                try review(Data(fixture.utf8))
            }
            #endif
            // Optional USB handoff for a development phone. The public files
            // stay in the app sandbox, separate from the extension's pins.
            if let local, CommandLine.arguments.contains("--usb-pairing") {
                do {
                    let documents = URL.documentsDirectory
                    try local.descriptor.write(to: documents.appendingPathComponent("phone.qpeer"),
                                               options: [.atomic, .completeFileProtection])
                    let incoming = documents.appendingPathComponent("incoming.qpeer")
                    if FileManager.default.fileExists(atPath: incoming.path) {
                        let bytes = try Candidate.read(incoming)
                        let incomingPeer = try Pairing.parseServer(bytes)
                        if !servers.contains(where: { $0.peerID == incomingPeer.peerID }) { try review(bytes) }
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
        guard !servers.contains(where: { $0.peerID == peer.peerID || $0.address == peer.address }) else {
            tunnel.errorMessage = "This server identity or IPv6 address is already paired."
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
                        .accessibilityIdentifier("server.verified")
                    Button("Pair server", action: confirm)
                        .accessibilityIdentifier("server.pair")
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
