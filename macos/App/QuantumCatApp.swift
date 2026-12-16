import AppKit
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

@main
struct QuantumCatApp: App {
    var body: some Scene {
        Window("QuantumCat", id: "main") {
            HomeView().frame(minWidth: 760, minHeight: 540)
        }
        .defaultSize(width: 860, height: 600)
        .windowResizability(.contentMinSize)
    }
}

// The export contains only the public descriptor returned by the Go bridge.
private struct PublicIdentity: FileDocument {
    static let type = UTType(exportedAs: "dev.quantumcat.qpeer", conformingTo: .data)
    static var readableContentTypes: [UTType] { [type] }
    let data: Data

    init(_ local: Peer) { data = local.descriptor }
    init(configuration: ReadConfiguration) throws {
        guard let bytes = configuration.file.regularFileContents else { throw CocoaError(.fileReadCorruptFile) }
        data = bytes
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }

    static func readServer(_ url: URL) throws -> Peer {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let info = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        let limit = 128 * 1024
        guard info.isRegularFile == true, let size = info.fileSize, (1...limit).contains(size) else {
            throw QCatError("Choose a public server file up to 128 KiB.")
        }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        guard let bytes = try file.read(upToCount: limit + 1), bytes.count == size else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return try Pairing.parseServer(bytes)
    }
}

private struct HomeView: View {
    @Environment(\.scenePhase) private var phase
    @StateObject private var tunnel = TunnelController()
    @State private var local: Peer?
    @State private var servers: [Peer] = []
    @State private var focusedID: String?
    @State private var included: Set<String> = []
    @State private var loaded = false
    @State private var working = false
    @State private var loadError: String?
    @State private var rejectedPin: RejectedServerPin?
    @State private var candidate: Peer?
    @State private var importing = false
    @State private var exporting = false
    @State private var approving = false
    @State private var enabling = false
    @State private var removing: Peer?
    @State private var discarding = false

    private var focused: Peer? { servers.first { $0.peerID == focusedID } }
    private var locked: Bool { !tunnel.idle || tunnel.onDemandEnabled }
    private var selected: Set<String> { locked ? Set(tunnel.configuredIDs) : included }
    private var chosen: [Peer] { servers.filter { selected.contains($0.peerID) } }
    private var canStart: Bool { !chosen.isEmpty && chosen.count == selected.count && loadError == nil }
    private var polling: Bool { phase == .active && tunnel.status == .connected }

    var body: some View {
        content
            .disabled(working || tunnel.busy)
            .overlay { if loaded && (working || tunnel.busy) { ProgressView().controlSize(.large) } }
            .task(id: phase) {
                guard phase == .active, candidate == nil, !importing, !exporting else { return }
                await reload()
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) {
                tunnel.statusChanged($0)
            }
            .task(id: polling) {
                while polling && !Task.isCancelled {
                    tunnel.pollPath()
                    try? await Task.sleep(for: .seconds(5))
                }
            }
            .onChange(of: included) { _, ids in
                UserDefaults.standard.set(ids.sorted(), forKey: "server.included")
            }
            .fileExporter(isPresented: $exporting, document: local.map(PublicIdentity.init),
                          contentType: PublicIdentity.type, defaultFilename: "mac.qpeer") { result in
                if case .failure(let error) = result { tunnel.errorMessage = error.localizedDescription }
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
                Task { await review(result) }
            }
            .sheet(item: $candidate) { peer in
                VerificationView(peer: peer) {
                    candidate = nil
                    Task { await pair(peer) }
                }
            }
            .alert(enabling ? "Enable VPN On Demand?" : "Connect to QuantumCat?", isPresented: $approving) {
                Button(enabling ? "Enable" : "Connect") {
                    guard let local, canStart else { return }
                    let ids = selected
                    let enable = enabling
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
                let names = chosen.map(\.hostname).joined(separator: ", ")
                let action = enabling
                    ? "An app that connects by name to one of these hosts or its subdomains can start the VPN for all checked servers."
                    : "QuantumCat will connect to the checked servers."
                Text("\(action)\n\n\(names)\n\nThis may disconnect another VPN. All apps on this Mac can reach the connected servers’ published ports.")
            }
            .alert("Remove server?", isPresented: Binding(get: { removing != nil },
                                                         set: { if !$0 { removing = nil } }), presenting: removing) { peer in
                Button("Remove", role: .destructive) {
                    Task {
                        guard let local, !locked,
                              await tunnel.remove(server: peer, servers: servers, local: local) else { return }
                        included.remove(peer.peerID)
                        servers.removeAll { $0.peerID == peer.peerID }
                        focusedID = servers.first?.peerID ?? local.peerID
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { peer in
                Text("This removes \(peer.displayName) from this Mac. To revoke access, remove this Mac on the server too.")
            }
            .alert("Remove invalid pairing?", isPresented: $discarding, presenting: rejectedPin) { pin in
                Button("Remove file", role: .destructive) {
                    Task {
                        do {
                            try await tunnel.discard(pin, local: local)
                            await reload()
                        } catch { tunnel.errorMessage = error.localizedDescription }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text("Your Mac’s identity stays in place. Import and verify a new server file to pair again.")
            }
            .alert("QuantumCat", isPresented: Binding(get: { candidate == nil && tunnel.errorMessage != nil },
                                                      set: { if !$0 { tunnel.errorMessage = nil } })) {
                Button("OK") { tunnel.errorMessage = nil }
            } message: { Text(tunnel.errorMessage ?? "") }
    }

    @ViewBuilder private var content: some View {
        if let loadError {
            ContentUnavailableView {
                Label("Couldn’t load QuantumCat", systemImage: "exclamationmark.triangle")
            } description: {
                Text(loadError)
            } actions: {
                Button("Try Again") { Task { await reload() } }
                if !tunnel.idle { Button("Disconnect") { tunnel.disconnect() } }
                if tunnel.onDemandEnabled, let local {
                    Button("Turn Off VPN On Demand") { disableOnDemand(local) }
                }
                if rejectedPin != nil {
                    Button("Remove Invalid Pairing", role: .destructive) { discarding = true }.disabled(!tunnel.idle)
                }
            }
        } else if loaded, let local {
            NavigationSplitView {
                sidebar(local)
                    .navigationSplitViewColumnWidth(min: 190, ideal: 220, max: 300)
            } detail: {
                Form {
                    if !servers.isEmpty || locked { connection(local) }
                    if let focused { serverDetails(focused) } else { identity(local) }
                }
                .formStyle(.grouped)
                .navigationTitle(focused?.name ?? "This Mac")
            }
        } else if loaded {
            ContentUnavailableView {
                Label("Set up QuantumCat", systemImage: "lock.shield")
            } description: {
                Text("Reach your servers by name from apps on this Mac. Start by creating a signing key in the Secure Enclave.")
                    .frame(maxWidth: 360)
            } actions: {
                Button("Create Secure Enclave Identity") { Task { await reload(create: true) } }
                    .buttonStyle(.borderedProminent).controlSize(.large)
            }
        } else {
            ProgressView("Checking this Mac…").frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func sidebar(_ local: Peer) -> some View {
        List(selection: $focusedID) {
            Label("This Mac", systemImage: "desktopcomputer").tag(local.peerID)
            Section("Servers") {
                ForEach(servers) { peer in
                    HStack(spacing: 9) {
                        Toggle("Include \(peer.name) in VPN", isOn: Binding(
                            get: { selected.contains(peer.peerID) },
                            set: { include in
                                if include { included.insert(peer.peerID) } else { included.remove(peer.peerID) }
                            }
                        ))
                        .labelsHidden().toggleStyle(.checkbox).disabled(locked)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(peer.name).fontWeight(.medium).lineLimit(1)
                            Text(tunnel.label(for: peer.peerID)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                    .padding(.vertical, 3)
                    .tag(peer.peerID)
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            Button("Add Server…", systemImage: "plus") { importing = true }
                .keyboardShortcut("o").frame(maxWidth: .infinity, alignment: .leading).padding()
        }
    }

    private func connection(_ local: Peer) -> some View {
        Section {
            HStack {
                Circle().fill(tunnel.status == .connected ? Color.green : Color.secondary).frame(width: 8, height: 8)
                Text(tunnel.statusLabel).font(.headline)
                Text("· \(selected.count) selected").foregroundStyle(.secondary)
                Spacer()
                Button(tunnel.idle ? "Connect" : "Disconnect") {
                    if tunnel.idle { enabling = false; approving = true } else { tunnel.disconnect() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(tunnel.status == .disconnecting || (tunnel.idle && !canStart))
            }
            Toggle("VPN On Demand", isOn: Binding(
                get: { tunnel.onDemandEnabled },
                set: { enable in
                    if enable {
                        enabling = true
                        approving = true
                    } else {
                        disableOnDemand(local)
                    }
                }
            ))
            .toggleStyle(.switch)
            .disabled(!tunnel.onDemandEnabled && (!tunnel.idle || !canStart))
        } footer: {
            if tunnel.onDemandEnabled && chosen.count != selected.count {
                Text("Some configured servers are missing. Turn off VPN On Demand to update the selection.")
            } else if tunnel.needsRuleRepair {
                Text("The saved VPN rules don’t match the selected hostnames. Turn off VPN On Demand, disconnect and enable it again.")
            } else if tunnel.onDemandEnabled {
                Text("Apps that connect by name can start the VPN. Apps that resolve names separately may need you to connect first. To change servers, turn off VPN On Demand and disconnect.")
            } else if !tunnel.idle {
                Text("Disconnect to change the selection or enable VPN On Demand.")
            } else {
                Text("Check servers in the sidebar. VPN On Demand lets compatible apps start the VPN by connecting to a checked hostname.")
            }
        }
    }

    private func disableOnDemand(_ local: Peer) {
        let ids = selected
        Task {
            if await tunnel.setOnDemand(false, servers: servers, selected: ids, local: local), loadError == nil {
                included = ids.intersection(servers.map(\.peerID))
            }
        }
    }

    @ViewBuilder private func identity(_ local: Peer) -> some View {
        Section {
            Label("Secure Enclave", systemImage: "key.fill")
            CopyField("Mac ID", local.peerID)
            Button("Export Public Identity…", systemImage: "square.and.arrow.up") { exporting = true }
        } header: {
            Text("Authorize this Mac")
        } footer: {
            Text("Send mac.qpeer over a trusted channel. Compare the full Mac ID before granting access on the server.")
        }
        Section("On the server") {
            CopyField("Authorize this Mac", "qcat peer add mac mac.qpeer")
            CopyField("Example for SSH", "qcat serve --tcp 22=127.0.0.1:22 --export server.qpeer")
            Button("Import Server File…", systemImage: "folder") { importing = true }
        }
    }

    @ViewBuilder private func serverDetails(_ peer: Peer) -> some View {
        Section {
            CopyField("Hostname", peer.hostname)
            CopyField("IPv6 address", peer.address)
            LabeledContent("Connection", value: tunnel.label(for: peer.peerID))
            if let renewal = tunnel.reports[peer.peerID]?.lastRenewal {
                LabeledContent("Last verified renewal") { Text(renewal, format: .dateTime.hour().minute().second()) }
            }
        } header: {
            Text("Use in your apps")
        } footer: {
            Text("Use the hostname with a published port. The IPv6 address works after connection. For SOCKS5, use TCP port 1.")
        }
        if tunnel.status == .connected, tunnel.configuredIDs.contains(peer.peerID) {
            Ping6View(tunnel: tunnel, peerID: peer.peerID).id("ping6-\(peer.peerID)")
        }
        if let status = tunnel.reports[peer.peerID]?.transport {
            TransportStatusView(status: status).id(peer.peerID)
        }
        Section("Pairing") {
            CopyField("Server ID", peer.peerID)
            Button("Remove Server…", role: .destructive) { removing = peer }
                .disabled(locked)
        }
    }

    private func reload(create: Bool = false) async {
        guard !working, !tunnel.busy else { return }
        working = true
        defer { working = false }
        do {
            local = try await Task.detached { () throws -> Peer? in
                let directory = try Pairing.directory()
                let key = create ? try DeviceIdentity.create(in: directory, mode: .enclave)
                                 : try DeviceIdentity.load(in: directory)
                return try key.map(Pairing.descriptor)
            }.value
            servers = try await Task.detached { try Pairing.loadServers() }.value
            let known = Set(servers.map(\.peerID))
            let previous = UserDefaults.standard.stringArray(forKey: "server.included")
            included = previous.map { known.intersection($0) } ?? known
            if focusedID != local?.peerID, focused == nil {
                focusedID = servers.first?.peerID ?? local?.peerID
            }
            loadError = nil
            rejectedPin = nil
            loaded = true
        } catch {
            loadError = error.localizedDescription
            rejectedPin = error as? RejectedServerPin
        }
        if let local { await tunnel.refresh(servers: loadError == nil ? servers : nil, local: local) }
    }

    private func review(_ result: Result<URL, Error>) async {
        guard !working, let local else { return }
        working = true
        defer { working = false }
        do {
            let url = try result.get()
            let peer = try await Task.detached { try PublicIdentity.readServer(url) }.value
            guard peer.peerID != local.peerID else { throw QCatError("Choose a server file from another device.") }
            guard !servers.contains(where: { $0.peerID == peer.peerID || $0.address == peer.address }) else {
                throw QCatError("This server identity or IPv6 address is already paired.")
            }
            _ = try OnDemand(servers: servers + [peer])
            candidate = peer
        } catch { tunnel.errorMessage = "Couldn’t import this server. \(error.localizedDescription)" }
    }

    private func pair(_ peer: Peer) async {
        guard !working else { return }
        working = true
        defer { working = false }
        do {
            try await Task.detached { try Pairing.saveServer(peer) }.value
            servers.append(peer)
            servers.sort { ($0.name, $0.peerID) < ($1.name, $1.peerID) }
            focusedID = peer.peerID
            if !locked { included.insert(peer.peerID) }
        } catch { tunnel.errorMessage = "Couldn’t pair this server. \(error.localizedDescription)" }
    }
}

private struct VerificationView: View {
    let peer: Peer
    let confirm: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var verified = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Label("Verify \(peer.name)", systemImage: "checkmark.shield").font(.title2.bold())
            Text("Run qcat identity show on the server. Compare every character of its PeerID over a separate trusted channel. Cancel if any character differs.")
            CopyField("Server ID", peer.peerID)
            CopyField("Hostname", peer.hostname)
            Toggle("I verified the entire server ID", isOn: $verified).toggleStyle(.checkbox)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Pair Server", action: confirm).keyboardShortcut(.defaultAction).disabled(!verified)
            }
        }
        .padding(24).frame(width: 540)
    }
}

private struct CopyField: View {
    let title: String
    let value: String
    @State private var copied = false

    init(_ title: String, _ value: String) { self.title = title; self.value = value }

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title).foregroundStyle(.secondary)
                Text(verbatim: value).font(.body.monospaced()).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button(copied ? "Copied" : "Copy \(title)", systemImage: copied ? "checkmark" : "doc.on.doc") {
                NSPasteboard.general.clearContents()
                copied = NSPasteboard.general.setString(value, forType: .string)
            }
            .buttonStyle(.borderless).labelStyle(.iconOnly).help("Copy \(title)")
            .task(id: copied) {
                guard copied else { return }
                try? await Task.sleep(for: .seconds(2))
                if !Task.isCancelled { copied = false }
            }
        }
        .onChange(of: value) { copied = false }
    }
}
