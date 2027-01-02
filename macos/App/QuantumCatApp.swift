import AppKit
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

@main
enum QuantumCatMain {
    @MainActor static func main() {
        if CommandLine.arguments.dropFirst().elementsEqual(["--qcat-cli-helper-v1"]) {
            CLIHelper.run()
            return
        }
        QuantumCatApp.main()
    }
}

private struct QuantumCatApp: App {
    var body: some Scene {
        Window("QuantumCat", id: "main") {
            HomeView().frame(minWidth: 760, minHeight: 540)
        }
        .defaultSize(width: 860, height: 600)
        .windowResizability(.contentMinSize)
        .commands { SidebarCommands() }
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
        return try Pairing.importServer(bytes)
    }
}

private struct HomeView: View {
    @Environment(\.scenePhase) private var phase
    @StateObject private var tunnel = TunnelController()
    @StateObject private var peerSync = PeerSync()
    @State private var local: Peer?
    @State private var servers: [Peer] = []
    @State private var focusedID: String?
    @State private var columns: NavigationSplitViewVisibility = .all
    @State private var loaded = false
    @State private var working = false
    @State private var loadError: String?
    @State private var rejectedPin: RejectedServerPin?
    @State private var candidate: Peer?
    @State private var discovery: DiscoveryRequest?
    @State private var discoveredServer: DiscoveryResult?
    @State private var importing = false
    @State private var exporting = false
    @State private var approval: ConnectionApproval?
    @State private var cliEnabled: Bool?
    @State private var cliDefault: Bool?
    @State private var cliRequest: String?
    @State private var removing: Peer?
    @State private var discarding = false

    private var focused: Peer? { servers.first { $0.peerID == focusedID } }
    private var locked: Bool { !tunnel.idle || tunnel.onDemandEnabled }
    private var disconnected: [Peer] { servers.filter { !tunnel.activeIDs.contains($0.peerID) } }
    private var polling: Bool { phase == .active && tunnel.status == .connected }

    private var observedContent: some View {
        content
            .disabled(working || tunnel.busy)
            .overlay { if loaded && (working || tunnel.busy) { ProgressView().controlSize(.large) } }
            .modifier(PeerSyncLifecycle(sync: peerSync, servers: loaded && loadError == nil && local != nil ? servers : nil))
            .task(id: phase) {
                guard phase == .active, candidate == nil, discovery == nil, !importing, !exporting else { return }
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
    }

    var body: some View {
        observedContent
            .fileExporter(isPresented: $exporting, document: local.map(PublicIdentity.init),
                          contentType: PublicIdentity.type, defaultFilename: "mac.qpeer") { result in
                if case .failure(let error) = result { tunnel.errorMessage = error.localizedDescription }
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
                Task { await review(result) }
            }
            .sheet(item: $discovery, onDismiss: reviewDiscovery) { request in
                DiscoveryLinkView(request: request) { discoveredServer = $0 }
            }
            .sheet(item: $candidate) { peer in
                VerificationView(peer: peer) {
                    candidate = nil
                    Task { await pair(peer) }
                }
            }
            .alert(approval?.title ?? "", isPresented: Binding(get: { approval != nil },
                                                               set: { if !$0 { approval = nil } }), presenting: approval) { request in
                Button(request.action == .onDemand ? "Enable" : "Connect") {
                    guard let local, loadError == nil else { return }
                    Task { await tunnel.approve(request, servers: servers, local: local) }
                }
                Button("Cancel", role: .cancel) {}
            } message: { request in Text(request.message) }
            .alert("Remove server?", isPresented: Binding(get: { removing != nil },
                                                         set: { if !$0 { removing = nil } }), presenting: removing) { peer in
                Button("Remove", role: .destructive) {
                    Task {
                        guard let local,
                              await tunnel.remove(server: peer, servers: servers, local: local) else { return }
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
                if !tunnel.idle { Button("Disconnect All") { tunnel.disconnect() } }
                if tunnel.onDemandEnabled, let local {
                    Button("Turn Off VPN On Demand") { disableOnDemand(local) }
                }
                if cliEnabled != false, let local {
                    Button("Turn Off qcat CLI Access") { Task { await setCLISharing(.revoke, for: local.peerID) } }
                }
                if rejectedPin != nil {
                    Button("Remove Invalid Pairing", role: .destructive) { discarding = true }.disabled(!tunnel.idle)
                }
            }
        } else if loaded, let local {
            NavigationSplitView(columnVisibility: $columns) {
                sidebar(local)
                    .toolbar(removing: .sidebarToggle)
                    .navigationSplitViewColumnWidth(min: 190, ideal: 220, max: 300)
            } detail: {
                Form {
                    if let focused {
                        serverConnection(focused)
                        serverDetails(focused, local: local)
                    } else {
                        if !servers.isEmpty || locked { connection(local) }
                        identity(local)
                    }
                }
                .formStyle(.grouped)
                .navigationTitle(focused?.effectiveName ?? "This Mac")
                // The default toggle briefly overflows into the » menu while
                // the sidebar grows. Keep it beside the title at every width.
                .toolbar {
                    ToolbarItem(id: "toggleSidebar", placement: .navigation) {
                        let label = columns == .detailOnly ? "Show Sidebar" : "Hide Sidebar"
                        Button(label, systemImage: "sidebar.left") {
                            withAnimation { columns = columns == .detailOnly ? .all : .detailOnly }
                        }
                        .help(label)
                    }
                    .customizationBehavior(.disabled)
                }
            }
        } else if loaded {
            ScrollView {
                VStack(spacing: 20) {
                    Label("Set up QuantumCat", systemImage: "lock.shield").font(.title.bold())
                    Text("Reach your servers by name from apps on this Mac.")
                    GroupBox("Privacy and testing") { DataUseView().padding(8) }
                    Button("Create Secure Enclave Identity") { Task { await reload(create: true) } }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                }
                .frame(maxWidth: 500)
                .padding(32)
                .frame(maxWidth: .infinity)
            }
        } else {
            ProgressView("Checking this Mac…").frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func sidebar(_ local: Peer) -> some View {
        List(selection: $focusedID) {
            Label("This Mac", systemImage: "desktopcomputer")
                // The selection tag must wrap the badge for sidebar clicks to work.
                .badge(peerSync.available(excluding: servers).count)
                .tag(local.peerID)
            Section("Servers") {
                ForEach(servers) { peer in
                    HStack(spacing: 9) {
                        statusDot(peer)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(peer.effectiveName).fontWeight(.medium).lineLimit(1)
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
            Menu("Add Server", systemImage: "plus") {
                Button("Import Server File…", systemImage: "folder") { importing = true }
                    .keyboardShortcut("o")
                Button("Paste Server Link…", systemImage: "link") { discovery = DiscoveryRequest() }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding()
        }
    }

    private func statusDot(_ peer: Peer) -> some View {
        let available = tunnel.reports[peer.peerID]?.available == true
        let active = tunnel.activeIDs.contains(peer.peerID)
        return Circle()
            .fill(available ? Color.green : active ? Color.orange : Color.secondary)
            .frame(width: 8, height: 8)
            .accessibilityHidden(true)
    }

    private func serverConnection(_ peer: Peer) -> some View {
        let active = tunnel.activeIDs.contains(peer.peerID)
        return Section {
            HStack {
                statusDot(peer)
                Text(tunnel.label(for: peer.peerID)).font(.headline)
                Spacer()
                Button(active ? "Disconnect" : "Connect") {
                    if active {
                        Task { await tunnel.disconnect(peerID: peer.peerID) }
                    } else {
                        approval = ConnectionApproval(action: tunnel.idle ? .start : .add, targets: [peer])
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(active ? !tunnel.canChangePeers : !tunnel.canConnect)
                .accessibilityIdentifier("server.connect.\(peer.peerID)")
            }
        } footer: {
            if tunnel.hasLegacyRoutes {
                Text("This connection uses an older VPN profile. Reconnect from QuantumCat to use hostnames or add another server.")
            } else if tunnel.onDemandEnabled {
                Text("Manual changes apply to this session. Manage VPN On Demand under This Mac.")
            }
        }
    }

    private func connection(_ local: Peer) -> some View {
        let saved = servers.filter { tunnel.configuredIDs.contains($0.peerID) }
        let available = servers.filter { tunnel.reports[$0.peerID]?.available == true }.count
        return Section {
            HStack {
                if tunnel.status == .connected && tunnel.liveSelectionKnown {
                    Text("\(available) of \(servers.count) connected").font(.headline)
                } else {
                    Text(tunnel.statusLabel).font(.headline)
                }
                Spacer()
                Button("Connect All") {
                    approval = ConnectionApproval(action: tunnel.idle ? .start : .add, targets: disconnected)
                }
                .buttonStyle(.borderedProminent)
                .disabled(!tunnel.canConnect || disconnected.isEmpty)
                .accessibilityIdentifier("tunnel.connectAll")
                Button("Disconnect All") { tunnel.disconnect() }
                    .buttonStyle(.bordered)
                    .disabled(tunnel.idle || tunnel.status == .disconnecting)
                    .accessibilityIdentifier("tunnel.disconnectAll")
            }
            Toggle("VPN On Demand", isOn: Binding(
                get: { tunnel.onDemandEnabled },
                set: { enable in
                    if enable {
                        approval = ConnectionApproval(action: .onDemand, targets: servers)
                    } else {
                        disableOnDemand(local)
                    }
                }
            ))
            .toggleStyle(.switch)
            .disabled(!tunnel.onDemandEnabled && (!tunnel.idle || servers.isEmpty))
        } footer: {
            if tunnel.onDemandPaused {
                Text("VPN On Demand is paused while this profile is disabled. Connecting will resume the saved rules.")
            } else if tunnel.onDemandEnabled && saved.count != tunnel.configuredIDs.count {
                Text("Some saved servers are missing. Turn off VPN On Demand to update the settings.")
            } else if tunnel.needsRuleRepair {
                Text("The saved VPN rules don’t match the paired hostnames. Turn off VPN On Demand, disconnect all servers and enable it again.")
            } else if tunnel.onDemandEnabled {
                let count = saved.count == 1 ? "1 server" : "\(saved.count) servers"
                Text("VPN On Demand can reconnect \(count) when an app uses a saved hostname. Turn it off to stay disconnected.\n\(saved.map(\.hostname).joined(separator: ", "))")
            } else if !tunnel.idle {
                Text("Disconnect all servers before enabling VPN On Demand.")
            } else {
                Text("VPN On Demand lets compatible apps connect all paired servers by using any of their hostnames.")
            }
        }
    }

    private func disableOnDemand(_ local: Peer) {
        Task {
            await tunnel.setOnDemand(false, servers: servers, selected: Set(tunnel.configuredIDs), local: local)
        }
    }

    @ViewBuilder private func identity(_ local: Peer) -> some View {
        Section("Pair with an invitation") {
            Text("With qcat serve --discover running, open another terminal on the server and run qcat pair. Paste the two-minute invitation here. If all six digits match, approve on both devices.")
            Button("Paste Server Link…", systemImage: "link") { discovery = DiscoveryRequest() }
                .accessibilityIdentifier("discovery.open")
        }
        Section {
            Label("Secure Enclave", systemImage: "key.fill")
            CopyField("Mac ID", local.peerID)
            Button("Export Public Identity…", systemImage: "square.and.arrow.up") { exporting = true }
        } header: {
            Text("Mac identity")
        } footer: {
            Text("For file pairing, send mac.qpeer over a trusted channel. Compare the full Mac ID before granting access on the server.")
        }
        commandLineAccess(local)
        if PeerCloud.configured {
            PeerSyncView(sync: peerSync, servers: servers, useCloud: { pin, copy in
                servers = try await tunnel.edit(pin, change: .useCloud(copy), servers: servers, local: local)
            }) { peer in
                do { try review(peer, local: local) }
                catch { tunnel.errorMessage = error.localizedDescription }
            }
        }
        Section("Pair with files") {
            CopyField("Authorize this Mac", "qcat peer add mac mac.qpeer")
            CopyField("Example for SSH", "qcat serve --tcp 22=127.0.0.1:22 --export server.qpeer")
            Button("Import Server File…", systemImage: "folder") { importing = true }
        }
        Section("Privacy and testing") { DataUseView() }
    }

    private func commandLineAccess(_ local: Peer) -> some View {
        Section {
            if cliEnabled != nil {
                Toggle("Allow qcat CLI access", isOn: Binding(
                    get: { cliEnabled == true },
                    set: { enabled in
                        if enabled {
                            cliRequest = local.peerID
                        } else {
                            Task { await setCLISharing(.revoke, for: local.peerID) }
                        }
                    }
                ))
                .toggleStyle(.switch)
                .accessibilityIdentifier("identity.cliAccess")
            } else {
                LabeledContent("qcat CLI access", value: "Unknown")
                Button("Turn Off qcat CLI Access") { Task { await setCLISharing(.revoke, for: local.peerID) } }
            }
            if cliEnabled == true && cliDefault != nil {
                Toggle(isOn: Binding(
                    get: { cliDefault == true },
                    set: { useApp in
                        Task { await setCLISharing(useApp ? .makeDefault : .standalone, for: local.peerID) }
                    }
                )) {
                    Text("Use the app’s peers and keys by default")
                    Text("When this is off, new commands use the CLI’s own peers and keys.")
                }
                .toggleStyle(.switch)
                .accessibilityIdentifier("identity.cliUseAppByDefault")
            } else if cliDefault != false {
                // A default can be unreadable or still point to the app after access is revoked.
                if cliEnabled == true {
                    Button("Use the App’s Peers and Keys") {
                        Task { await setCLISharing(.makeDefault, for: local.peerID) }
                    }
                    .accessibilityIdentifier("identity.cliMakeDefault")
                }
                Button("Use the CLI’s Own Peers and Keys") {
                    Task { await setCLISharing(.standalone, for: local.peerID) }
                }
                .accessibilityIdentifier("identity.cliStandalone")
            }
            if cliEnabled == true {
                CopyField("List peers", cliDefault == true ? "qcat peer list" : "qcat --app peer list")
            }
        } footer: {
            if cliDefault == nil {
                Text("Couldn’t read the CLI settings. Choose a default to repair them. You can still run standalone commands with qcat --app=false.")
            } else if cliEnabled == true {
                Text("If you turn off access, CLI sessions using the app’s keys end at their next check. The VPN and other sessions stay connected.")
            } else if cliDefault == true {
                Text("qcat still uses the app by default. Choose the CLI’s own peers and keys to run commands without app access.")
            } else if cliEnabled == false {
                Text("Turning on access makes the app’s peers and keys the default for qcat and mosh-qcat, even when the VPN is off. You can change the default later.")
            }
        }
        .alert("Allow qcat CLI access?", isPresented: Binding(get: { cliRequest != nil },
                                                             set: { if !$0 { cliRequest = nil } }),
               presenting: cliRequest) { peerID in
            Button("Allow") { Task { await setCLISharing(.allow, for: peerID) } }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Any program running under your account will be able to list and connect to servers paired in QuantumCat, including servers you pair later, even when the VPN is off.\n\nqcat and mosh-qcat will use the app’s peers and keys by default. You can change the default without turning off access.")
        }
    }

    @ViewBuilder private func serverDetails(_ peer: Peer, local: Peer) -> some View {
        Section {
            CopyField("Hostname", peer.hostname)
            CopyField("IPv6 address", peer.address)
            if let renewal = tunnel.reports[peer.peerID]?.lastRenewal {
                LabeledContent("Last verified renewal") { Text(renewal, format: .dateTime.hour().minute().second()) }
            }
        } header: {
            Text("Use in your apps")
        } footer: {
            Text("Use the hostname with a published port. The IPv6 address works after connection. For SOCKS5, use TCP port 1.")
        }
        if tunnel.status == .connected, tunnel.activeIDs.contains(peer.peerID) {
            Ping6View(tunnel: tunnel, peerID: peer.peerID).id("ping6-\(peer.peerID)")
        }
        if let status = tunnel.reports[peer.peerID]?.transport {
            TransportStatusView(status: status).id(peer.peerID)
        }
        Section("Pairing") {
            CopyField("Server ID", peer.peerID)
            Button("Show Server QR Code…", systemImage: "qrcode") {
                discovery = DiscoveryRequest(server: peer)
            }
            .accessibilityIdentifier("discovery.share")
            RenamePeerButton(peer: peer) { alias in
                servers = try await tunnel.edit(peer, change: .rename(alias), servers: servers, local: local)
            }
            Button("Remove Server…", role: .destructive) { removing = peer }
                .disabled(tunnel.removalRestriction(peer) != nil)
            if let reason = tunnel.removalRestriction(peer) {
                Text(reason).font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    private enum CLIAction { case allow, revoke, makeDefault, standalone }

    private func setCLISharing(_ action: CLIAction, for peerID: String) async {
        guard !working, local?.peerID == peerID else { return }
        if action == .allow && (loadError != nil || cliEnabled != false) { return }
        if action == .makeDefault && (loadError != nil || cliEnabled != true) { return }
        working = true
        defer { working = false }
        do {
            try await Task.detached {
                switch action {
                case .allow, .revoke: try CLISharing.setEnabled(action == .allow, for: peerID)
                case .makeDefault, .standalone: try CLISharing.setDefault(action == .makeDefault, for: peerID)
                }
            }.value
            if action == .allow || action == .revoke { cliEnabled = action == .allow }
            cliDefault = action == .allow || action == .makeDefault
        } catch {
            // Revocation can succeed even if the preference failed to save.
            await refreshCLISharing(for: peerID)
            tunnel.errorMessage = error.localizedDescription
        }
    }

    private func refreshCLISharing(for peerID: String) async {
        cliDefault = try? await Task.detached { try CLISharing.usesAppByDefault() }.value
        do {
            cliEnabled = try await Task.detached { try CLISharing.isEnabled(for: peerID) }.value
        } catch {
            cliEnabled = nil
            tunnel.errorMessage = "Couldn’t check qcat CLI access. \(error.localizedDescription)"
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
            cliEnabled = nil
            cliDefault = nil
            if let local { await refreshCLISharing(for: local.peerID) }
            servers = try await Task.detached { try Pairing.loadServers() }.value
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

    private func reviewDiscovery() {
        defer { discoveredServer = nil }
        guard let discoveredServer, let local, loaded, loadError == nil else { return }
        do {
            switch discoveredServer {
            case .approvedInvitation(let peer):
                try checkNewServer(peer, local: local)
                Task { await pair(peer) }
            case .review(let peer):
                try review(peer, local: local)
            }
        } catch { tunnel.errorMessage = error.localizedDescription }
    }

    private func review(_ result: Result<URL, Error>) async {
        guard !working, let local else { return }
        working = true
        defer { working = false }
        do {
            let url = try result.get()
            let peer = try await Task.detached { try PublicIdentity.readServer(url) }.value
            try review(peer, local: local)
        } catch { tunnel.errorMessage = "Couldn’t import this server. \(error.localizedDescription)" }
    }

    private func checkNewServer(_ peer: Peer, local: Peer) throws {
        guard peer.peerID != local.peerID else { throw QCatError("Choose a server file from another device.") }
        guard !servers.contains(where: { $0.peerID == peer.peerID || $0.address == peer.address }) else {
            throw QCatError("This server identity or IPv6 address is already paired.")
        }
        _ = try OnDemand(servers: servers + [peer])
    }

    private func review(_ peer: Peer, local: Peer) throws {
        try checkNewServer(peer, local: local)
        candidate = peer
    }

    private func pair(_ peer: Peer) async {
        guard !working else { return }
        working = true
        defer { working = false }
        do {
            try await Task.detached { try Pairing.saveServer(peer) }.value
            servers.append(peer)
            servers.sort { ($0.effectiveName, $0.peerID) < ($1.effectiveName, $1.peerID) }
            focusedID = peer.peerID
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
            CopyField("IPv6 address", peer.address)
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
