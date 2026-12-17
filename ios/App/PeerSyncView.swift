import CloudKit
import SwiftUI

// Attach to the window, so foreground sync continues when the Mac detail
// pane is showing a server instead of This Mac. Never run from the tunnel.
struct PeerSyncLifecycle: ViewModifier {
    @Environment(\.scenePhase) private var phase
    @ObservedObject var sync: PeerSync
    let servers: [Peer]?

    private var activePins: [Data]? {
        guard phase == .active, PeerCloud.configured, sync.enabled else { return nil }
        return servers?.map(\.descriptor)
    }

    func body(content: Content) -> some View {
        content
            .onReceive(NotificationCenter.default.publisher(for: .CKAccountChanged).receive(on: DispatchQueue.main)) { _ in
                sync.accountDidChange()
            }
            .task(id: activePins) {
                guard activePins != nil, let servers else { return }
                while !Task.isCancelled {
                    await sync.sync(servers: servers)
                    try? await Task.sleep(for: .seconds(120))
                }
            }
    }
}

struct PeerSyncView: View {
    @ObservedObject var sync: PeerSync
    let servers: [Peer]
    let useCloud: @MainActor (Peer, Peer) async throws -> Void
    let review: (Peer) -> Void

    private enum Prompt {
        case enable
        case remove(Peer)
        case replace(Peer, Peer)

        var title: String {
            switch self {
            case .enable: "Sync servers with iCloud?"
            case .remove: "Remove this server from iCloud?"
            case .replace: "Which copy do you want to keep?"
            }
        }
    }

    @State private var prompt: Prompt?
    private var available: [Peer] {
        sync.available(excluding: servers)
    }

    var body: some View {
        Section {
            Toggle("Sync Server List", systemImage: "icloud", isOn: Binding(
                get: { sync.enabled },
                set: { if $0 { prompt = .enable } else { sync.disable() } }
            ))
            .toggleStyle(.switch)
            .disabled(!sync.enabled && (!PeerCloud.configured || sync.busy))
            .accessibilityIdentifier("icloud.sync")
            if sync.enabled || sync.busy {
                HStack {
                    if sync.busy {
                        ProgressView().controlSize(.small)
                        Text("Syncing…")
                    } else if let date = sync.lastSync {
                        Text("Last synced \(date, style: .relative) ago")
                    }
                    Spacer()
                    Button("Refresh", systemImage: "arrow.clockwise") { update(.refresh) }
                        .disabled(sync.busy || !PeerCloud.configured)
                }
                .font(.callout)
                .foregroundStyle(.secondary)
            }
            if let error = sync.error {
                Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            if sync.enabled, sync.lastSync != nil {
                ForEach(available) { peer in
                    HStack {
                        Text(peer.displayName)
                        Spacer()
                        Button("Review…") { review(peer) }
                            .accessibilityIdentifier("icloud.review.\(peer.id)")
                        removeButton(peer)
                    }
                    .buttonStyle(.borderless)
                }
                if !servers.isEmpty {
                    DisclosureGroup("Paired on This Device") {
                        ForEach(servers) { peer in
                            pairedRow(peer)
                        }
                    }
                } else if available.isEmpty {
                    Text("No servers in iCloud yet. Pair one on any synced device.")
                        .foregroundStyle(.secondary)
                }
            }
        } header: {
            Text("iCloud")
        } footer: {
            if !PeerCloud.configured {
                Text("This build has no iCloud container configured.")
            } else if sync.enabled {
                Text("Review each new server and authorize this device on it. Removing an iCloud copy leaves existing pairings in place.")
            } else {
                Text("Find servers from your other devices. Each device keeps its own key and verifies each server.")
            }
        }
        .alert(prompt?.title ?? "", isPresented: Binding(
            get: { prompt != nil }, set: { if !$0 { prompt = nil } }
        ), presenting: prompt) { action in
            switch action {
            case .enable:
                Button("Enable Sync") { Task { await sync.enable(servers: servers) } }
            case .remove(let peer):
                Button("Remove from iCloud", role: .destructive) { update(.remove(peer)) }
            case .replace(let local, let remote):
                Button("Use iCloud Copy") { update(.useCloud(remote, replacing: local, apply: useCloud)) }
                Button("Use This Device’s Copy") { update(.publish(local, replacing: remote)) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { action in
            switch action {
            case .enable:
                Text("Upload existing and newly paired servers’ names, public keys, IDs and network endpoints to your private iCloud database. Your keys and VPN settings stay here. Turning off sync leaves the iCloud copies in place.")
            case .remove(let peer):
                Text("Remove \(peer.displayName) from the shared list? This keeps every device’s pairing and access unchanged.")
            case .replace(let local, let remote):
                let difference = local.name == remote.name && local.address == remote.address
                    ? "The network endpoints differ. The server ID and IPv6 address match."
                    : "Both copies have the same server ID."
                Text("This device\n\(local.name) · \(local.address)\n\niCloud\n\(remote.name) · \(remote.address)\n\n\(difference) Choose iCloud to update only this device, or this device to replace the shared copy. Local names stay private.")
            }
        }
    }

    private func pairedRow(_ peer: Peer) -> some View {
        HStack {
            Text(peer.displayName)
            Spacer()
            if let copy = sync.peers.first(where: { $0.id == peer.id }) {
                if copy.descriptor != peer.descriptor,
                   copy.descriptor != (try? Pairing.parseServer(peer.descriptor))?.descriptor {
                    Button("Details Differ…") { prompt = .replace(peer, copy) }
                        .accessibilityIdentifier("icloud.resolve.\(peer.id)")
                } else {
                    Image(systemName: "checkmark.icloud").accessibilityLabel("In iCloud")
                }
                removeButton(copy)
            } else {
                Button("Add to iCloud") { update(.publish(peer, replacing: nil)) }
            }
        }
        .buttonStyle(.borderless)
        .disabled(sync.busy)
    }

    private func removeButton(_ peer: Peer) -> some View {
        Button("Remove from iCloud", systemImage: "icloud.slash") { prompt = .remove(peer) }
            .labelStyle(.iconOnly)
            .help("Remove from iCloud")
            .disabled(sync.busy)
    }

    private func update(_ change: PeerSync.Change) {
        Task { await sync.sync(servers: servers, change: change) }
    }
}

struct RenamePeerButton: View {
    let peer: Peer
    let rename: @MainActor (String?) async throws -> Void
    @State private var editing = false
    @State private var draft = ""
    @State private var saving = false
    @State private var error: String?

    var body: some View {
        Button("Rename Locally…", systemImage: "pencil") {
            draft = peer.localName ?? ""
            error = nil
            editing = true
        }
        .accessibilityIdentifier("server.rename")
        .sheet(isPresented: $editing) {
            NavigationStack {
                Form {
                    Section {
                        LabeledContent("Server name", value: peer.name)
                        TextField("Local name", text: $draft, prompt: Text("Use server name"))
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.asciiCapable)
                            #endif
                            .accessibilityIdentifier("server.localName")
                            .onChange(of: draft) { error = nil }
                        if let label = try? Pairing.normalizedLocalName(draft) {
                            Text("\(label).qcat.internal").font(.body.monospaced()).textSelection(.enabled)
                        } else if !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            Text("Use 1–63 letters or digits with single hyphens between them.")
                                .foregroundStyle(.orange)
                        }
                        if peer.localName != nil {
                            Button("Use Server Name") { draft = "" }
                        }
                    } footer: {
                        Text("Changes the name and .qcat.internal hostname on this device only. Leave the name blank to remove the local override.")
                        #if os(macOS)
                        Text("Shared qcat sessions using the old name may disconnect. Command-line exports will use the new name.")
                        #endif
                    }
                    if let error { Text(error).foregroundStyle(.orange) }
                }
                .formStyle(.grouped)
                .navigationTitle("Rename Locally")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { editing = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Save") {
                            saving = true
                            Task {
                                defer { saving = false }
                                do {
                                    try await rename(Pairing.normalizedLocalName(draft))
                                    editing = false
                                } catch { self.error = error.localizedDescription }
                            }
                        }
                        .disabled(!canSave)
                    }
                }
            }
            .disabled(saving)
            .interactiveDismissDisabled(saving)
            #if os(macOS)
            .frame(width: 460, height: 360)
            #endif
        }
    }

    private var canSave: Bool {
        do { return try Pairing.normalizedLocalName(draft) != peer.localName }
        catch { return false }
    }
}
