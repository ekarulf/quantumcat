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
    let review: (Peer) -> Void

    private enum Prompt {
        case enable
        case remove(Peer)
        case replace(Peer, Peer)

        var title: String {
            switch self {
            case .enable: "Sync servers with iCloud?"
            case .remove: "Remove this server from iCloud?"
            case .replace: "Replace server details in iCloud?"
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
                Text("Replace \(remote.displayName) at \(remote.address) with \(local.displayName) at \(local.address)? To use the iCloud copy here, cancel, remove the local pairing, then review the server again.")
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
