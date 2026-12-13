import SwiftUI

struct CopyValue: View {
    let title: String
    let value: String
    @State private var copied = false

    // Give SwiftUI safe line breaks. Automatic hyphenation can otherwise
    // introduce a misleading extra character in the middle of a fingerprint.
    private var display: String {
        guard value.hasPrefix("qpeer:") else { return value }
        let id = value.dropFirst(6)
        return "qpeer:" + stride(from: 0, to: id.count, by: 4)
            .map { String(id.dropFirst($0).prefix(4)) }
            .joined(separator: "\u{200B}")
    }

    var body: some View {
        Button {
            UIPasteboard.general.setItems([["public.utf8-plain-text": value]], options: [.localOnly: true])
            copied = true
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(copied ? "Copied" : title).font(.caption).foregroundStyle(.secondary)
                    Text(verbatim: display).font(.system(.footnote, design: .monospaced))
                        .foregroundStyle(.primary).fixedSize(horizontal: false, vertical: true)
                        .accessibilityLabel(value)
                }
                Spacer(minLength: 0)
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .foregroundStyle(.tint)
                    .contentTransition(.symbolEffect(.replace))
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint("Copy to this device")
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }
}

private enum Service: String, CaseIterable {
    case ssh = "SSH", http = "HTTP", https = "HTTPS", tcp = "TCP", udp = "UDP"

    var portLabel: String { self == .udp ? "Published UDP port" : "Published TCP port" }

    var defaultPort: String {
        switch self {
        case .ssh: "22"
        case .http: "18080"
        case .https: "443"
        case .tcp, .udp: ""
        }
    }
}

struct ServicesView: View {
    let server: Peer
    let connected: Bool
    @Environment(\.openURL) private var openURL
    @AppStorage private var service: Service
    @AppStorage private var port: String
    @State private var noHandler = false
    @FocusState private var editing: Bool

    private struct BookmarkKeys {
        let kind: String
        let port: String

        init(_ peerID: String) {
            kind = "bookmark.\(peerID).kind"
            port = "bookmark.\(peerID).port"
        }
    }

    init(server: Peer, connected: Bool) {
        self.server = server
        self.connected = connected
        let keys = BookmarkKeys(server.peerID)
        _service = AppStorage(wrappedValue: Service.ssh, keys.kind)
        _port = AppStorage(wrappedValue: Service.ssh.defaultPort, keys.port)
    }

    static func clearBookmark(for peerID: String) {
        let keys = BookmarkKeys(peerID)
        UserDefaults.standard.removeObject(forKey: keys.kind)
        UserDefaults.standard.removeObject(forKey: keys.port)
    }

    // Only the original single-server pairing owns the unscoped defaults.
    static func migrateBookmark(to peerID: String) {
        let defaults = UserDefaults.standard
        guard defaults.object(forKey: "bookmark.kind") != nil ||
                defaults.object(forKey: "bookmark.port") != nil else { return }
        let keys = BookmarkKeys(peerID)
        if defaults.object(forKey: keys.kind) == nil, defaults.object(forKey: keys.port) == nil {
            let kind = defaults.string(forKey: "bookmark.kind").flatMap(Service.init(rawValue:)) ?? .ssh
            defaults.set(kind.rawValue, forKey: keys.kind)
            defaults.set(defaults.string(forKey: "bookmark.port") ?? kind.defaultPort, forKey: keys.port)
        }
        defaults.removeObject(forKey: "bookmark.kind")
        defaults.removeObject(forKey: "bookmark.port")
    }

    var body: some View {
        Section {
            Picker("Service", selection: $service) {
                ForEach(Service.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .accessibilityIdentifier("service.kind")
            .onChange(of: service) { _, new in port = new.defaultPort }

            HStack {
                Text(service.portLabel)
                Spacer()
                TextField("Port", text: $port)
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing)
                    .focused($editing)
                    .frame(minWidth: 60, maxWidth: 100)
                    // Keep digits clear of the floating keyboard accessory.
                    .padding(.trailing, editing ? 68 : 0)
                    .accessibilityLabel(service.portLabel)
                    .accessibilityIdentifier("service.port")
                    // A Section-level toolbar can be repeated for each List row.
                    .toolbar {
                        ToolbarItemGroup(placement: .keyboard) {
                            Spacer()
                            Button("Done") { editing = false }
                                .accessibilityIdentifier("service.done")
                        }
                    }
            }
            .contentShape(Rectangle())
            .onTapGesture { editing = true }
            if let number = UInt16(port), number >= (service == .udp ? 1 : 2) {
                let endpoint = "[\(server.address)]:\(number)"
                if service == .tcp || service == .udp {
                    CopyValue(title: "Host and port", value: endpoint)
                        .accessibilityIdentifier("service.endpoint")
                } else if let url = URL(string: "\(service.rawValue.lowercased())://\(endpoint)") {
                    CopyValue(title: "Link", value: url.absoluteString)
                        .accessibilityIdentifier("service.endpoint")
                    Button {
                        openURL(url) { accepted in noHandler = !accepted }
                    } label: {
                        Label(service == .ssh ? "Open in SSH app" : "Open in browser",
                              systemImage: "arrow.up.forward.app")
                    }
                    .disabled(!connected)
                }
            } else {
                Text(service == .udp ? "Enter a UDP port from 1 to 65535." :
                     "Enter a TCP port from 2 to 65535. TCP port 1 is reserved for SOCKS5.")
                    .font(.footnote).foregroundStyle(.orange)
            }
        } header: {
            Text("Service shortcut")
        } footer: {
            if service == .udp {
                Text("Publish a UDP service with `qcat serve --udp`. While connected, use the server’s IPv6 address and published UDP port in your app. The IPv6 MTU is 1280 bytes. Keep each unfragmented UDP payload at or below 1232 bytes.")
            } else {
                Text("Choose the port published by qcat serve --tcp. Other apps can use the server IPv6 address and port while connected.")
            }
        }
        .alert("No app opened the link", isPresented: $noHandler) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("Copy the server address and port into a compatible app.")
        }

        Section {
            DisclosureGroup("SOCKS5 proxy") {
                CopyValue(title: "Proxy host", value: server.address)
                LabeledContent("TCP port", value: "1")
                LabeledContent("Authentication", value: "None")
                Text("Choose SOCKS5 in a compatible app. Use server-side DNS for names. Only TCP CONNECT to exact targets allowed by the server is supported.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}
