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
    case ssh = "SSH", http = "HTTP", https = "HTTPS", tcp = "TCP"

    var defaultPort: String {
        switch self {
        case .ssh: "22"
        case .http: "18080"
        case .https: "443"
        case .tcp: ""
        }
    }
}

struct ServicesView: View {
    let server: Peer
    let connected: Bool
    @Environment(\.openURL) private var openURL
    @AppStorage("bookmark.kind") private var service: Service = .ssh
    @AppStorage("bookmark.port") private var port = "22"
    @State private var noHandler = false
    @FocusState private var editing: Bool

    static func clearBookmark() {
        UserDefaults.standard.removeObject(forKey: "bookmark.kind")
        UserDefaults.standard.removeObject(forKey: "bookmark.port")
    }

    var body: some View {
        Section {
            Picker("Service", selection: $service) {
                ForEach(Service.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .onChange(of: service) { _, new in port = new.defaultPort }

            LabeledContent("Published TCP port") {
                TextField("Port", text: $port)
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing)
                    .focused($editing)
                    .frame(minWidth: 60, maxWidth: 100)
                    .accessibilityLabel("Published TCP port")
            }
            if let number = UInt16(port), number > 1 {
                let endpoint = "[\(server.address)]:\(number)"
                if service == .tcp {
                    CopyValue(title: "Host and port", value: endpoint)
                } else if let url = URL(string: "\(service.rawValue.lowercased())://\(endpoint)") {
                    CopyValue(title: "Link", value: url.absoluteString)
                    Button {
                        openURL(url) { accepted in noHandler = !accepted }
                    } label: {
                        Label(service == .ssh ? "Open in SSH app" : "Open in browser",
                              systemImage: "arrow.up.forward.app")
                    }
                    .disabled(!connected)
                }
            } else {
                Text("Enter a port from 2 to 65535. Port 1 is reserved for SOCKS5.")
                    .font(.footnote).foregroundStyle(.orange)
            }
        } header: {
            Text("Service shortcut")
        } footer: {
            Text("Choose the port published by qcat serve --tcp. Other apps can use the server IPv6 address and port while connected.")
        }
        .alert("No app opened the link", isPresented: $noHandler) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("Copy the server address and port into a compatible app.")
        }
        .toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button("Done") { editing = false }
            }
        }

        Section {
            DisclosureGroup("SOCKS5 proxy") {
                CopyValue(title: "Proxy host", value: server.address)
                LabeledContent("Port", value: "1")
                LabeledContent("Authentication", value: "None")
                Text("Choose SOCKS5 in a compatible app. Use server-side DNS for names. Only TCP CONNECT to exact targets allowed by the server is supported.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}
