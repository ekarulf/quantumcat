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
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(copied ? "Copied" : title).font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                        .imageScale(.small)
                        .foregroundStyle(.tint)
                        .contentTransition(.symbolEffect(.replace))
                }
                Text(verbatim: display).font(.system(.footnote, design: .monospaced))
                    .foregroundStyle(.primary).fixedSize(horizontal: false, vertical: true)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(copied ? "Copied" : title)
        .accessibilityValue(value)
        .accessibilityHint("Copy to this device")
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }
}
