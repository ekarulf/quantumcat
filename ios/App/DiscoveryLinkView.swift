import CoreImage.CIFilterBuiltins
import SwiftUI
#if os(iOS)
import AVFoundation
import VisionKit
#endif

/// Only a canonical ID crosses the Go bridge. Scanned URLs are never opened.
struct DiscoveryLink {
    private static let prefix = "https://discover.qcat.dev/peer/"
    let peerID: String
    var text: String { Self.prefix + peerID.dropFirst("qpeer:".count) }

    init?(peerID: String) {
        guard peerID.wholeMatch(of: #/qpeer:[A-Z2-7]{51}[AQ]/#) != nil else { return nil }
        self.peerID = peerID
    }

    init?(text: String) {
        let raw = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.hasPrefix(Self.prefix) else { return nil }
        self.init(peerID: "qpeer:" + raw.dropFirst(Self.prefix.count))
    }

    func lookup(matching saved: Peer?) throws -> Peer {
        if let saved {
            guard saved.peerID == peerID, (1...128 * 1024).contains(saved.descriptor.count) else {
                throw QCatError("Invalid saved server.")
            }
            return try saved.descriptor.withUnsafeBytes { bytes in
                try decodeQCat(qc_discover_server(peerID, bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count)))
            }
        }
        return try decodeQCat(qc_discover_server(peerID, nil, 0))
    }

    func qrImage() -> CGImage? {
        let code = CIFilter.qrCodeGenerator()
        code.message = Data(text.utf8)
        code.correctionLevel = "M"
        guard let matrix = code.outputImage else { return nil }
        // Keep a four-module quiet zone even in Dark Mode.
        let padded = matrix.composited(over: CIImage(color: .white)).cropped(to: matrix.extent.insetBy(dx: -4, dy: -4))
        let scaled = padded.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        return CIContext().createCGImage(scaled, from: scaled.extent)
    }
}

struct DiscoveryRequest: Identifiable {
    let id = UUID()
    var server: Peer?
    var text = ""
}

struct DiscoveryLinkView: View {
    let request: DiscoveryRequest
    let review: (Peer) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var error: String?
    @State private var checking = false
    @State private var code: CGImage?
    #if os(iOS)
    @State private var scanning = false
    #endif

    private var link: DiscoveryLink? {
        if let server = request.server { return DiscoveryLink(peerID: server.peerID) }
        return DiscoveryLink(text: text)
    }

    private var title: String { request.server == nil ? "Pair from a link" : "Server QR code" }

    var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 16) {
            Text(title).font(.title2.bold())
            content
            HStack {
                Spacer()
                Button(code == nil ? "Cancel" : "Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(24).frame(width: 480)
        #else
        NavigationStack {
            ScrollView {
                content.padding()
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(code == nil ? "Cancel" : "Done") { dismiss() }
                }
            }
            .sheet(isPresented: $scanning) {
                QRScanner { value in
                    scanning = false
                    if let value, let found = DiscoveryLink(text: value) {
                        text = found.text
                        error = nil
                    } else {
                        text = ""
                        error = value == nil ? "The camera is unavailable. Paste the link instead."
                                             : "This QR code isn’t a QuantumCat pairing link."
                    }
                }
            }
        }
        #endif
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let server = request.server {
                Label(server.effectiveName, systemImage: "server.rack").font(.headline)
            }
            if let code, let link {
                Image(decorative: code, scale: 1)
                    .interpolation(.none).resizable().scaledToFit().frame(maxWidth: 264)
                    .frame(maxWidth: .infinity)
                    .accessibilityLabel("Pairing QR code")
                Text("Anyone with this link can look up the server’s public details while its registration is active. Each device still needs authorization.")
                Text(verbatim: link.text).font(.footnote.monospaced()).textSelection(.enabled)
                ShareLink(item: link.text) { Label("Share link", systemImage: "square.and.arrow.up") }
            } else {
                if request.server == nil { input }
                if let link {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Server ID").foregroundStyle(.secondary)
                        Text(verbatim: link.peerID).font(.body.monospaced()).textSelection(.enabled)
                    }
                } else if !text.isEmpty {
                    Text("Use the complete https://discover.qcat.dev/peer/ link from the server.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Text("QuantumCat sends the server ID to discover.qcat.dev, verifies the signature, then fetches the relay map from qcat.dev or tailcat.dev. Both services see your IP address.")
                    .font(.callout).foregroundStyle(.secondary)
                if let error {
                    Text(error).foregroundStyle(.red).accessibilityIdentifier("discovery.error")
                }
                if checking {
                    ProgressView("Verifying registration…")
                } else {
                    Button(request.server == nil ? "Check server" : "Check and show QR code") { checking = true }
                        .accessibilityIdentifier("discovery.check")
                        .buttonStyle(.borderedProminent)
                        .disabled(link == nil)
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
        .onAppear { if text.isEmpty { text = request.text } }
        .task(id: checking) {
            guard checking, let link else { return }
            error = nil
            defer { checking = false }
            do {
                let saved = request.server
                let peer = try await Task.detached { try link.lookup(matching: saved) }.value
                try Task.checkCancellation()
                if saved == nil {
                    review(peer)
                    dismiss()
                } else {
                    guard let image = link.qrImage() else { throw QCatError("Couldn’t generate the QR code.") }
                    code = image
                }
            } catch {
                if !Task.isCancelled { self.error = error.localizedDescription }
            }
        }
    }

    @ViewBuilder private var input: some View {
        #if os(iOS)
        if DataScannerViewController.isSupported {
            Button("Scan QR code", systemImage: "qrcode.viewfinder") {
                Task {
                    if await AVCaptureDevice.requestAccess(for: .video), DataScannerViewController.isAvailable {
                        scanning = true
                    } else {
                        error = "Allow camera access in Settings or paste the link below."
                    }
                }
            }
            .disabled(checking)
        }
        #endif
        TextField("Paste server link", text: $text, axis: .vertical)
            .lineLimit(2...5).textFieldStyle(.roundedBorder)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never).keyboardType(.URL)
            #endif
            .disabled(checking)
            .accessibilityIdentifier("discovery.link")
            .onChange(of: text) { _, _ in error = nil }
    }
}

#if os(iOS)
private struct QRScanner: View {
    @Environment(\.dismiss) private var dismiss
    let finish: (String?) -> Void

    var body: some View {
        NavigationStack {
            Camera(finish: finish)
                .navigationTitle("Scan server QR code")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                }
        }
    }

    private struct Camera: UIViewControllerRepresentable {
        let finish: (String?) -> Void
        func makeCoordinator() -> Coordinator { Coordinator(finish) }

        func makeUIViewController(context: Context) -> DataScannerViewController {
            let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                recognizesMultipleItems: false, isHighFrameRateTrackingEnabled: false, isHighlightingEnabled: true)
            scanner.delegate = context.coordinator
            Task { @MainActor in
                guard scanner.delegate != nil else { return }
                do { try scanner.startScanning() }
                catch { context.coordinator.complete(scanner, nil) }
            }
            return scanner
        }

        func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {}

        static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
            scanner.delegate = nil
            scanner.stopScanning()
        }

        @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
            private var finish: ((String?) -> Void)?
            init(_ finish: @escaping (String?) -> Void) { self.finish = finish }

            func complete(_ scanner: DataScannerViewController, _ value: String?) {
                let action = finish
                finish = nil
                scanner.stopScanning()
                action?(value)
            }

            func dataScanner(_ scanner: DataScannerViewController, didAdd added: [RecognizedItem], allItems: [RecognizedItem]) {
                for case .barcode(let barcode) in added {
                    if let value = barcode.payloadStringValue {
                        complete(scanner, value)
                        return
                    }
                }
            }

            func dataScanner(_ scanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
                complete(scanner, nil)
            }
        }
    }
}
#endif
