import CoreImage.CIFilterBuiltins
import SwiftUI
#if os(iOS)
import AVFoundation
import VisionKit
#endif

/// Scanned URLs are never opened. Only an explicit pairing request can
/// pass the private invitation fragment to the in-process Go client.
struct DiscoveryLink {
    private static let prefix = "https://discover.qcat.dev/peer/"
    let peerID: String
    private var fragment = ""
    var isInvitation: Bool { !fragment.isEmpty }
    var text: String { Self.prefix + peerID.dropFirst("qpeer:".count) + fragment }

    init?(peerID: String) {
        guard peerID.wholeMatch(of: #/qpeer:[A-Z2-7]{51}[AQ]/#) != nil else { return nil }
        self.peerID = peerID
    }

    init?(text: String) {
        let raw = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.hasPrefix(Self.prefix) else { return nil }
        let parts = raw.dropFirst(Self.prefix.count).split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        self.init(peerID: "qpeer:" + parts[0])
        if parts.count == 2 {
            // 32 bytes as unpadded base64url. Require zero low padding bits.
            guard parts[1].wholeMatch(of: #/pair=[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]/#) != nil else { return nil }
            fragment = "#" + parts[1]
        }
    }

    func lookup(matching saved: Peer?) throws -> Peer {
        guard !isInvitation else { throw QCatError("Use Request pairing for an invitation.") }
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

    /// Only a successful, authenticated join can authorize saving without a
    /// separate ID check. Public discovery always goes through manual review.
    @MainActor
    func resolve(join: (DiscoveryLink) async throws -> Peer,
                 lookup: (DiscoveryLink) async throws -> Peer) async throws -> DiscoveryResult {
        try Task.checkCancellation()
        if isInvitation {
            let peer = try await join(self)
            try Task.checkCancellation()
            guard peer.peerID == peerID else { throw QCatError("The server ID doesn’t match the invitation.") }
            return .approvedInvitation(peer)
        }
        let peer = try await lookup(self)
        try Task.checkCancellation()
        return .review(peer)
    }

    func qrImage() -> CGImage? {
        guard !isInvitation else { return nil }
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

/// The bridge prefixes each message with a one-byte context length and the
/// context. Limit this device key to the two client actions in pairing.
struct PairingSigningInput {
    let context: Data
    let message: Data

    init?(_ bytes: UnsafeBufferPointer<UInt8>) {
        guard let length = bytes.first, bytes.count > Int(length) + 1 else { return nil }
        let label = Data(bytes.dropFirst().prefix(Int(length)))
        guard label == Data("qcat-pair-request-v2".utf8) || label == Data("qcat-pair-confirm-v2".utf8) else { return nil }
        context = label
        message = Data(bytes.dropFirst(Int(length) + 1))
    }
}

/// Owns one blocking call. No key reference crosses the network.
private final class PairingClient {
    let key: DeviceIdentity
    let display: (String) -> Void

    init(display: @escaping (String) -> Void) throws {
        guard let key = try DeviceIdentity.load(in: Pairing.directory()) else {
            throw QCatError("Create a device identity before requesting pairing.")
        }
        self.key = key
        self.display = display
    }

    private static let sign: QCKeyOperation = { token, operation, input, count, output, capacity in
        guard let pointer = UnsafeRawPointer(bitPattern: token), operation == QCSign,
              let input, let output, count > 0,
              let request = PairingSigningInput(UnsafeBufferPointer(start: input, count: Int(count))) else { return -1 }
        let client = Unmanaged<PairingClient>.fromOpaque(pointer).takeUnretainedValue()
        guard let signature = try? client.key.sign(context: request.context, message: request.message),
              signature.count == capacity else { return -1 }
        signature.copyBytes(to: output, count: signature.count)
        return capacity
    }

    private static let show: QCPairingCode = { token, code in
        guard let pointer = UnsafeRawPointer(bitPattern: token), let code else { return }
        let client = Unmanaged<PairingClient>.fromOpaque(pointer).takeUnretainedValue()
        client.display(String(cString: code))
    }

    func join(_ invitation: DiscoveryLink, handle: UInt64, device: String) throws -> Peer {
        guard invitation.isInvitation else { throw QCatError("Use a new invitation from qcat pair.") }
        let token = UInt(bitPattern: Unmanaged.passUnretained(self).toOpaque())
        return try withExtendedLifetime(self) {
            try key.publicKey.withUnsafeBytes { bytes in
                try decodeQCat(qc_pairing_join(handle, invitation.text, device,
                    bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count), token, Self.sign, Self.show))
            }
        }
    }
}

/// Bind the code callback and button to the same join, even if a cancelled
/// attempt's callback or user action arrives after a retry.
struct PairingAttempt {
    let handle: UInt64
    private(set) var code: String?
    private(set) var confirmed = false

    init(handle: UInt64) { self.handle = handle }

    mutating func show(_ value: String, for handle: UInt64) {
        guard self.handle == handle, code == nil else { return }
        code = value
    }

    mutating func confirm(_ handle: UInt64, send: (UInt64) -> Int32 = qc_pairing_confirm) {
        guard self.handle == handle, code != nil, !confirmed else { return }
        confirmed = send(handle) == 1
    }
}

struct DiscoveryRequest: Identifiable {
    let id = UUID()
    var server: Peer?
    var text = ""
}

enum DiscoveryResult {
    case approvedInvitation(Peer)
    case review(Peer)
}

struct DiscoveryLinkView: View {
    let request: DiscoveryRequest
    let finish: (DiscoveryResult) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var error: String?
    @State private var checking = false
    @State private var code: CGImage?
    @State private var attempt: PairingAttempt?
    #if os(iOS)
    @State private var scanning = false
    #endif

    private var link: DiscoveryLink? {
        if let server = request.server { return DiscoveryLink(peerID: server.peerID) }
        return DiscoveryLink(text: text)
    }

    private var title: String { request.server == nil ? "Pair from a link" : "Server QR code" }

    private var action: String {
        if request.server != nil { return "Check and show QR code" }
        return link?.isInvitation == true ? "Request pairing" : "Check server"
    }

    private func close() {
        if let attempt { qc_pairing_cancel(attempt.handle) }
        attempt = nil
        dismiss()
    }

    private func join(_ invitation: DiscoveryLink) async throws -> Peer {
        #if os(macOS)
        let device = "Mac"
        #else
        let device = UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        #endif
        let handle = qc_pairing_begin()
        attempt = PairingAttempt(handle: handle)
        defer {
            qc_pairing_cancel(handle)
            if attempt?.handle == handle { attempt = nil }
        }
        return try await withTaskCancellationHandler {
            let peer = try await Task.detached {
                let client = try PairingClient { value in
                    Task { @MainActor in
                        attempt?.show(value, for: handle)
                    }
                }
                return try client.join(invitation, handle: handle, device: device)
            }.value
            guard attempt?.handle == handle, attempt?.confirmed == true else { throw CancellationError() }
            return peer
        } onCancel: {
            qc_pairing_cancel(handle)
        }
    }

    var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 16) {
            Text(title).font(.title2.bold())
            content
            HStack {
                Spacer()
                Button(code == nil ? "Cancel" : "Done", action: close).keyboardShortcut(.cancelAction)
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
                    Button(code == nil ? "Cancel" : "Done", action: close)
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
            if let attempt, let verificationCode = attempt.code {
                Text("Compare this code with the server").font(.headline)
                Text(verbatim: verificationCode)
                    .font(.largeTitle.monospacedDigit().bold())
                    .accessibilityIdentifier("discovery.verificationCode")
                if attempt.confirmed {
                    ProgressView("Waiting for server approval…")
                } else {
                    Text("If all six digits match, confirm here and approve on the server. Otherwise, cancel.")
                    Button("Codes match") { self.attempt?.confirm(attempt.handle) }
                        .accessibilityIdentifier("discovery.confirm")
                        .buttonStyle(.borderedProminent)
                }
            } else if let code, let link {
                Image(decorative: code, scale: 1)
                    .interpolation(.none).resizable().scaledToFit().frame(maxWidth: 264)
                    .frame(maxWidth: .infinity)
                    .accessibilityLabel("Pairing QR code")
                Text("Anyone with this link can look up the server’s public details while its registration is active. Each device still needs authorization.")
                Text(verbatim: link.text).font(.footnote.monospaced()).textSelection(.enabled)
                ShareLink(item: link.text) { Label("Share link", systemImage: "square.and.arrow.up") }
            } else {
                if link?.isInvitation == true {
                    Label("Private invitation", systemImage: "lock.fill")
                        .font(.headline)
                    if !checking { Button("Clear invitation") { text = ""; error = nil } }
                } else if request.server == nil { input }
                if let link {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Server ID").foregroundStyle(.secondary)
                        Text(verbatim: link.peerID).font(.body.monospaced()).textSelection(.enabled)
                    }
                } else if !text.isEmpty {
                    Text("Use the complete https://discover.qcat.dev/peer/ link from the server.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                if link?.isInvitation == true {
                    Text("Only use invitations from a server you trust. It will receive this device’s public identity and device type. QuantumCat saves the server once you confirm matching codes on both devices.")
                }
                Text("QuantumCat sends the server ID to discover.qcat.dev and verifies the signed registration. The directory and relay map provider see your IP address. When you connect, QuantumCat checks stale maps with qcat.dev or tailcat.dev without sending the ID or contacting discovery. If the check fails, it uses saved relays.")
                    .font(.callout).foregroundStyle(.secondary)
                if let error {
                    Text(error).foregroundStyle(.red).accessibilityIdentifier("discovery.error")
                }
                if checking {
                    ProgressView("Verifying registration…")
                } else {
                    Button(action) { checking = true }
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
                let result = try await link.resolve(join: join) { publicLink in
                    try await Task.detached { try publicLink.lookup(matching: saved) }.value
                }
                if saved == nil {
                    finish(result)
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
