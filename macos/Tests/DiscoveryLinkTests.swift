import CoreImage
import Foundation

private func checkPairingConfirmation() {
    var attempt = PairingAttempt(handle: 2)
    var sent: [UInt64] = []
    func accept(_ handle: UInt64) -> Int32 {
        sent.append(handle)
        return 1
    }
    attempt.confirm(2, send: accept)
    attempt.show("123 456", for: 1)
    precondition(attempt.code == nil && !attempt.confirmed && sent.isEmpty)
    attempt.show("012 345", for: 2)
    attempt.confirm(1, send: accept)
    precondition(attempt.code == "012 345" && !attempt.confirmed && sent.isEmpty)
    attempt.confirm(2, send: accept)
    attempt.confirm(2, send: accept)
    attempt.show("987 654", for: 2)
    precondition(attempt.code == "012 345" && attempt.confirmed && sent == [2])

    let stopped = qc_pairing_begin()
    precondition(qc_pairing_confirm(stopped) == 0, "Cannot confirm before the code is ready")
    qc_pairing_cancel(stopped)
    var expired = PairingAttempt(handle: stopped)
    expired.show("123 456", for: stopped)
    expired.confirm(stopped)
    precondition(!expired.confirmed, "The bridge rejected this confirmation")
}

private func checkPairingSigningInputs() {
    func parse(_ label: String, message: [UInt8] = [1, 2]) -> PairingSigningInput? {
        let bytes = [UInt8(label.utf8.count)] + label.utf8 + message
        return bytes.withUnsafeBufferPointer(PairingSigningInput.init)
    }
    for label in ["qcat-pair-request-v2", "qcat-pair-confirm-v2"] {
        let input = parse(label)
        precondition(input?.context == Data(label.utf8) && input?.message == Data([1, 2]))
        precondition(parse(label, message: []) == nil)
    }
    for label in ["", "qcat-pair-request-v1", "qcat-pair-confirm-v1", "qcat-pair-approval-v2", "qcat-pair-confirm-v2x"] {
        precondition(parse(label) == nil)
    }
    precondition([UInt8(80), 1].withUnsafeBufferPointer(PairingSigningInput.init) == nil)
}

@MainActor
func checkDiscoveryLinks() async throws {
    checkPairingConfirmation()
    checkPairingSigningInputs()
    let suffix = String(repeating: "C", count: 51) + "Q"
    let id = "qpeer:" + suffix
    let prefix = "https://discover.qcat.dev/peer/"
    let raw = prefix + suffix
    let fragment = "#pair=" + String(repeating: "-_", count: 21) + "8"
    guard let link = DiscoveryLink(peerID: id), link.text == raw, !link.isInvitation,
          DiscoveryLink(text: raw + "\n")?.peerID == id else {
        preconditionFailure("Expected canonical discovery URL")
    }
    guard let invitation = DiscoveryLink(text: " " + raw + fragment + "\n"),
          invitation.isInvitation, invitation.peerID == id, invitation.text == raw + fragment,
          invitation.qrImage() == nil else {
        preconditionFailure("Expected a private invitation, unavailable for resharing")
    }
    // Simulate the two bridge responses for the same public identity. A lookup
    // cannot substitute for an authenticated approval, even on a trusted server.
    let server = Peer(name: "server", peerID: id, address: "::1", descriptor: Data())
    let publicResult = try await link.resolve(join: { _ in
        preconditionFailure("A public link cannot join")
    }, lookup: { _ in server })
    guard case .review(let found) = publicResult, found.peerID == id else {
        preconditionFailure("Public links and QR codes must still require manual review")
    }
    func unexpectedLookup(_ link: DiscoveryLink) async throws -> Peer {
        preconditionFailure("A private invitation cannot fall back to lookup")
    }
    for input in [raw + fragment, " " + raw + fragment + "\n"] {
        guard let privateLink = DiscoveryLink(text: input) else { preconditionFailure("Expected invitation") }
        let result = try await privateLink.resolve(join: { request in
            precondition(request.text == invitation.text)
            return server
        }, lookup: unexpectedLookup)
        guard case .approvedInvitation(let approved) = result, approved.peerID == id else {
            preconditionFailure("Approved scans and pastes should both save directly")
        }
    }
    enum Rejection: Error { case declined }
    do {
        _ = try await invitation.resolve(join: { _ in throw Rejection.declined }, lookup: unexpectedLookup)
        preconditionFailure("A failed join cannot save a server")
    } catch Rejection.declined {}
    do {
        _ = try await invitation.resolve(join: { _ in
            Peer(name: "other", peerID: "qpeer:" + String(repeating: "A", count: 52),
                 address: "::2", descriptor: Data())
        }, lookup: unexpectedLookup)
        preconditionFailure("Mismatched server ID accepted")
    } catch is QCatError {}
    let closing = Task {
        try await invitation.resolve(join: { _ in
            withUnsafeCurrentTask { $0?.cancel() }
            return server
        }, lookup: unexpectedLookup)
    }
    do {
        _ = try await closing.value
        preconditionFailure("Late approval after cancellation cannot save a server")
    } catch is CancellationError {}
    do {
        _ = try invitation.lookup(matching: nil)
        preconditionFailure("Invitations require explicit pairing")
    } catch let failure as QCatError {
        precondition(!failure.message.contains(fragment))
    }
    for invalid in [
        "https://example.org/peer/" + suffix, "https://discover.qcat.dev@invalid.example/peer/" + suffix,
        "https://discover.qcat.dev:8443/peer/" + suffix, "http://discover.qcat.dev/peer/" + suffix,
        raw + "?debug", raw + "#id", raw + "/extra", raw.lowercased(), String(raw.dropLast()),
        String(raw.dropLast()) + "B", prefix + id, raw + "\u{0}other", prefix,
        raw + "#pair=", raw + fragment + "=", raw + fragment + fragment,
        raw + String(fragment.dropLast()), raw + String(fragment.dropLast()) + "B",
        raw + fragment.replacingOccurrences(of: "-", with: "+"), raw + fragment + "?extra",
        "https://example.org/peer/" + suffix + fragment, raw + "#PAIR=" + String(fragment.dropFirst(6))
    ] {
        precondition(DiscoveryLink(text: invalid) == nil, "Rejected malformed or off-site QR")
    }
    let stopped = qc_pairing_begin()
    qc_pairing_cancel(stopped)
    qc_pairing_cancel(stopped)
    do {
        let _: Peer = try decodeQCat(qc_pairing_join(stopped, invitation.text, "Mac", nil, 0, 0, nil, nil))
        preconditionFailure("Cancelled pairing attempt remained active")
    } catch {
        precondition(error.localizedDescription.contains("ended"))
    }
    guard let image = link.qrImage(),
          let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]),
          let decoded = detector.features(in: CIImage(cgImage: image)).first as? CIQRCodeFeature,
          decoded.messageString == raw else { preconditionFailure("QR did not decode to the pairing link") }
    print("Discovery link validation and QR round trip passed")
}
