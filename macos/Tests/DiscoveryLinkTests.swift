import CoreImage
import Foundation

@MainActor
func checkDiscoveryLinks() async throws {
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
