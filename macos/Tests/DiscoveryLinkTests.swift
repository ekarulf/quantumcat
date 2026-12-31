import CoreImage
import Foundation

func checkDiscoveryLinks() throws {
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
    var entry = DiscoveryInput()
    entry.text = invitation.text
    precondition(!entry.scannedInvitation, "Pasted invitations still need ID review")
    entry.scan(invitation)
    precondition(entry.scannedInvitation && entry.text == invitation.text)
    entry.text = invitation.text
    precondition(!entry.scannedInvitation, "Re-entering a scanned URL discards scan provenance")
    entry.scan(invitation)
    entry.text = ""
    precondition(!entry.scannedInvitation)
    entry.scan(link)
    precondition(!entry.scannedInvitation && entry.text == raw, "A public QR code still needs review")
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
