import CoreImage
import Foundation

func checkDiscoveryLinks() throws {
    let suffix = String(repeating: "C", count: 51) + "Q"
    let id = "qpeer:" + suffix
    let prefix = "https://discover.qcat.dev/peer/"
    let raw = prefix + suffix
    guard let link = DiscoveryLink(peerID: id), link.text == raw,
          DiscoveryLink(text: raw + "\n")?.peerID == id else {
        preconditionFailure("Expected canonical discovery URL")
    }
    for invalid in [
        "https://example.org/peer/" + suffix, "https://discover.qcat.dev@invalid.example/peer/" + suffix,
        "https://discover.qcat.dev:8443/peer/" + suffix, "http://discover.qcat.dev/peer/" + suffix,
        raw + "?debug", raw + "#id", raw + "/extra", raw.lowercased(), String(raw.dropLast()),
        String(raw.dropLast()) + "B", prefix + id, raw + "\u{0}other"
    ] {
        precondition(DiscoveryLink(text: invalid) == nil, "Rejected malformed or off-site QR")
    }
    guard let image = link.qrImage(),
          let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]),
          let decoded = detector.features(in: CIImage(cgImage: image)).first as? CIQRCodeFeature,
          decoded.messageString == raw else { preconditionFailure("QR did not decode to the pairing link") }
    print("Discovery link validation and QR round trip passed")
}
