import Foundation

// The sandboxed host owns one fresh directory for the lifetime of the Go
// test's pipe. Only public descriptors and a restricted status report cross it.
@main
enum SignedHost {
    static func main() throws {
        guard CommandLine.arguments.dropFirst().elementsEqual(["--signed-rekey"]) else { exit(2) }
        let root = BridgeSmoke.directory
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        func emit(_ line: String) {
            FileHandle.standardOutput.write(Data((line + "\n").utf8))
        }
        emit("ready")
        while let line = readLine() {
            switch line {
            case "client", "status":
                do {
                    let data = try Data(contentsOf: BridgeSmoke.file(line))
                    emit(data.base64EncodedString())
                } catch CocoaError.fileReadNoSuchFile {
                    emit("-")
                }
            default:
                guard line.hasPrefix("server "),
                      let data = Data(base64Encoded: String(line.dropFirst(7))) else {
                    throw QCatError("Invalid fixture request")
                }
                _ = try Pairing.parseServer(data)
                let pin = BridgeSmoke.file("server.qpeer")
                let staging = BridgeSmoke.file("incoming")
                try data.write(to: staging, options: .withoutOverwriting)
                try FileManager.default.moveItem(at: staging, to: pin)
                emit("ok")
            }
        }
    }
}
