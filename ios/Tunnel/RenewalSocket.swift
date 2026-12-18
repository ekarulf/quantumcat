import Foundation
import Network
import NetworkExtension

// Queue all Network.framework work away from packet forwarding. A route
// belongs to a single Go handle, even if its replacement has the same IP.
// Only queue touches the dictionaries or the socket state.
final class RenewalSocket: @unchecked Sendable {
    private static let queue = DispatchQueue(label: "qcat.renewal")
    private static var routes: [UInt64: () -> NWConnection?] = [:]
    private static var sockets: [UInt64: RenewalSocket] = [:]

    #if QCAT_BRIDGE_TEST
    static func installTestRoute(_ handle: UInt64, connect: @escaping @Sendable () -> NWConnection?) {
        queue.async { routes[handle] = connect }
    }
    #endif

    static func install(_ session: PacketSession, provider: NEPacketTunnelProvider) {
        let handle = session.handle
        guard let remote = IPv6Address(session.remote) else { return }
        queue.async { [weak provider] in
            routes[handle] = { [weak provider] in
                // Reacquire the live virtual interface at each dial. A nil
                // interface must never mean "let the system pick a route".
                guard let tunnel = provider?.virtualInterface else { return nil }
                let parameters = NWParameters.tcp
                parameters.requiredInterface = tunnel
                parameters.preferNoProxies = true
                return NWConnection(host: .ipv6(remote), port: 1, using: parameters)
            }
        }
    }

    static func remove(_ handle: UInt64, group: DispatchGroup? = nil) {
        queue.async(group: group) {
            routes[handle] = nil
            sockets[handle]?.finish()
        }
    }

    static let enqueue: QCRenewalOperation = { handle, id, operation, input, count in
        let data = input.map { Data(bytes: $0, count: Int(count)) }
        queue.async {
            if Int(operation) == QCRenewalOpen {
                sockets[handle]?.finish()
                guard let connection = routes[handle]?() else {
                    qc_renewal_result(handle, id, Int32(QCRenewalClose), nil, 0)
                    return
                }
                let socket = RenewalSocket(handle: handle, id: id, connection: connection)
                sockets[handle] = socket
                socket.start()
                return
            }
            guard let socket = sockets[handle], socket.id == id else { return }
            switch Int(operation) {
            case QCRenewalRead: socket.read()
            case QCRenewalWrite: socket.write(data)
            default: socket.finish()
            }
        }
    }

    private let handle: UInt64
    private let id: UInt64
    private let connection: NWConnection
    private var eof = false

    private init(handle: UInt64, id: UInt64, connection: NWConnection) {
        self.handle = handle
        self.id = id
        self.connection = connection
    }

    private func start() {
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .setup, .preparing: break
            case .ready:
                // preferNoProxies is a preference. Verify the actual path
                // before Go sends even the SOCKS greeting.
                connection.requestEstablishmentReport(queue: Self.queue) { [weak self] report in
                    guard let self, Self.sockets[self.handle] === self else { return }
                    guard report?.usedProxy == false else { self.finish(); return }
                    #if QCAT_SIGNED_REKEY
                    SignedRekey.connected(on: self.connection.parameters.requiredInterface?.name)
                    #endif
                    qc_renewal_result(self.handle, self.id, Int32(QCRenewalOpen), nil, 0)
                }
            // Don't wait for a disappearing route. Go can try DERP now.
            default: finish()
            }
        }
        connection.start(queue: Self.queue)
    }

    private func read() {
        guard !eof else { finish(); return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: QCRenewalBuffer) {
            [weak self] data, _, complete, error in
            guard let self else { return }
            guard let data, !data.isEmpty else { finish(); return }
            // A final receive can contain both the acknowledgement and
            // EOF. Deliver all bytes before reporting EOF on the next read.
            eof = complete || error != nil
            data.withUnsafeBytes { bytes in
                qc_renewal_result(self.handle, self.id, Int32(QCRenewalRead),
                                  bytes.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count))
            }
        }
    }

    private func write(_ data: Data?) {
        guard let data, !data.isEmpty else { finish(); return }
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            guard let self else { return }
            guard error == nil else { finish(); return }
            qc_renewal_result(handle, id, Int32(QCRenewalWrite), nil, 0)
        })
    }

    private func finish() {
        guard Self.sockets[handle] === self else { return }
        Self.sockets[handle] = nil
        connection.forceCancel()
        qc_renewal_result(handle, id, Int32(QCRenewalClose), nil, 0)
    }
}
