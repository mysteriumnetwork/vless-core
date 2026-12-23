import Darwin
import Foundation

/// Keeps Xray's loopback SOCKS port from anyone else while a server switch
/// replaces Xray.
///
/// The bridge reads its port once and goes on dialling it, with the session's
/// credentials and the user's traffic, whoever is listening. Bound and never
/// listening, this answers nothing: a dial waits, and reaches the next Xray or
/// times out.
///
/// It shares the port with Xray, which sets SO_REUSEPORT on its listeners, so
/// it can be taken before the old one lets go and given up once the new one
/// has it. That option does not let anyone in who has not set it as well.
final class LoopbackPortHold {
    private var sockets: [Int32] = []

    /// TCP and UDP: Xray relays UDP on the port of the same number.
    init(port: Int) throws {
        for type in [SOCK_STREAM, SOCK_DGRAM] {
            sockets.append(try Self.bound(type, port: port))
        }
    }

    /// Letting go of it is what gives the port up, also when `init` throws
    /// halfway.
    deinit { sockets.forEach { close($0) } }

    private static func bound(_ type: Int32, port: Int) throws -> Int32 {
        let fd = socket(AF_INET, type, 0)
        guard fd >= 0 else { throw TunnelRuntimeError.portNotHeld(errno: errno) }

        var on: Int32 = 1
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
                setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, socklen_t(MemoryLayout<Int32>.size)) == 0
                    && Darwin.bind(fd, address, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        guard bound else {
            let code = errno
            close(fd)
            throw TunnelRuntimeError.portNotHeld(errno: code)
        }
        return fd
    }
}
