import Darwin
import Foundation
import VlessPacketBridge
import XCTest

@testable import vless_tunnel_support

/// Real TCP connections through the real bridge, with the limits the provider
/// ships. Each bridge session runs on its own small stack and keeps its
/// transfer buffer on it; on Intel Macs the limits that shipped overflowed
/// that stack and the extension died with SIGSEGV. Nothing here could see it:
/// the other bridge tests never open a session.
///
/// Each case runs in its own process, so an overflow fails the case rather
/// than taking the test run down with it.
final class TunnelBridgeStackTests: XCTestCase {
    private typealias Limits = TunnelBridgeConfiguration.Limits

    private static let isolationKey = "VLESS_BRIDGE_STACK_TEST"

    func testMacOSLimitsCarryTraffic() throws {
        try isolated(#function) { try Self.carryTraffic(limits: .roomy) }
    }

    func testIOSLimitsCarryTraffic() throws {
        try isolated(#function) { try Self.carryTraffic(limits: .constrained) }
    }

    /// What a browser does for a minute: wave after wave of connections, each
    /// opened while the last ones are still closing.
    func testMacOSLimitsSurviveChurn() throws {
        try isolated(#function) {
            try Self.carryTraffic(limits: .roomy, waves: 20, sessions: 40)
        }
    }


    // TEMPORARY: where the Intel overflow stops.
    func testProbeHeadroom20480() throws {
        try isolated(#function) {
            try Self.carryTraffic(limits: Limits(tcpBufferSize: 65536, maxSessionCount: 512,
                                                 stackHeadroom: 20480), waves: 20, sessions: 40)
        }
    }
    func testProbeHeadroom36864() throws {
        try isolated(#function) {
            try Self.carryTraffic(limits: Limits(tcpBufferSize: 65536, maxSessionCount: 512,
                                                 stackHeadroom: 36864), waves: 20, sessions: 40)
        }
    }
    func testProbeHeadroom53248() throws {
        try isolated(#function) {
            try Self.carryTraffic(limits: Limits(tcpBufferSize: 65536, maxSessionCount: 512,
                                                 stackHeadroom: 53248), waves: 20, sessions: 40)
        }
    }
    func testProbeHeadroom69632() throws {
        try isolated(#function) {
            try Self.carryTraffic(limits: Limits(tcpBufferSize: 65536, maxSessionCount: 512,
                                                 stackHeadroom: 69632), waves: 20, sessions: 40)
        }
    }
    func testProbeHeadroom102400() throws {
        try isolated(#function) {
            try Self.carryTraffic(limits: Limits(tcpBufferSize: 65536, maxSessionCount: 512,
                                                 stackHeadroom: 102400), waves: 20, sessions: 40)
        }
    }
    func testProbeHeadroom135168() throws {
        try isolated(#function) {
            try Self.carryTraffic(limits: Limits(tcpBufferSize: 65536, maxSessionCount: 512,
                                                 stackHeadroom: 135168), waves: 20, sessions: 40)
        }
    }
    func testProbeHeadroom200704() throws {
        try isolated(#function) {
            try Self.carryTraffic(limits: Limits(tcpBufferSize: 65536, maxSessionCount: 512,
                                                 stackHeadroom: 200704), waves: 20, sessions: 40)
        }
    }
    func testProbeIOSChurn() throws {
        try isolated(#function) { try Self.carryTraffic(limits: .constrained, waves: 20, sessions: 40) }
    }

    // MARK: - Isolation

    private func isolated(_ function: String, body: () throws -> Void) throws {
        let method = String(function.prefix { $0 != "(" })
        if ProcessInfo.processInfo.environment[Self.isolationKey] == method {
            try body()
            return
        }
        let runner = URL(fileURLWithPath: CommandLine.arguments[0])
        guard runner.lastPathComponent == "xctest" else {
            throw XCTSkip("Run with swift test on macOS")
        }
        let process = Process()
        process.executableURL = runner
        process.arguments = ["-XCTest", NSStringFromClass(type(of: self)) + "/" + method,
                             Bundle(for: type(of: self)).bundleURL.path]
        let allowed = Set(["PATH", "TMPDIR", "DYLD_FRAMEWORK_PATH", "DYLD_LIBRARY_PATH",
                           "DEVELOPER_DIR", "SDKROOT", "LANG", "LC_ALL"])
        var environment = ProcessInfo.processInfo.environment.filter { allowed.contains($0.key) }
        environment[Self.isolationKey] = method
        process.environment = environment
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        let done = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in done.signal() }
        try process.run()
        let timedOut = done.wait(timeout: .now() + 240) != .success
        if timedOut {
            Darwin.kill(process.processIdentifier, SIGKILL)
        }
        process.waitUntilExit()
        let log = String(data: output.fileHandleForReading.readDataToEndOfFile(),
                         encoding: .utf8) ?? ""
        let detail = log.split(separator: "\n").filter {
            $0.contains("[bridge-stack]") || $0.contains("error") || $0.contains("XCT")
        }.joined(separator: "\n")
        print(detail)
        XCTAssertFalse(timedOut, "the bridge hung\n\(detail)")
        XCTAssertEqual(process.terminationReason, .exit,
                       "the bridge crashed (signal \(process.terminationStatus))\n\(detail)")
        XCTAssertEqual(process.terminationStatus, 0, detail)
    }

    // MARK: - The run

    private static let sessions = 48
    private static let download = 48 * 1024
    private static let request = [UInt8]("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".utf8)

    private static func carryTraffic(limits: Limits, waves: Int = 1,
                                     sessions: Int = sessions,
                                     download: Int = download) throws {
        let socks = try FakeSocksServer(download: download)
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else {
            throw POSIXError(.init(rawValue: errno)!)
        }
        defer { fds.forEach { Darwin.close($0) } }
        // The tunnel carries full-size frames; the default buffer would not.
        var size: Int32 = 256 * 1024
        for fd in fds {
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
        }

        let config = TunnelBridgeConfiguration.yaml(
            socksPort: Int(socks.port),
            credentials: try ProxyCredentials(username: "u", password: "p"),
            mtu: 1500,
            logPath: "stderr",
            limits: limits
        )
        let exited = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            _ = config.withCString {
                vless_ipv4_socks5_run_on_descriptor($0, config.utf8.count, fds[0])
            }
            exited.signal()
        }
        defer {
            vless_ipv4_socks5_quit()
            _ = exited.wait(timeout: .now() + 5)
        }

        let client = TunClient(fd: fds[1])
        for wave in 0..<waves {
            let result = client.run(sessions: sessions, portBase: UInt16(20000 + wave * sessions),
                                    request: request, want: download, within: 30)
            print("[bridge-stack] stack \(limits.taskStackSize) buffer \(limits.tcpBufferSize) "
                + "cap \(limits.maxSessionCount) wave \(wave + 1)/\(waves): "
                + "\(result.established) established, \(result.complete) complete, "
                + "\(result.bytes) bytes down, socks saw \(socks.accepted) connection(s)")
            XCTAssertEqual(result.established, sessions, "not every connection was accepted")
            XCTAssertEqual(result.complete, sessions, "not every download arrived")
        }
    }
}

// MARK: - A TCP client speaking raw IPv4 into the tunnel

/// Just enough TCP to open connections through the bridge and take a
/// download on each: handshake, one request, cumulative acks.
private final class TunClient {
    private let fd: Int32
    private let source: [UInt8] = [10, 7, 0, 2]
    private let destination: [UInt8] = [93, 184, 216, 34]
    private let destinationPort: UInt16 = 80

    private struct Flow {
        var sent: UInt32
        var received: UInt32 = 0
        var established = false
        var bytes = 0
    }

    init(fd: Int32) { self.fd = fd }

    struct Result {
        var established = 0
        var complete = 0
        var bytes = 0
    }

    func run(sessions: Int, portBase: UInt16 = 20000, request: [UInt8], want: Int,
             within seconds: Double) -> Result {
        var flows: [UInt16: Flow] = [:]
        for index in 0..<sessions {
            let port = portBase + UInt16(index)
            let isn = UInt32.random(in: 1..<UInt32.max / 2)
            flows[port] = Flow(sent: isn + 1)
            write(segment(port: port, seq: isn, ack: 0, flags: 0x02, payload: []))
        }

        let deadline = Date().addingTimeInterval(seconds)
        var buffer = [UInt8](repeating: 0, count: 65540)
        while Date() < deadline {
            if !flows.isEmpty && flows.values.allSatisfy({ $0.bytes >= want }) { break }
            var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&event, 1, 200) > 0 else { continue }
            let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            // Four bytes of address family, then IPv4.
            guard count > 24, buffer[4] >> 4 == 4, buffer[13] == 6 else { continue }
            let ihl = Int(buffer[4] & 0x0f) * 4
            let total = min(Int(UInt16(buffer[6]) << 8 | UInt16(buffer[7])), count - 4)
            let tcp = 4 + ihl
            guard total >= ihl + 20 else { continue }
            let port = UInt16(buffer[tcp + 2]) << 8 | UInt16(buffer[tcp + 3])
            guard var flow = flows[port] else { continue }
            let seq = be32(buffer, tcp + 4)
            let flags = buffer[tcp + 13]
            let offset = Int(buffer[tcp + 12] >> 4) * 4
            let length = total - ihl - offset

            if flags & 0x12 == 0x12 && !flow.established {
                flow.established = true
                flow.received = seq &+ 1
                write(segment(port: port, seq: flow.sent, ack: flow.received, flags: 0x10,
                              payload: []))
                write(segment(port: port, seq: flow.sent, ack: flow.received, flags: 0x18,
                              payload: request))
                flow.sent = flow.sent &+ UInt32(request.count)
            } else if length > 0 && seq == flow.received {
                flow.received = flow.received &+ UInt32(length)
                flow.bytes += length
                write(segment(port: port, seq: flow.sent, ack: flow.received, flags: 0x10,
                              payload: []))
            } else if length > 0 {
                // Out of order or a retransmission: say where we are.
                write(segment(port: port, seq: flow.sent, ack: flow.received, flags: 0x10,
                              payload: []))
            }
            flows[port] = flow
        }

        var result = Result()
        for flow in flows.values {
            if flow.established { result.established += 1 }
            if flow.bytes >= want { result.complete += 1 }
            result.bytes += flow.bytes
        }
        return result
    }

    private func write(_ packet: [UInt8]) {
        let frame = withUnsafeBytes(of: UInt32(AF_INET).bigEndian) { Array($0) } + packet
        _ = frame.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
    }

    private func segment(port: UInt16, seq: UInt32, ack: UInt32, flags: UInt8,
                         payload: [UInt8]) -> [UInt8] {
        var tcp = [UInt8](repeating: 0, count: 20)
        put16(&tcp, 0, port)
        put16(&tcp, 2, destinationPort)
        put32(&tcp, 4, seq)
        put32(&tcp, 8, ack)
        tcp[12] = 5 << 4
        tcp[13] = flags
        put16(&tcp, 14, 65535)
        tcp += payload

        var pseudo = source + destination + [0, 6]
        pseudo += [UInt8(tcp.count >> 8), UInt8(tcp.count & 0xff)]
        put16(&tcp, 16, checksum(pseudo + tcp))

        var ip = [UInt8](repeating: 0, count: 20)
        ip[0] = 0x45
        put16(&ip, 2, UInt16(20 + tcp.count))
        put16(&ip, 6, 0x4000)
        ip[8] = 64
        ip[9] = 6
        ip.replaceSubrange(12..<16, with: source)
        ip.replaceSubrange(16..<20, with: destination)
        put16(&ip, 10, checksum(ip))
        return ip + tcp
    }

    private func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum += UInt32(bytes[index]) << 8 | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { sum += UInt32(bytes[index]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum)
    }

    private func put16(_ bytes: inout [UInt8], _ at: Int, _ value: UInt16) {
        bytes[at] = UInt8(value >> 8)
        bytes[at + 1] = UInt8(value & 0xff)
    }

    private func put32(_ bytes: inout [UInt8], _ at: Int, _ value: UInt32) {
        for shift in 0..<4 { bytes[at + shift] = UInt8((value >> (24 - 8 * shift)) & 0xff) }
    }

    private func be32(_ bytes: [UInt8], _ at: Int) -> UInt32 {
        (0..<4).reduce(UInt32(0)) { $0 << 8 | UInt32(bytes[at + $1]) }
    }
}

// MARK: - A SOCKS5 server that answers every request with a download

private final class FakeSocksServer: @unchecked Sendable {
    let port: UInt16
    private let listener: Int32
    private let download: Int
    private let lock = NSLock()
    private var count = 0

    var accepted: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }

    init(download: Int) throws {
        self.download = download
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, length) == 0 && listen(listener, 256) == 0
            }
        }
        guard bound else { throw POSIXError(.init(rawValue: errno)!) }
        _ = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(listener, $0, &length)
            }
        }
        self.listener = listener
        port = UInt16(bigEndian: address.sin_port)
        Thread.detachNewThread { [self] in acceptLoop() }
    }

    private func acceptLoop() {
        while true {
            let connection = accept(listener, nil, nil)
            guard connection >= 0 else { return }
            lock.lock()
            count += 1
            lock.unlock()
            Thread.detachNewThread { [self] in serve(connection) }
        }
    }

    private func serve(_ fd: Int32) {
        defer { close(fd) }
        // Greeting, then username/password, then CONNECT.
        guard let greeting = read(fd, 2), greeting[0] == 5,
              read(fd, Int(greeting[1])) != nil, send(fd, [5, 2]),
              let auth = read(fd, 2), let _ = read(fd, Int(auth[1])),
              let passLength = read(fd, 1), read(fd, Int(passLength[0])) != nil,
              send(fd, [1, 0]),
              let head = read(fd, 4), head[1] == 1
        else { return }
        let addressLength: Int
        switch head[3] {
        case 1: addressLength = 4
        case 4: addressLength = 16
        case 3: addressLength = Int(read(fd, 1)?[0] ?? 0)
        default: return
        }
        guard read(fd, addressLength + 2) != nil,
              send(fd, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
              read(fd, 1) != nil
        else { return }
        // The rest of the request is not needed; answer it.
        var chunk = [UInt8](repeating: 0x61, count: 8192)
        var left = download
        while left > 0 {
            let size = min(left, chunk.count)
            guard send(fd, Array(chunk[0..<size])) else { return }
            left -= size
        }
        chunk = [UInt8](repeating: 0, count: 4096)
        while chunk.withUnsafeMutableBytes({ Darwin.read(fd, $0.baseAddress, $0.count) }) > 0 {}
    }

    private func read(_ fd: Int32, _ count: Int) -> [UInt8]? {
        if count == 0 { return [] }
        var bytes = [UInt8](repeating: 0, count: count)
        var got = 0
        while got < count {
            let n = bytes.withUnsafeMutableBytes {
                Darwin.read(fd, $0.baseAddress! + got, count - got)
            }
            guard n > 0 else { return nil }
            got += n
        }
        return bytes
    }

    private func send(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
        var sent = 0
        while sent < bytes.count {
            let n = bytes.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + sent, bytes.count - sent) }
            guard n > 0 else { return false }
            sent += n
        }
        return true
    }
}
