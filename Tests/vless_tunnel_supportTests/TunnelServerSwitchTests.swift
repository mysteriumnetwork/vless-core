import Darwin
import XCTest
import XRay

@testable import vless_tunnel_support

private let dartConfig = """
{
  "inbounds": [{
    "tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
    "settings": {"auth": "password", "accounts": [], "udp": true}
  }],
  "outbounds": [{
    "tag": "proxy", "protocol": "vless",
    "settings": {"vnext": [{
      "address": "next.invalid", "port": 443,
      "users": [{"id": "f7422437-7044-4599-8165-5f7ae7311fc4", "encryption": "none"}]
    }]}
  }]
}
"""

/// The order of a switch and what each way of failing leaves behind, with a
/// system the test controls.
final class TunnelServerSwitchTests: XCTestCase {

    private struct Refused: Error {}
    private struct WentThrough: Error {}

    /// What the switch did, in order.
    private final class Steps: @unchecked Sendable {
        private let lock = NSLock()
        private var taken: [String] = []

        func add(_ step: String) {
            lock.lock()
            taken.append(step)
            lock.unlock()
        }

        var all: [String] {
            lock.lock()
            defer { lock.unlock() }
            return taken
        }
    }

    private let steps = Steps()
    private let stop = StopSignal()

    private func serverSwitch() -> TunnelServerSwitch {
        TunnelServerSwitch(
            isStopped: { [stop] in stop.isRaised },
            resolve: { [steps] host in
                steps.add("resolve \(host)")
                return ["2001:db8::1", "192.0.2.1"]
            },
            holdPort: { [steps] in steps.add("hold") },
            stopCore: { [steps] in steps.add("stop") },
            applySettings: { [steps] resolved, _, done in
                steps.add("settings \(resolved)")
                done(nil)
            },
            startCore: { [steps] _ in steps.add("start") },
            releasePort: { [steps] in steps.add("release") },
            probe: { [steps] in steps.add("probe") }
        )
    }

    private func run(_ serverSwitch: TunnelServerSwitch) throws
        -> Result<PreparedTunnelConfig, TunnelSwitchFailure>
    {
        let raw = Data(dartConfig.utf8)
        return serverSwitch.run(raw, replacing: try TunnelXrayConfigPreparer.prepare(raw))
    }

    private func failure(_ serverSwitch: TunnelServerSwitch) throws -> TunnelSwitchFailure {
        switch try run(serverSwitch) {
        case .success: throw WentThrough()
        case let .failure(failure): return failure
        }
    }

    /// The port is never free: it is held before the old server lets go of it
    /// and until the new one has it.
    func testTheStepsOfASwitch() throws {
        let next = try run(serverSwitch()).get()

        XCTAssertEqual(steps.all, [
            "resolve next.invalid", "hold", "stop", "settings 192.0.2.1", "start", "release", "probe",
        ])
        let config = try XCTUnwrap(String(data: next.config, encoding: .utf8))
        XCTAssertTrue(config.contains("192.0.2.1"), "the server is not pinned")
    }

    func testAFailureBeforeTheStopLeavesTheTunnelIntact() throws {
        var unresolvable = serverSwitch()
        unresolvable.resolve = { _ in [] }
        XCTAssertTrue(try failure(unresolvable).intact)

        var portTaken = serverSwitch()
        portTaken.holdPort = { throw Refused() }
        XCTAssertTrue(try failure(portTaken).intact)

        let malformed = serverSwitch().run(
            Data("{".utf8),
            replacing: try TunnelXrayConfigPreparer.prepare(Data(dartConfig.utf8)))
        guard case let .failure(unusable) = malformed else {
            return XCTFail("switched to a config that does not parse")
        }
        XCTAssertTrue(unusable.intact)

        XCTAssertFalse(steps.all.contains("stop"))
    }

    /// And the port stays held where no new server got to take it, because the
    /// bridge goes on dialling it.
    func testAFailureAfterTheStopDoesNot() throws {
        var noSettings = serverSwitch()
        noSettings.applySettings = { _, _, done in done(Refused()) }
        XCTAssertFalse(try failure(noSettings).intact)

        var noStart = serverSwitch()
        noStart.startCore = { _ in throw Refused() }
        XCTAssertFalse(try failure(noStart).intact)
        XCTAssertFalse(steps.all.contains("release"))

        var noAnswer = serverSwitch()
        noAnswer.probe = { throw Refused() }
        XCTAssertFalse(try failure(noAnswer).intact)
    }

    /// The server an earlier switch stopped does not come back because a later
    /// one failed early.
    func testNothingIsIntactOnceASwitchHasLeftTheTunnelEmpty() throws {
        var again = serverSwitch()
        again.stranded = true
        again.resolve = { _ in [] }
        XCTAssertFalse(try failure(again).intact)
    }

    private func assertGivesWay(
        _ serverSwitch: TunnelServerSwitch, after entered: DispatchSemaphore,
        file: StaticString = #filePath, line: UInt = #line
    ) throws {
        DispatchQueue.global().async { [stop] in
            entered.wait()
            stop.raise()
        }
        let began = Date()
        let failure = try failure(serverSwitch)

        XCTAssertEqual(failure.reason as? TunnelRuntimeError, .cancelled, file: file, line: line)
        XCTAssertFalse(failure.intact, file: file, line: line)
        XCTAssertLessThan(
            Date().timeIntervalSince(began), 1, "the stop was kept waiting", file: file, line: line)
    }

    /// A lookup blocks for as long as the resolver takes, and a disconnect is
    /// queued behind it.
    func testAStopDoesNotWaitForTheLookup() throws {
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        var slow = serverSwitch()
        slow.resolve = { _ in
            entered.signal()
            _ = release.wait(timeout: .now() + 3)
            return ["192.0.2.1"]
        }

        try assertGivesWay(slow, after: entered)
        XCTAssertEqual(steps.all, [], "went on after the stop")
    }

    func testAStopDoesNotWaitForTheNetworkSettings() throws {
        let entered = DispatchSemaphore(value: 0)
        var slow = serverSwitch()
        slow.applySettings = { _, _, _ in entered.signal() }

        try assertGivesWay(slow, after: entered)
        XCTAssertFalse(steps.all.contains("start"), "went on after the stop")
    }

    func testNothingIsLookedUpOnceAStopHasBeenAskedFor() throws {
        stop.raise()
        XCTAssertEqual(try failure(serverSwitch()).reason as? TunnelRuntimeError, .cancelled)
        XCTAssertEqual(steps.all, [])
    }

    func testSettingsThatAreNeverAppliedFailTheSwitch() throws {
        var stuck = serverSwitch()
        stuck.settingsTimeout = 0.1
        stuck.applySettings = { _, _, _ in }

        let failure = try failure(stuck)
        XCTAssertEqual(failure.reason as? TunnelRuntimeError, .settingsTimedOut)
        XCTAssertFalse(failure.intact)
    }
}

/// Against the real core, whose listeners the hold has to share the port with.
final class LoopbackPortHoldTests: XCTestCase {

    override func tearDown() {
        XRayStop()
        super.tearDown()
    }

    /// Binds as any other process would.
    private func strangerGets(_ type: Int32, port: Int) -> Bool {
        let fd = socket(AF_INET, type, 0)
        defer { close(fd) }
        return withLoopback(port) { Darwin.bind(fd, $0, $1) } == 0
    }

    /// Tries for a while: Xray's side of a closed connection keeps the port a
    /// moment longer, and would pass for the hold.
    private func strangerEverGets(_ type: Int32, port: Int) -> Bool {
        let deadline = Date().addingTimeInterval(0.5)
        repeat {
            if strangerGets(type, port: port) { return true }
            usleep(10_000)
        } while Date() < deadline
        return false
    }

    private func withLoopback(
        _ port: Int, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32
    ) -> Int32 {
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }

    /// Whether Xray answers a SOCKS greeting on the port.
    private func xrayAnswers(port: Int) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var limit = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        guard withLoopback(port, { connect(fd, $0, $1) }) == 0 else { return false }
        let greeting: [UInt8] = [5, 1, 2]
        guard send(fd, greeting, greeting.count, 0) == greeting.count else { return false }
        var reply = [UInt8](repeating: 0, count: 2)
        return recv(fd, &reply, reply.count, 0) == 2 && reply == [5, 2]
    }

    private func startXray(_ prepared: PreparedTunnelConfig) throws {
        var error: NSError?
        XRayStart(prepared.config, &error)
        if let error { throw error }
    }

    func testThePortIsNobodyElsesWhileXrayIsReplaced() throws {
        let prepared = try TunnelXrayConfigPreparer.prepare(Data(dartConfig.utf8))
        let port = prepared.socksPort
        try startXray(prepared)
        XCTAssertTrue(xrayAnswers(port: port))

        var hold: LoopbackPortHold? = try LoopbackPortHold(port: port)
        XRayStop()
        XCTAssertFalse(strangerEverGets(SOCK_STREAM, port: port))
        XCTAssertFalse(strangerEverGets(SOCK_DGRAM, port: port))

        try startXray(prepared)
        withExtendedLifetime(hold) {}
        hold = nil
        XCTAssertTrue(xrayAnswers(port: port), "the hold is in the next Xray's way")

        // Given up with the last of them.
        XRayStop()
        XCTAssertTrue(strangerGets(SOCK_DGRAM, port: port))
    }
}
