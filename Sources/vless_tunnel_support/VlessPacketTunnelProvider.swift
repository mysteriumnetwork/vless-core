//
//  Shared packet tunnel provider for iOS and macOS.
//
//  Each platform's extension target subclasses this, so the data plane lives in
//  one place rather than being copied per platform.
//

import Foundation
import NetworkExtension
import Tun2SocksKit
import VlessPacketBridge
import XRay
import os

private let tunnelMTU = 1500
private let tunnelAddress = "198.18.0.1"
// ULA, so capturing IPv6 cannot collide with a real prefix on the network.
private let tunnelAddressIPv6 = "fd00:198:18::1"
private let hevStartupGrace: TimeInterval = 0.25
private let hevShutdownTimeout: TimeInterval = 2
private let settingsTimeout: TimeInterval = 10

private let log = OSLog(
    subsystem: Bundle.main.bundleIdentifier ?? "vless_dart.tunnel",
    category: "tunnel"
)

open class VlessPacketTunnelProvider: NEPacketTunnelProvider {
    private let hev = TunnelWorkerLifecycle()
    /// Owns the Xray and tun2socks lifecycle. Start, stop and the worker's own
    /// exit all run here, so a stop arriving mid-startup queues behind it.
    private let runtimeQueue = DispatchQueue(label: "com.mysteriumvpn.vless.runtime")
    /// True once startup reported success. Only touched on `runtimeQueue`.
    private var started = false
    /// The running config. A switch serves its replacement on the same SOCKS
    /// port and credentials, which the bridge stays connected to. Only touched
    /// on `runtimeQueue`.
    private var session: PreparedTunnelConfig?
    /// Raised by `stopTunnel` before it queues its teardown, so a start that is
    /// still on `runtimeQueue` gives up instead of making the stop wait.
    private let stopSignal = StopSignal()
    private var footprintTimer: DispatchSourceTimer?

    override public init() { super.init() }

    override open func startTunnel(
        options _: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        os_log("[TUNNEL] startTunnel", log: log, type: .info)
        stopSignal.reset()

        guard let proto = protocolConfiguration as? NETunnelProviderProtocol else {
            os_log("[TUNNEL] protocolConfiguration is not NETunnelProviderProtocol",
                   log: log, type: .error)
            completionHandler(TunnelConfigError.malformedConfig)
            return
        }
        guard let raw = proto.providerConfiguration?["config"] as? Data else {
            os_log("[TUNNEL] providerConfiguration missing \"config\"; keys=%@",
                   log: log, type: .error,
                   String(describing: proto.providerConfiguration?.keys.sorted()))
            completionHandler(TunnelConfigError.malformedConfig)
            return
        }
        os_log("[TUNNEL] config %d bytes", log: log, type: .info, raw.count)

        let prepared: PreparedTunnelConfig
        do {
            prepared = try TunnelXrayConfigPreparer.prepare(raw)
        } catch {
            os_log("[TUNNEL] config prepare failed: %@", log: log, type: .error, "\(error)")
            completionHandler(error)
            return
        }

        // Not yet forwarding — the app maps `reasserting` to `connecting`, so
        // the UI cannot show connected over a tunnel that drops packets.
        reasserting = true

        os_log("[TUNNEL] prepared; server=%@ socksPort=%d", log: log, type: .info,
               prepared.serverAddress, prepared.socksPort)

        let addresses = resolveAll(prepared.serverAddress, family: AF_UNSPEC)
        // Prefer IPv4 whenever the network offers it, so the transport behaves
        // exactly as before. Only an IPv6-only (NAT64) network falls through to
        // the synthesized address, which is excluded as an IPv6 route below.
        guard let resolved = addresses.first(where: IPLiteral.isIPv4) ?? addresses.first else {
            os_log("[TUNNEL] cannot resolve %@", log: log, type: .error, prepared.serverAddress)
            completionHandler(TunnelConfigError.unresolvableServer)
            return
        }

        // Dial the literal excluded from the tunnel routes below. Resolving once
        // here and pinning it means a later re-resolution cannot hand Xray an
        // address the tunnel captures and routes back into itself.
        let pinned: PreparedTunnelConfig
        do {
            pinned = try TunnelXrayConfigPreparer.pinningServerAddress(prepared, to: resolved)
        } catch {
            os_log("[TUNNEL] pinning server address failed: %@", log: log, type: .error, "\(error)")
            completionHandler(error)
            return
        }

        applyNetworkSettings(
            resolved: resolved, addresses: addresses
        ) { [weak self] error in
            guard let self else {
                os_log("[TUNNEL] provider deallocated during setup", log: log, type: .error)
                completionHandler(TunnelConfigError.malformedConfig)
                return
            }
            if let error {
                os_log("[TUNNEL] setTunnelNetworkSettings failed: %@", log: log, type: .error,
                       error.localizedDescription)
                completionHandler(error)
                return
            }
            os_log("[TUNNEL] network settings applied", log: log, type: .info)
            self.runtimeQueue.async {
                do {
                    // A stop that came while the settings were being applied
                    // has already run its teardown, on this queue, with
                    // nothing yet to tear down. Starting now would bring the
                    // tunnel up behind it.
                    if self.stopSignal.isRaised { throw TunnelRuntimeError.cancelled }
                    try self.startRuntime(pinned)
                    self.reasserting = false
                    self.started = true
                    self.session = pinned
                    os_log("[TUNNEL] forwarding ready", log: log, type: .info)
                    self.startFootprintSampling()
                    completionHandler(nil)
                } catch {
                    os_log("[TUNNEL] start failed: %@", log: log, type: .error, "\(error)")
                    self.teardown()
                    completionHandler(error)
                }
            }
        }
    }

    override open func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        os_log("[TUNNEL] stopTunnel: %d", log: log, type: .info, reason.rawValue)
        // Before the teardown is queued: a start still on the queue checks
        // this, and without it the stop would sit behind the whole probe.
        stopSignal.raise()
        // On runtimeQueue so a stop during startup waits for it instead of
        // racing it. XRayStop() landing before XRayStart() returns leaves Go's
        // instance set, and every later connect fails with "already running".
        runtimeQueue.async {
            self.teardown()
            completionHandler()
        }
    }

    override open func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if let config = TunnelProviderMessages.switchConfig(in: messageData) {
            runtimeQueue.async {
                var failure: Error?
                do {
                    try self.switchServer(config)
                    os_log("[TUNNEL] switched server", log: log, type: .info)
                } catch {
                    os_log("[TUNNEL] switch failed: %@", log: log, type: .error, "\(error)")
                    failure = error
                }
                completionHandler?(TunnelProviderMessages.switchReply(error: failure))
            }
            return
        }
        guard String(data: messageData, encoding: .utf8) == vlessStatsProviderMessage else {
            completionHandler?(nil)
            return
        }
        let stats = Socks5Tunnel.stats
        var payload: [String: Any] = [
            "totalDownload": stats.down.bytes,
            "totalUpload": stats.up.bytes,
            "latestHandshake": 0,
        ]
        // The extension's own footprint — the app cannot measure this itself,
        // and it is the number that decides whether jetsam kills the tunnel.
        if let footprint = Self.footprintBytes() {
            payload["footprintBytes"] = footprint
        }
        completionHandler?(try? JSONSerialization.data(withJSONObject: payload))
    }

    // MARK: - Runtime

    private func startRuntime(_ prepared: PreparedTunnelConfig) throws {
        XRaySetMemoryLimit()

        var xrayError: NSError?
        XRayStart(prepared.config, &xrayError)
        if let xrayError { throw xrayError }

        let logURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("hev-socks5-tunnel.log")
        // hev appends. Without this a session that trips a recurring error grows
        // the file without bound, inside a process the system kills on size.
        try? FileManager.default.removeItem(at: logURL)

        let hevConfig = TunnelBridgeConfiguration.yaml(
            socksPort: prepared.socksPort,
            credentials: prepared.credentials,
            mtu: tunnelMTU,
            logPath: logURL.path
        )

        hev.beginStart()
        Thread {
            self.hev.markThreadEntered()
            guard !self.hev.isStopRequested else {
                _ = self.hev.markExited(code: 0)
                return
            }
            let code = hevConfig.withCString {
                vless_ipv4_socks5_run_with_stop_check($0, hevConfig.utf8.count, { context in
                    guard let context else { return 0 }
                    let lifecycle = Unmanaged<TunnelWorkerLifecycle>.fromOpaque(context)
                        .takeUnretainedValue()
                    return lifecycle.isStopRequested ? 1 : 0
                }, Unmanaged.passUnretained(self.hev).toOpaque())
            }
            if self.hev.markExited(code: code) {
                self.runtimeQueue.async { self.handleUnexpectedWorkerExit(code: code) }
            }
        }.start()

        switch hev.waitForStableStartup(gracePeriod: hevStartupGrace) {
        case .running:
            // hev being healthy does not mean the tunnel is: the forwarder can
            // have died inside the grace period, which would report a started
            // tunnel that carries nothing.
            if vless_ipv4_socks5_forwarder_failed() != 0 {
                throw TunnelRuntimeError.forwarderFailed
            }
        case let .exited(code):
            throw TunnelRuntimeError.workerExited(code: code)
        case .neverStarted:
            throw TunnelRuntimeError.workerNeverStarted
        }

        try probeTunnel()
    }

    /// Everything is up. Whether anything gets through is a separate question,
    /// and the one the user cares about: a server that is down or refuses the
    /// credentials looks exactly like a working one until the first packet.
    /// Android and Windows ask it the same way before they report connected.
    private func probeTunnel() throws {
        os_log("[TUNNEL] probing", log: log, type: .info)
        let outcome = TunnelReadiness.check(isCancelled: { [stopSignal] in stopSignal.isRaised }) {
            try ExitProbe.run()
        }
        switch outcome {
        case .ready:
            return
        case .cancelled:
            throw TunnelRuntimeError.cancelled
        case let .failed(reason):
            throw TunnelRuntimeError.probeFailed(reason)
        }
    }

    /// Moves the running tunnel to the server in `raw` without taking it down.
    ///
    /// The utun, its DNS and the hev bridge stay; only Xray behind the bridge
    /// is replaced, on the session's SOCKS port and credentials. Until the new
    /// server passes the probe, traffic is captured and fails rather than
    /// leaving outside the tunnel, and a failure leaves it so for the app to
    /// replace the tunnel. On `runtimeQueue`, so a stop queues behind it.
    private func switchServer(_ raw: Data) throws {
        guard started, let current = session else { throw TunnelRuntimeError.notRunning }

        let prepared = try TunnelXrayConfigPreparer.prepare(
            raw, socksPort: current.socksPort, credentials: current.credentials
        )
        // While the old server still carries traffic, so the lookup works
        // whichever way the system routes it.
        let addresses = resolveAll(prepared.serverAddress, family: AF_UNSPEC)
        guard let resolved = addresses.first(where: IPLiteral.isIPv4) ?? addresses.first else {
            throw TunnelConfigError.unresolvableServer
        }
        let pinned = try TunnelXrayConfigPreparer.pinningServerAddress(prepared, to: resolved)
        if stopSignal.isRaised { throw TunnelRuntimeError.cancelled }

        os_log("[TUNNEL] switching; server=%@", log: log, type: .info, prepared.serverAddress)
        XRayStop()
        // The new server has to leave the tunnel's routes, or Xray dials it
        // back into the tunnel. The old one's addresses return to the tunnel.
        try applyNetworkSettingsAndWait(resolved: resolved, addresses: addresses)
        if stopSignal.isRaised { throw TunnelRuntimeError.cancelled }

        var xrayError: NSError?
        XRayStart(pinned.config, &xrayError)
        if let xrayError { throw xrayError }
        session = pinned

        try probeTunnel()
    }

    /// The tun2socks worker returned without being asked to, so the tunnel is up
    /// and forwarding nothing. Tear it down rather than leave the app showing a
    /// healthy tunnel that drops every packet.
    private func handleUnexpectedWorkerExit(code: Int32) {
        // Inside the startup window `waitForStableStartup` sees the same exit and
        // startTunnel fails with it; only a mid-session death reaches here.
        guard started else { return }
        os_log("[TUNNEL] tun2socks exited unexpectedly: %d", log: log, type: .error, code)
        teardown()
        cancelTunnelWithError(TunnelRuntimeError.workerExited(code: code))
    }

    private func teardown() {
        started = false
        session = nil
        footprintTimer?.cancel()
        footprintTimer = nil

        // Unconditional: during the startup window neither `started` nor
        // `isRunning` is true yet, and skipping the stop there leaks the worker
        // so the next connect spawns a second one.
        _ = hev.requestStop()

        // quit() is what makes the blocking hev run return; waiting
        // first would just burn the whole timeout every disconnect.
        if !hev.waitForExit(timeout: 0) {
            vless_ipv4_socks5_quit()
            _ = hev.waitForExit(timeout: hevShutdownTimeout)
        }

        XRayStop()
    }

    // MARK: - Memory

    /// iOS kills a Network Extension past roughly 50 MB, and it measures
    /// `phys_footprint` — not resident size. Sampling it is the only way to know
    /// how much headroom a running tunnel actually has.
    public static func footprintBytes() -> UInt64? {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size
        )
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { return nil }
        return info.phys_footprint
    }

    /// Debug only. A 5-second wakeup for a whole session is real cost in a
    /// process the system kills on footprint, and the app can read the same
    /// number on demand through `handleAppMessage`.
    private func startFootprintSampling() {
        #if DEBUG
        footprintTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: runtimeQueue)
        timer.schedule(deadline: .now(), repeating: 5, leeway: .seconds(1))
        timer.setEventHandler { [weak self] in
            guard self != nil, let bytes = Self.footprintBytes() else { return }
            let stats = Socks5Tunnel.stats
            os_log("[TUNNEL] footprint=%.1f MB down=%d up=%d", log: log, type: .info,
                   Double(bytes) / 1_048_576, stats.down.bytes, stats.up.bytes)
        }
        timer.resume()
        footprintTimer = timer
        #endif
    }

    // MARK: - Network settings

    /// Excluding the server from the tunnel is load-bearing: without it the
    /// tunnel routes its own VLESS transport back into itself and deadlocks.
    ///
    /// `resolved` must be an IP literal — a hostname is rejected with
    /// NETunnelProviderErrorDomain Code=1.
    private func applyNetworkSettings(
        resolved: String,
        addresses: [String],
        completion: @escaping (Error?) -> Void
    ) {
        os_log("[TUNNEL] applying settings; remote=%@", log: log, type: .info, resolved)

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: resolved)
        settings.mtu = NSNumber(value: tunnelMTU)

        let ipv4 = NEIPv4Settings(addresses: [tunnelAddress], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        // Xray dials the pinned literal, but every A record is excluded anyway
        // so nothing that retries by hostname can be captured either.
        ipv4.excludedRoutes = addresses.filter(IPLiteral.isIPv4).map {
            NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
        }
        settings.ipv4Settings = ipv4

        // Capture IPv6 as well. Leaving ipv6Settings nil does not disable the
        // device's physical IPv6 — it routes it outside the tunnel, which on a
        // dual-stack network leaks the user's real address for everything that
        // prefers IPv6. The packet bridge discards IPv6 BEFORE hev's TCP stack
        // can acknowledge a SYN. The browser sees an unfinished connection and
        // can race IPv4 normally; an Xray blackhole acts after that handshake.
        let ipv6 = NEIPv6Settings(addresses: [tunnelAddressIPv6], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        // Bypass IPv6 only when the transport itself is IPv6, which happens on
        // an IPv6-only (NAT64) network: an unexcluded transport is captured
        // here and then discarded by the bridge, hanging the session. Where
        // IPv4 is available the transport uses it, so the server's AAAA records
        // stay captured; excluding them would widen the bypass for no gain.
        ipv6.excludedRoutes = IPLiteral.isIPv4(resolved)
            ? []
            : addresses.filter { !IPLiteral.isIPv4($0) }.map {
                NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128)
            }
        settings.ipv6Settings = ipv6

        // Public resolvers, reached through the tunnel. Queries hit Xray's DNS
        // outbound via the port-53 routing rule, which applies the config's
        // IPv4-only queryStrategy.
        let dns = NEDNSSettings(servers: ["1.1.1.1", "1.0.0.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings, completionHandler: completion)
    }

    /// `applyNetworkSettings` for `runtimeQueue`. The system never completes
    /// on that queue, so waiting here cannot deadlock.
    private func applyNetworkSettingsAndWait(resolved: String, addresses: [String]) throws {
        let done = DispatchSemaphore(value: 0)
        var failure: Error?
        applyNetworkSettings(resolved: resolved, addresses: addresses) { error in
            failure = error
            done.signal()
        }
        guard done.wait(timeout: .now() + settingsTimeout) == .success else {
            throw TunnelRuntimeError.settingsTimedOut
        }
        if let failure { throw failure }
    }

    /// Every address the host resolves to in [family], so all of them can be
    /// excluded from the tunnel. `AI_ADDRCONFIG` reports only families the
    /// device actually has, so an IPv6-only network yields the resolver's
    /// synthesized NAT64 address instead of an A record it cannot reach.
    private func resolveAll(_ host: String, family: Int32) -> [String] {
        var hints = addrinfo(ai_flags: AI_ADDRCONFIG, ai_family: family,
                             ai_socktype: SOCK_STREAM,
                             ai_protocol: 0, ai_addrlen: 0, ai_canonname: nil,
                             ai_addr: nil, ai_next: nil)
        var info: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &info) == 0 else { return [] }
        defer { freeaddrinfo(info) }

        var out: [String] = []
        var node = info
        while let current = node {
            if let addr = current.pointee.ai_addr,
               let text = Self.printed(addr, family: current.pointee.ai_family),
               !out.contains(text) {
                out.append(text)
            }
            node = current.pointee.ai_next
        }
        return out
    }

    /// Renders one resolved address, by the family the resolver reported for
    /// it rather than the family that was asked for.
    private static func printed(_ addr: UnsafeMutablePointer<sockaddr>,
                                family: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        switch family {
        case AF_INET6:
            var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                $0.pointee
            }
            guard inet_ntop(
                AF_INET6, &sin6.sin6_addr, &buffer, socklen_t(INET6_ADDRSTRLEN)
            ) != nil else { return nil }
        case AF_INET:
            var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                $0.pointee
            }
            guard inet_ntop(
                AF_INET, &sin.sin_addr, &buffer, socklen_t(INET_ADDRSTRLEN)
            ) != nil else { return nil }
        default:
            return nil
        }
        return String(cString: buffer)
    }

}
