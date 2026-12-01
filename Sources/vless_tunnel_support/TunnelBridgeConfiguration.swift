import Foundation

/// Builds the configuration for the tun2socks bridge that moves packets between
/// the system tunnel interface and Xray's loopback SOCKS inbound.
public enum TunnelBridgeConfiguration {

    /// What the bridge spends on each session, and how many it keeps.
    ///
    /// The extension's memory is close to linear in open sessions: every one
    /// holds a coroutine stack in the bridge, with its transfer buffer on that
    /// stack, and a TLS connection of its own in Xray. Past ``maxSessionCount``
    /// the bridge ends its oldest session to admit the new one, which is the
    /// only thing here that bounds the total. Restarting Xray does not: it
    /// leaves the connections it was carrying open.
    public struct Limits: Equatable, Sendable {
        public let tcpBufferSize: Int
        public let maxSessionCount: Int
        /// What a session's stack holds besides its buffer.
        ///
        /// On Intel Macs this has to exceed the buffer by a margin: the
        /// compiler probes a large stack allocation page by page, and with
        /// connections opening and closing quickly a session needs about
        /// another buffer's worth of room. Measured with a 64 KB buffer: 52 KB
        /// crashed, 68 KB did not. Apple silicon passed at every size tried.
        public let stackHeadroom: Int

        public init(tcpBufferSize: Int, maxSessionCount: Int, stackHeadroom: Int = 20480) {
            self.tcpBufferSize = tcpBufferSize
            self.maxSessionCount = maxSessionCount
            self.stackHeadroom = stackHeadroom
        }

        /// Derived, never set: the buffer is allocated on this stack.
        public var taskStackSize: Int { stackHeadroom + tcpBufferSize }

        /// For iOS, which ends a packet tunnel at 50 MB.
        ///
        /// The buffer is the bridge's own recommendation for an extension: it
        /// takes a session from about 185 KB to 125 KB, with no loss of
        /// throughput at the 35 Mbit/s the test exit could carry.
        ///
        /// Measured on an iPhone holding 200 connections open: 37.8 MB, flat
        /// once the cap was reached, against 48.5 MB and still rising with
        /// the limits this replaced. The 50 MB is measured too: what the
        /// system reported as left, plus the footprint, came to it every time.
        ///
        /// On macOS, where the system's own traffic fills the cap as well, the
        /// same limits held 44 MB, and 47 MB while 300 connections arrived in
        /// six seconds. At 96 the bridge began resetting connections that
        /// were still being set up.
        public static let constrained = Limits(tcpBufferSize: 4096, maxSessionCount: 128)

        /// Where nothing ends the process for its size. The headroom is the
        /// measured Intel minimum plus 16 KB; with 20 KB, the value this
        /// replaces, an Intel Mac's tunnel died within a minute of browsing.
        public static let roomy = Limits(
            tcpBufferSize: 65536, maxSessionCount: 512, stackHeadroom: 86016)

        public static var platform: Limits {
            #if os(iOS)
            return .constrained
            #else
            return .roomy
            #endif
        }
    }

    /// Non-obvious settings, and why:
    ///
    /// - `pipeline: false` — with pipelining the bridge sends CONNECT before
    ///   username/password authentication has completed, and the inbound
    ///   rejects it.
    /// - `udp: 'udp'` — carries UDP over a SOCKS UDP ASSOCIATE rather than
    ///   tunnelling it inside the TCP stream, which DNS needs.
    /// - `task-stack-size`, `tcp-buffer-size`, `max-session-count` — see
    ///   ``Limits``.
    public static func yaml(
        socksPort: Int,
        credentials: ProxyCredentials,
        mtu: Int,
        logPath: String,
        limits: Limits = .platform
    ) -> String {
        """
        tunnel:
          mtu: \(mtu)
        socks5:
          address: 127.0.0.1
          port: \(socksPort)
          udp: 'udp'
          pipeline: false
          username: \(quoted(credentials.username))
          password: \(quoted(credentials.password))
        misc:
          task-stack-size: \(limits.taskStackSize)
          tcp-buffer-size: \(limits.tcpBufferSize)
          max-session-count: \(limits.maxSessionCount)
          connect-timeout: 5000
          tcp-read-write-timeout: 300000
          udp-read-write-timeout: 60000
          log-file: \(quoted(logPath))
          log-level: error
          limit-nofile: 65535
        """
    }

    /// Single-quoted YAML scalar; a literal quote is doubled.
    private static func quoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "''") + "'"
    }
}
