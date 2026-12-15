import Darwin
import Foundation

public struct PreparedTunnelConfig {
    public let config: Data
    public let socksPort: Int
    public let credentials: ProxyCredentials
    public let serverAddress: String

    public init(config: Data, socksPort: Int, credentials: ProxyCredentials,
                serverAddress: String)
    {
        self.config = config
        self.socksPort = socksPort
        self.credentials = credentials
        self.serverAddress = serverAddress
    }
}

public enum TunnelConfigError: Error, Equatable {
    case malformedConfig
    case noSocksInbound
    case noProxyOutbound
    case noFreePort
    case unresolvableServer
    case ipLiteralServerAddressRequired
}

/// Fills in the placeholders the Dart layer leaves behind.
///
/// `XrayConfig.build` emits `port: 0` and empty `accounts` on purpose, so the
/// Dart output stays deterministic and golden-testable. The provider picks a
/// free loopback port and mints per-session credentials here, inside the
/// extension, where they never cross a process boundary.
public enum TunnelXrayConfigPreparer {
    public static func prepare(_ raw: Data) throws -> PreparedTunnelConfig {
        try prepare(raw, socksPort: try freeLoopbackPort(), credentials: try ProxyCredentials.random())
    }

    /// Prepares a config to serve on an inbound that already exists: a server
    /// switch keeps the session's port and credentials, because the tun2socks
    /// bridge in front of Xray stays connected to them.
    public static func prepare(
        _ raw: Data,
        socksPort port: Int,
        credentials: ProxyCredentials
    ) throws -> PreparedTunnelConfig {
        guard var root = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
            throw TunnelConfigError.malformedConfig
        }

        guard var inbounds = root["inbounds"] as? [[String: Any]],
              let index = inbounds.firstIndex(where: { $0["protocol"] as? String == "socks" })
        else {
            throw TunnelConfigError.noSocksInbound
        }

        inbounds[index]["port"] = port
        var settings = inbounds[index]["settings"] as? [String: Any] ?? [:]
        settings["auth"] = "password"
        settings["accounts"] = [["user": credentials.username, "pass": credentials.password]]
        inbounds[index]["settings"] = settings
        root["inbounds"] = inbounds

        guard let outbounds = root["outbounds"] as? [[String: Any]],
              let proxy = outbounds.first(where: { $0["tag"] as? String == "proxy" }),
              let proxySettings = proxy["settings"] as? [String: Any],
              let vnext = (proxySettings["vnext"] as? [[String: Any]])?.first,
              let serverAddress = vnext["address"] as? String
        else {
            throw TunnelConfigError.noProxyOutbound
        }

        return PreparedTunnelConfig(
            config: try JSONSerialization.data(withJSONObject: root),
            socksPort: port,
            credentials: credentials,
            serverAddress: serverAddress
        )
    }

    /// Rewrites the proxy outbound's `vnext.address` to an IP literal.
    ///
    /// The provider excludes the addresses it resolved from the tunnel routes.
    /// Left dialling the hostname, Xray resolves again on every reconnect, and
    /// a round-robin or short-TTL record can hand it an address outside that
    /// set — which the tunnel then captures and routes back into Xray, hanging
    /// the session in `connected`. TLS `serverName` and the WebSocket `host`
    /// header are set separately, so both keep carrying the hostname.
    ///
    /// Must stay a literal, and the provider must exclude it in its own family:
    /// `applyNetworkSettings` captures both families, so an address it has not
    /// excluded reaches VlessPacketBridge, which drops IPv6 outright. IPv6 is
    /// accepted for NAT64 underlays, where the network offers no IPv4 at all;
    /// the provider still prefers IPv4 whenever the network has it.
    public static func pinningServerAddress(
        _ prepared: PreparedTunnelConfig,
        to literal: String
    ) throws -> PreparedTunnelConfig {
        guard IPLiteral.isPinnable(literal) else {
            throw TunnelConfigError.ipLiteralServerAddressRequired
        }
        guard var root = try? JSONSerialization.jsonObject(with: prepared.config) as? [String: Any],
              var outbounds = root["outbounds"] as? [[String: Any]],
              let index = outbounds.firstIndex(where: { $0["tag"] as? String == "proxy" }),
              var settings = outbounds[index]["settings"] as? [String: Any],
              var vnext = settings["vnext"] as? [[String: Any]],
              !vnext.isEmpty
        else {
            throw TunnelConfigError.noProxyOutbound
        }

        vnext[0]["address"] = literal
        settings["vnext"] = vnext
        outbounds[index]["settings"] = settings
        root["outbounds"] = outbounds

        return PreparedTunnelConfig(
            config: try JSONSerialization.data(withJSONObject: root),
            socksPort: prepared.socksPort,
            credentials: prepared.credentials,
            serverAddress: prepared.serverAddress
        )
    }

    /// Binds to port 0 and reads back what the kernel assigned, then closes.
    ///
    /// Racy in principle — another process could claim it in the gap — but the
    /// alternative, a fixed port, collides with whatever else is listening and
    /// fails every time instead of almost never.
    static func freeLoopbackPort() throws -> Int {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw TunnelConfigError.noFreePort }
        defer { close(fd) }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else { throw TunnelConfigError.noFreePort }

        var assigned = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let read = withUnsafeMutablePointer(to: &assigned) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        guard read == 0 else { throw TunnelConfigError.noFreePort }

        let port = Int(UInt16(bigEndian: assigned.sin_port))
        guard port > 0 else { throw TunnelConfigError.noFreePort }
        return port
    }
}

/// The config preparer and the provider's routing must agree on the family of
/// the pinned transport literal, or the transport is excluded in one family and
/// captured in the other.
enum IPLiteral {

    static func isIPv4(_ text: String) -> Bool {
        var address = in_addr()
        return inet_pton(AF_INET, text, &address) == 1
    }

    /// A literal the provider can also install as an excluded route. Hostnames
    /// re-resolve; an IPv4-mapped or IPv4-compatible IPv6 literal would be
    /// dialled as IPv4 while its excluded route went in as IPv6.
    static func isPinnable(_ text: String) -> Bool {
        if isIPv4(text) { return true }
        var address = in6_addr()
        guard inet_pton(AF_INET6, text, &address) == 1 else { return false }
        return !embedsIPv4(address)
    }

    private static func embedsIPv4(_ address: in6_addr) -> Bool {
        var value = address
        return withUnsafeBytes(of: &value) { raw in
            guard raw[0..<10].allSatisfy({ $0 == 0 }) else { return false }
            let mapped = raw[10] == 0xff && raw[11] == 0xff
            let compatible = raw[10] == 0 && raw[11] == 0
            return mapped || compatible
        }
    }
}
