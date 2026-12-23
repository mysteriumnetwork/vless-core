import Foundation

/// Messages the app sends the packet tunnel extension.
///
/// The plugin keeps its own copy of these rather than importing this module —
/// see `vlessStatsProviderMessage` in VPNUtils.swift. Change one and you must
/// change the other; they are a wire contract between two processes.
public enum TunnelProviderMessages {
    /// Asks the provider for its byte counters.
    public static let stats = "VLESS_STATS"

    /// Asks the provider to move the running tunnel to another server. The
    /// message is this line, a newline, then the new Xray config.
    public static let switchServer = "VLESS_SWITCH"

    private static let switchPrefix = Data((switchServer + "\n").utf8)

    public static func switchRequest(config: Data) -> Data {
        switchPrefix + config
    }

    /// The config a switch request carries, or nil for any other message.
    public static func switchConfig(in message: Data) -> Data? {
        guard message.starts(with: switchPrefix) else { return nil }
        return Data(message.dropFirst(switchPrefix.count))
    }

    /// Never empty: a provider that does not know the request answers nil,
    /// which is how the plugin tells "cannot switch" from a switch that failed.
    ///
    /// `intact` goes with an error, and says that the old server still carries
    /// the tunnel. Without it the tunnel is up and carries nothing.
    public static func switchReply(error: Error?, intact: Bool = false) -> Data {
        var body: [String: Any] = error.map { ["error": "\($0)"] } ?? ["switched": true]
        if error != nil, intact { body["intact"] = true }
        return (try? JSONSerialization.data(withJSONObject: body)) ?? Data("{}".utf8)
    }
}

/// Convenience alias used by the plugin and the provider.
public let vlessStatsProviderMessage = TunnelProviderMessages.stats
