import Foundation

/// What a failed start or a cancelled tunnel reports to the system.
///
/// The app reads it back with `fetchLastDisconnectError`, which hands over an
/// archived copy: a Swift enum crosses as its domain and case number alone,
/// and an error whose user info cannot be archived does not cross at all.
enum TunnelErrorReporting {
    /// The same error reduced to what survives archiving: domain, code and text.
    static func archivable(_ error: Error) -> NSError {
        let error = error as NSError
        return NSError(
            domain: error.domain,
            code: error.code,
            userInfo: [NSLocalizedDescriptionKey: error.localizedDescription]
        )
    }
}

extension TunnelRuntimeError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case let .workerExited(code): return "tun2socks exited with code \(code)"
        case .workerNeverStarted: return "tun2socks never started"
        case .forwarderFailed: return "the packet bridge stopped before the tunnel came up"
        // The core's own words, so a probe failure reads the same on every platform.
        case let .probeFailed(reason): return reason
        case .cancelled: return "the tunnel was stopped while it was starting"
        }
    }
}

extension TunnelConfigError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .malformedConfig: return "the tunnel config is malformed"
        case .noSocksInbound: return "the tunnel config has no SOCKS inbound"
        case .noProxyOutbound: return "the tunnel config has no proxy outbound"
        case .noFreePort: return "no free loopback port for the SOCKS inbound"
        case .unresolvableServer: return "cannot resolve the VLESS server"
        case .ipLiteralServerAddressRequired: return "the server address must be an IP literal"
        }
    }
}

extension ProxyCredentialError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .entropyUnavailable: return "no randomness for the SOCKS credentials"
        case .unusableValue: return "the SOCKS credentials are unusable"
        }
    }
}
