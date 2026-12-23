import Foundation

/// A server switch that failed, and whether the old server still carries the
/// tunnel.
struct TunnelSwitchFailure: Error {
    let reason: Error
    let intact: Bool
}

/// What a server switch does and in what order, apart from the system it does
/// it to.
///
/// A stop is queued behind it, so it gives way to one at every step that takes
/// time.
struct TunnelServerSwitch {
    /// An earlier switch failed with its old server already gone, so there is
    /// none for this one to leave alone.
    var stranded = false
    var isStopped: () -> Bool
    /// Every address of the server. Blocks, and cannot be interrupted.
    var resolve: (String) -> [String]
    /// Keeps the bridge's port from anyone else until `releasePort`.
    var holdPort: () throws -> Void
    var stopCore: () -> Void
    var applySettings: (
        _ resolved: String, _ addresses: [String], _ completion: @escaping (Error?) -> Void
    ) -> Void
    var startCore: (Data) throws -> Void
    var releasePort: () -> Void
    var probe: () throws -> Void
    var settingsTimeout: TimeInterval = 10

    /// Moves the session in `current` to the server in `raw`, and hands back
    /// what is running now.
    func run(
        _ raw: Data, replacing current: PreparedTunnelConfig
    ) -> Result<PreparedTunnelConfig, TunnelSwitchFailure> {
        var intact = !stranded
        do {
            let prepared = try TunnelXrayConfigPreparer.prepare(
                raw, socksPort: current.socksPort, credentials: current.credentials
            )
            // While the old server still carries traffic, so the lookup works
            // whichever way the system routes it.
            let addresses: [String] = try StoppableWait.value(isStopped: isStopped) { done in
                Thread { done(resolve(prepared.serverAddress)) }.start()
            }
            guard let resolved = addresses.first(where: IPLiteral.isIPv4) ?? addresses.first else {
                throw TunnelConfigError.unresolvableServer
            }
            let pinned = try TunnelXrayConfigPreparer.pinningServerAddress(prepared, to: resolved)
            if isStopped() { throw TunnelRuntimeError.cancelled }
            try holdPort()

            intact = false
            stopCore()
            // The new server has to leave the tunnel's routes, or Xray dials it
            // back into the tunnel. The old one's addresses return to the tunnel.
            let refused: Error? = try StoppableWait.value(
                limit: (settingsTimeout, else: TunnelRuntimeError.settingsTimedOut),
                isStopped: isStopped
            ) { applySettings(resolved, addresses, $0) }
            if let refused { throw refused }

            try startCore(pinned.config)
            releasePort()
            try probe()
            return .success(pinned)
        } catch TunnelRuntimeError.cancelled {
            // The stop is what says what becomes of the tunnel.
            return .failure(TunnelSwitchFailure(reason: TunnelRuntimeError.cancelled, intact: false))
        } catch {
            return .failure(TunnelSwitchFailure(reason: error, intact: intact))
        }
    }
}
