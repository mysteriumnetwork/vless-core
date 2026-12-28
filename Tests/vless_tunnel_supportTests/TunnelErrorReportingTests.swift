import XCTest

@testable import vless_tunnel_support

/// The app reads a failed start back with `fetchLastDisconnectError`, which
/// hands it an archived copy of the error the provider reported.
final class TunnelErrorReportingTests: XCTestCase {

    /// Archives and unarchives the way an error crosses into the app.
    private func crossed(_ error: Error) throws -> NSError {
        let data = try NSKeyedArchiver.archivedData(
            withRootObject: TunnelErrorReporting.archivable(error),
            requiringSecureCoding: true
        )
        return try XCTUnwrap(
            NSKeyedUnarchiver.unarchivedObject(ofClass: NSError.self, from: data)
        )
    }

    /// A probe failure's description is the core's reason itself.
    func testEveryProviderErrorArrivesWithItsText() throws {
        let failures: [LocalizedError] = [
            TunnelRuntimeError.workerExited(code: 3), TunnelRuntimeError.workerNeverStarted,
            TunnelRuntimeError.forwarderFailed, TunnelRuntimeError.cancelled,
            TunnelRuntimeError.probeFailed("resolve cloudflare.com through the tunnel: record not found"),
            TunnelConfigError.malformedConfig, TunnelConfigError.noSocksInbound,
            TunnelConfigError.noProxyOutbound, TunnelConfigError.noFreePort,
            TunnelConfigError.unresolvableServer, TunnelConfigError.ipLiteralServerAddressRequired,
            ProxyCredentialError.entropyUnavailable, ProxyCredentialError.unusableValue,
        ]
        for failure in failures {
            XCTAssertEqual(try crossed(failure).localizedDescription, failure.errorDescription)
        }
    }

    /// The core's own errors keep their text, and user info the archiver
    /// cannot encode does not lose the error.
    func testAnNSErrorKeepsItsDomainCodeAndText() throws {
        let core = NSError(
            domain: "go", code: 2,
            userInfo: [NSLocalizedDescriptionKey: "xray is already running", "handle": NSObject()]
        )
        let error = try crossed(core)
        XCTAssertEqual(error.domain, "go")
        XCTAssertEqual(error.code, 2)
        XCTAssertEqual(error.localizedDescription, "xray is already running")
    }
}
