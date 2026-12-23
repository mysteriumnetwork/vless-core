# vless-core

The VLESS tunnel engine for every platform the Mysterium client runs on: a
trimmed [Xray-core][xray] plus the per-platform plumbing that moves packets
into it. One Go module, one Xray-core pin, built three ways.

The Flutter plugin that drives all of it is [vless_dart][plugin]. This
repository deliberately knows nothing about Flutter: a packet tunnel extension
that links Flutter is killed by the iOS memory limit, and on Android a second
Go runtime beside WireGuard's will not link.

## What it produces

| | iOS / macOS | Android | Windows |
| --- | --- | --- | --- |
| **Minimum version** | iOS 15 / macOS 13 | API 26 | 10, amd64 |
| **Artifact** | `XRay.xcframework` + Swift sources | `XRay.aar` | `vless_core.exe` + `wintun.dll` |
| **Consumed as** | SwiftPM package | gomobile AAR, via Gradle | Windows service, fetched by CMake |
| **Runs in** | a packet tunnel extension | the app process | a service of its own |
| **Packet stack** | [hev-socks5-tunnel][hev] | tun2socks (gVisor) | tun2socks (gVisor) over wintun |
| **Tunnel configured by** | `NEPacketTunnelProvider` | `VpnService.Builder` | `winipcfg`, by hand |

Every platform speaks VLESS over **WebSocket + TLS** to the same server, over
an authenticated loopback SOCKS5 inbound that Xray serves. Linux is not a
target: the app builds for it as a CI check and ships nothing there.

Windows is the odd one out in two ways. It runs out of process, as a Windows
service: a Go panic or tun2socks reaching zap's `Fatal` calls `os.Exit`, which
in-process would take the host app down with it, and a tunnel that belongs to
the app's process would go down with the app. And nothing in Windows
configures a tunnel for you, so addressing, routing and DNS are all explicit —
see [The Windows core](#the-windows-core).

## Usage

### Apple

Add the package, then link **`vless-tunnel-support`** to the *extension* target
only — never to the app. Subclass the provider:

```swift
import vless_tunnel_support

class PacketTunnelProvider: VlessPacketTunnelProvider {}
```

Name that class as `NSExtensionPrincipalClass` in the extension's Info.plist,
and give it the `packet-tunnel-provider` Network Extension entitlement (plus
App Sandbox with network client and server on macOS).

### Android and Windows

Neither consumes this repository as source. Both fetch a published release
asset, pinned by tag in [vless_dart][plugin]:

| | pin | fetched by |
| --- | --- | --- |
| Android | `ext.xrayCoreTag` in `android/build.gradle` | Gradle, unpacked into a jar plus jniLibs |
| Windows | `XRAY_CORE_TAG` in `windows/CMakeLists.txt` | CMake, with a SHA-256 per asset |

The Windows assets are hashed because `vless_core.exe` is registered as a
LocalSystem service by an app that runs as administrator, and a release asset
can be replaced under an
existing tag. A missing hash is a hard error rather than a silent fetch, so the
pins cannot be left behind when the tag moves.

## Releases

Two tag namespaces, which is confusing until you know why:

| tag | what it is | who reads it |
| --- | --- | --- |
| `xray-v26.3.27-N` | a build of the core; publishes all four assets | `build.gradle`, `CMakeLists.txt`, and the url inside `Package.swift` |
| `1.4.3` | the SwiftPM package version | the app's Xcode projects |

Pushing an `xray-v*` tag runs [release-core.yml](.github/workflows/release-core.yml),
which builds Apple, Android and Windows and publishes them together — a release
carrying only some would let the platforms drift onto different cores. The
SemVer tag is cut afterwards, once `Package.swift` points at the new core.

So a core change needs both: the `xray-v*` tag to produce the assets, then the
pins bumped and a SemVer tag so Apple picks it up. A change that only moves
`Package.swift` needs the SemVer tag alone. [CHANGELOG.md](CHANGELOG.md) tracks
the SemVer side and names the core each version pins.

## How it works: Apple

What follows is the Apple data plane, which is the most involved of the three
and lives here in full. Android's equivalent is `VpnService.Builder` plus
tun2socks in-process, documented in [vless_dart][plugin]; Windows is
[The Windows core](#the-windows-core) below.

The app hands the extension an Xray JSON config. The provider picks a free
loopback port, mints per-session SOCKS credentials, starts Xray, then starts
hev-socks5-tunnel to move packets between the system tunnel interface and that
SOCKS inbound.

Before it reports the tunnel as connected it resolves one name through the
proxy, with an eight-second limit, as Android and Windows do. Xray dials its
server only when there is something to carry, so without this a server that is
down, or that refuses the credentials, starts exactly like a healthy one: the
system shows Connected and nothing gets through. A failed probe fails the
connect instead. A disconnect during it is not kept waiting.

The probe means what it says only while the config's port-53 routing rule
stays scoped to the SOCKS inbound. Unscoped, the rule also catches Xray's own
lookups, which are then sent from the device directly: the probe passes with no
server behind it, and every lookup the user makes leaves the tunnel.

The extension's memory grows with the number of open connections, and iOS ends
a packet tunnel at 50 MB. On iOS the bridge therefore keeps at most 128
sessions, each with a 4 KB transfer buffer, and ends its oldest session to admit
a new one; the app behind that connection reconnects, and the tunnel stays up.
An iPhone holding 200 connections open stayed at 37.8 MB this way, against
48.5 MB and rising without it. macOS has no such ceiling and keeps a 64 KB buffer, on a
stack large enough for Intel Macs, where the bridge's original stack size
crashed the extension within a minute of browsing. The values and how they were measured are in
`TunnelBridgeConfiguration.Limits`.

IPv4 and IPv6 are both captured so neither leaks around the
tunnel. The exits are IPv4-only: a bounded datagram adapter passes IPv4 to hev
unchanged and discards IPv6 before its TCP/IP stack processes it. Consequently
an IPv6 SYN never receives a synthetic SYN-ACK, allowing applications with
Happy Eyeballs to try IPv4 while IPv6 stays inside the tunnel. This also covers
cached AAAA answers and application DNS outside Xray's resolver. IPv6-only
destinations remain unreachable.

Keep the client's IPv4-only DNS fix (`queryStrategy: UseIPv4`, DNS outbound and
port-53 routing rule). It complements the bridge: DNS avoids IPv6 attempts in
normal browsing, while the packet filter catches cached AAAA answers, DoH and
literal IPv6 destinations. Removing the DNS fix would make dual-stack requests
pay the application's Happy Eyeballs connection-attempt delay unnecessarily.

The transport bypass depends on `TunnelXrayConfigPreparer.pinningServerAddress`
accepting only an IP literal, and on the provider excluding that address in its
own family. A hostname re-resolves and a family that is captured but not
excluded is discarded by the bridge, so pinning, excluded routes and IPv6
filtering must change together; invalid pinned addresses fail startup
explicitly.

The app can move a running tunnel to another server with a `VLESS_SWITCH` app
message: that line, a newline, then the new Xray config. The provider resolves
the new server while the old one still carries traffic, stops Xray, re-applies
the network settings so the new server's addresses leave the tunnel's routes
and the old one's return to it, starts Xray on the session's SOCKS port and
credentials, and runs the connect's probe. The utun and the bridge stay up
throughout, so traffic in between is captured and fails rather than leaving
outside the tunnel. The bridge dials that port with the session's credentials
whether or not Xray is there, so the provider keeps the port bound until the
next Xray has it. A stop does not wait for the lookup or the settings.

The reply is `{"switched":true}` or `{"error":"…"}`. An error with
`"intact":true` came before the old server was stopped, and the tunnel still
carries traffic through it. Without it the tunnel is up and carries nothing,
and the way out is to stop it and start it again: another switch may have to
look its server up through that tunnel. An older provider answers nil, which
the plugin reads as "cannot switch".

The provider resolves with `AF_UNSPEC` and `AI_ADDRCONFIG` and prefers IPv4
whenever the network has it, so ordinary networks behave as described above.
An IPv6-only (NAT64/DNS64) network reports no IPv4, and the resolver returns a
synthesized IPv6 address for the server; that address is pinned and installed
as an IPv6 excluded route, so the transport leaves the device while everything
inside the tunnel keeps the IPv4-only policy. This path has not yet been
validated on a real NAT64 network.

The adapter lives in `Sources/VlessPacketBridge`. It uses the existing pinned
hev binary and Darwin utun framing; no fork or new binary artifact is required.
It owns its socket pair, forwarding thread and a duplicate of the utun fd,
and stops them when hev exits. Forwarding failures set the startup failure flag
and normally stop a running hev worker. Adapter failures use worker exit code
`-1000 - errno`.

The runtime uses the pinned archive's separate init, run and cleanup exports.
Each bridge owns its stop state: a request during initialization is queued;
a successful init publishes readiness and sends at most one quit event. Quit
and descriptor cleanup share a mutex, so a failed or finished session cannot
leave a caller waiting for the next session's event socket. Overlapping hev
runs are rejected, and the provider rechecks cancellation after C registration.

This depends on private exports of the exact Tun2SocksKit 5.15.0 / hev 2.15.0
archive. Keep `HevPinnedABI.h` and the lifecycle sequence in sync when changing
that pin. The simulator archive contains only stubs; its existing fail-fast
behavior is preserved. See the [DNS and lifecycle review](docs/ipv6-dns-lifecycle-review-2026-11-12.md)
for the regressions, historical reproducer and remaining IPv6-only underlay gap.

## Development

```sh
make check        # swift build + swift test + go test
make build-core   # gomobile bind for iOS + macOS, merged and verified
make clean-core   # drop the local build, go back to the published release
swift test        # no Xcode project, no signing
```

`LOCAL_CORE=1` links a locally built core instead of the published release —
required when changing `third_party/xray-mobile`. It is an environment variable
rather than a check for the artifact on disk because SwiftPM caches manifest
evaluation and only re-runs it when the manifest's contents or environment
change; a disk check would be served stale.

To try native changes in the Flutter example, add this local package to the
example's Xcode workspace alongside `Runner.xcodeproj`. Xcode then overrides the
remote `vless-core` dependency with this checkout. Building the unchanged
Flutter workspace alone still uses its published package version. A live VPN
test requires a signed packet-tunnel extension; an unsigned build validates
compilation only. With the modified extension active, an IPv6-only probe should
time out before TCP connects, while a dual-stack probe can select IPv4.

### Device performance check before merge

Initial signed-device CPU, footprint and unplugged whole-phone power
measurements are recorded in the [iPhone profile notes](docs/device-profile-2026-11-12.md).
The bridge maintained the tested 59.2 Mbps rate. These short runs on one device
are initial evidence; they do not establish long-term battery endurance.
A socket-pair throughput benchmark establishes capacity, not battery cost.

Compare the previous direct-utun build and this build on the same physical
iPhone, exit, network and workload. Record idle and sustained traffic at the
same rate (including the measured tunnel peak), in both directions. Use
Instruments to capture the extension's CPU/time profile, wakeups, energy and
physical footprint; repeat equal-duration runs under comparable thermal and
charging conditions. Report the device/iOS versions, builds, traffic rate,
duration and before/after measurements. Confirm cold dual-stack navigation and
IPv6 leak protection in the same session. An unsigned build or simulator does
not satisfy this device check.

The adapter reserves 256 KiB send and receive buffers on each Unix datagram
socket. Darwin defaults hold only two full-size packets; real hev can exhaust
that queue during a TCP burst and stall a transfer. The real-hev regression
therefore checks a complete 512 KiB TCP payload as well as SYN handling.
The queues remain bounded; this is not a guarantee against arbitrary overload.

The feature set is `third_party/xray-mobile/distro.go` — editing that file is
how a protocol or transport gets added, and it is deliberately a visible,
reviewable change.

### The Windows core

`third_party/xray-mobile/cmd/vless_core` is the same Xray and tun2socks as a
process of its own. Windows hands a tunnel nothing, so the core also creates
the adapter, assigns addresses and routes, and installs a DNS policy (NRPT)
rule that sends every lookup on the machine into the tunnel.

The plugin registers it as a demand-start LocalSystem service,
`MysteriumVPNVless`, and attaches over `\\.\pipe\MysteriumVPNVless`, which only
SYSTEM and elevated administrators can open. The tunnel belongs to the service,
not to the app: the app crashing, being ended from Task Manager or logging off
leaves it up, as WireGuard's tunnel service does, and an app started again
attaches and is greeted with the current status. Any number of clients can be
attached: status events and the loss of the tunnel go to all of them, and what
answers a request, an error included, only to the client that sent it. With no
tunnel and nobody attached for 30 seconds, the service stops itself. Run by
hand instead, the core speaks the same protocol over stdin and stdout and takes
the tunnel down when stdin closes. It refuses to start one while the service is
running, since the two would share the adapter and the DNS policy.

That rule is the one thing here that does harm when it outlives the process:
left behind, nothing on the machine resolves. So:

- It is installed last, once the tunnel is known to carry traffic, and
  removed first on every way down.
- It is a volatile registry key, gone at the next restart whoever is or is
  not there to remove it. This is a backstop and not the mechanism: a
  shutdown with Fast Startup hibernates the kernel rather than ending it, and
  the key can be expected to come back with it.
- A service stop and a shutdown take the tunnel down, and interrupt a start
  that is still in flight. The service asks for the preshutdown notice, for
  which Windows waits 10 seconds by default. Run by hand, a closed stdin and a
  console close do the same.
- The core clears a leftover rule when it starts, and the plugin when the app
  starts and when the service goes away under it. A core run by hand and the
  plugin do it only once the service is stopped, so neither removes a live
  tunnel's rule.

A killed core runs none of this. The plugin sets the service to restart after
a crash, and the restarted core clears the rule on its way up.

After a connect the core keeps the exit's host route on whatever the default
route is now, so a change of network does not strand the tunnel, and reports
the tunnel as lost if its adapter goes away. On a PC with IPv6 switched off
(`DisabledComponents`) the adapter gets no IPv6, and the tunnel goes without
it only while nothing else on the machine has IPv6 either: otherwise the
connect fails naming an interface that has some, and IPv6 that turns up
elsewhere later is reported as the tunnel lost. Such a tunnel is not brought
up where the core cannot register to be told of that.

`cmd=switch` moves a running tunnel to another server without taking it down.
The adapter, its routes and the DNS rule stay, and so does the watch on them,
IPv6 outside a tunnel without it included; Xray is restarted with the new
server, the exit's host route is moved to it, and the core answers
`event=switched` once the same probes a connect runs have passed. While Xray is
down, apps' connections fail inside the tunnel instead of leaving by the
machine's own address. Its SOCKS port is then free for anything on the machine
to take, so the bridge is cut off from it first, which ends the connections it
carried, and is then pointed at the port and the credentials of the next Xray.
The byte counters go on from where they were. No status is reported either side
of it.

A failed switch is an `event=error` to the client that asked, and does not take
the tunnel down. With `intact=true` it failed before the old server was
stopped, and the tunnel still carries traffic through it. Without it the tunnel
carries nothing, and the way out is a `cmd=stop` and then a `cmd=start`.
Another switch is not: the DNS rule sends the lookup for its server into the
tunnel that carries nothing.

`internal/control` is the protocol, the ordering of starts and stops, and the
clients coming and going, and is tested on every platform. The files ending `_windows.go` are tested by the
`windows` CI job against a real registry and route table. Nothing in CI brings
a tunnel up: that needs the wintun driver and an exit.

### Publishing a new core

The artifact is ~59 MB and rebuilt on every Xray bump, so it is not committed.

1. Commit the change to `third_party/xray-mobile` or to the build script.
2. Tag **that commit** `xray-v<version>` and push the tag. The *Release Xray
   core* workflow builds and publishes it.
3. Copy the `url` and `checksum` from the job summary into the `binaryTarget`
   in `Package.swift`, and commit that.

The workflow builds the tagged tree, not your working copy — tagging a commit
that predates the change republishes the old core, and the run still goes green.

`build_xray_apple.sh` guards the two defects that are otherwise invisible until
a device rejects the build: it checks every slice's deployment target against
`IOS_VERSION`/`MACOS_VERSION`, and it checks the xcframework is library-form.
A `-framework` xcframework gets embedded into the app bundle by Xcode even
though it wraps a static archive, and the iOS install then fails to codesign it.

## Licensing

MIT; see [LICENSE](LICENSE). Third-party components and their terms are in
[NOTICE](NOTICE).

[xray]: https://github.com/XTLS/Xray-core
[hev]: https://github.com/heiher/hev-socks5-tunnel
[plugin]: https://github.com/mysteriumnetwork/vless_dart
