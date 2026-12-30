# Changelog

Versions here are the SwiftPM package's, which is what Apple consumers resolve.
Each one names the `xray-v*` core release it pins; Android and Windows track
that tag directly rather than this version. See **Releases** in the README for
why there are two namespaces.

## Unreleased

* Windows: split tunneling. The new command `start-split` takes the programs that
  go around the tunnel (`excluded`) or the only ones in it (`included`), one path
  per line. An older core does not know it, so it refuses to connect instead of
  leaving the programs out without a word. It needs Windows 11 24H2 or Windows
  Server 2025, where it works without a driver; on an older Windows such a start
  fails and says so. With `included` it also fails on a machine whose group
  policies have a table of rules for names.
* Windows: names are found again right after a disconnect. Lookups that the
  tunnel's resolver had not answered by then took 12 seconds to fail, so it now
  gets a moment for them, which makes a disconnect 0.3 seconds longer. And now
  and then Windows missed that the DNS policy was gone and kept asking that
  resolver. It is now told about each change.

## 1.4.4 — 2026-12-28

Core `xray-v26.3.27-10` on Apple, `-12` on Windows, `-11` on Android.

* Windows: Xray's SOCKS inbound gets a loopback port that UDP can bind as well
  as TCP. The port was checked for TCP alone, and Windows can reserve a port
  for UDP alone (Hyper-V, WinNAT, WSL and Docker reserve ranges per protocol),
  so a connect could fail with "listen udp 127.0.0.1:…: bind: An attempt was
  made to access a socket in a way forbidden by its access permissions".
* Windows: a PC with IPv6 switched off through `DisabledComponents` connects.
  Its tunnel adapter gets no IPv6 interface, so assigning the tunnel's IPv6
  address failed every connect with "set addresses: Element not found". IPv6
  is now left out of the tunnel only when nothing else on the machine has it
  either, so none can go around the tunnel; otherwise the connect fails and
  names the interface that has IPv6. A tunnel up without IPv6 is reported lost
  if IPv6 turns up elsewhere later, from a dock or a tethered phone say, and
  the connect fails if Windows will not report such changes.
* iOS and macOS: the error a failed start or a lost tunnel ends with reaches
  the app as text. The app reads it back with `fetchLastDisconnectError`,
  which hands over an archived copy, and the provider's errors were Swift
  enums: they arrived as "TunnelRuntimeError error 1", a probe failure's
  reason gone.
* Windows: a new adapter's IP interfaces get up to five seconds to appear. Its
  IPv6 is not waited for where `DisabledComponents` has it off, and a stop
  during the wait ends it. Configuration errors name the address family.

## 1.4.3 — 2026-12-01

Core `xray-v26.3.27-10` on Apple, `-11` on Android and Windows.

* macOS: the bridge runs on a stack large enough for Intel Macs, where the
  original size crashed the extension within a minute of browsing.
* Windows: the adapter's routes are written before its address. Assigning the
  address first let Windows create its own routes, which the core then flushed.
* Windows: a readiness check now goes through the tunnel adapter, the way the
  system's own traffic does. The existing probe resolves inside Xray and could
  not see the adapter or the bridge behind it, so a tunnel carrying nothing
  still reported connected.

## 1.4.2 — 2026-11-26

* iOS: the bridge keeps at most 128 sessions with a 4 KB transfer buffer each,
  and ends its oldest to admit a new one. iOS ends a packet tunnel at 50 MB; an
  iPhone holding 200 connections stayed at 37.8 MB this way against 48.5 MB and
  rising. macOS has no such ceiling and keeps a 64 KB buffer.

## 1.4.1 — 2026-11-25

Core `xray-v26.3.27-10`.

* iOS and macOS resolve one name through the proxy before reporting connected,
  with an eight-second limit, as Android and Windows already did. Xray dials
  its server only when there is something to carry, so a server that is down or
  refuses the credentials used to start exactly like a healthy one.
* Windows: the DNS policy rule is volatile, so a killed core cannot leave the
  machine pointed at a resolver inside a tunnel that is gone.

## 1.4.0 — 2026-11-24

Core `xray-v26.3.27-9`. First release with Windows support.

* Windows: the core ships as `vless_core.exe`, driven over a line protocol on
  stdin/stdout, with a wintun adapter, explicit addressing and routing, and an
  NRPT rule for DNS. Windows has no `VpnService.Builder` or
  `NEPacketTunnelProvider`, so all of that is done by hand.
* Android and Windows drop IPv6 at the tun device, before gVisor's TCP/IP stack
  can answer it. The stack completes the handshake before the proxy learns the
  destination is unreachable, so a refused IPv6 connection reached the client
  as "connected, then closed" — which Happy Eyeballs does not recover from.
* Windows: tunnel routes are added one at a time. `winipcfg.SetRoutes` flushes
  first and reports the last delete failure even though it carried on, and a
  fresh adapter's auto-created routes routinely vanish between being enumerated
  and deleted, so it gave up before adding anything.

## 1.3.1 — 2026-11-24

Core `xray-v26.3.27-8`.

## 1.3.0 — 2026-11-17

Core `xray-v26.3.27-6`. First release with Android support.

* Android: the core ships as `XRay.aar`, bound with gomobile, with tun2socks
  in-process and `VpnService.protect` wired through Xray's dialer controller.
* Android: CA roots are read from the updatable Conscrypt APEX. Go's
  `crypto/x509` only ever reads `/system/etc/security/cacerts`, which freezes
  when the system image ships, so roots added since were missing and every dial
  failed verification while Chrome accepted the same server.
* A readiness probe gates `connected`: an established tunnel is not a working
  one.

## 1.2.0 — 2026-11-12

* A packet bridge sits between the system tunnel interface and hev, passing
  IPv4 through unchanged and discarding IPv6 before hev's TCP/IP stack sees it.
  Both families are captured so neither leaks around the tunnel.
* An explicit hev lifecycle runtime over the pinned archive's init, run and
  cleanup exports, so a failed or finished session cannot leave a caller
  waiting on the next one's event socket.
* A DNS guard, and handling for an IPv6-only (NAT64) underlay.

## 1.1.0 — 2026-11-11

* Fixed tunnel routing loops and lifecycle races.

## 1.0.0 — 2026-11-11

First release of the standalone Apple VLESS tunnel package: a trimmed Xray-core
and hev-socks5-tunnel behind `VlessPacketTunnelProvider`, deliberately free of
Flutter so a packet tunnel extension can link it without being killed by the
iOS memory limit.
