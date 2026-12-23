# Changelog

Versions here are the SwiftPM package's, which is what Apple consumers resolve.
Each one names the `xray-v*` core release it pins; Android and Windows track
that tag directly rather than this version. See **Releases** in the README for
why there are two namespaces.

## Unreleased

The Windows core changes, and the Android one gains two calls. The Apple
provider gains the switch in Swift, on the same `-10` core.

* Apple: a `VLESS_SWITCH` app message moves the running tunnel to another
  server without taking it down. The provider restarts Xray on the session's
  SOCKS port and credentials behind the same utun and bridge, re-applies the
  network settings so the new server leaves the tunnel's routes, and answers
  `{"switched":true}` once the connect's probe passes. The port is kept from
  anyone else meanwhile, and a stop does not wait for the lookup or the
  settings. A failure is `{"error":…}`, with `"intact":true` when the old server
  still carries the tunnel; without it the tunnel is up, carries nothing, and
  has to be stopped and started.

* Windows: the core runs as a Windows service, `MysteriumVPNVless`, and the
  plugin attaches to it over a named pipe instead of driving a child process
  over stdin and stdout. The tunnel now outlives the app, as WireGuard's does:
  a crash, Task Manager or a logoff no longer takes it down, and a restarted
  app is greeted with the current status. A service stop or a shutdown still
  takes it down, and a service with no tunnel and no client for 30 seconds
  stops itself. Started by hand, the core keeps the stdin/stdout mode, but
  leaves the adapter and the DNS policy alone while the service is running.
* Windows: with several clients attached, status events and the loss of the
  tunnel go to all of them, and what answers a request only to its sender. One
  that stops reading holds up neither the others nor a disconnect.
* Windows: a machine shutdown takes the tunnel down in the preshutdown phase,
  which waits for the service. Why the core could not start as a service is in
  the Application event log, under `MysteriumVPNVless`.
* The greeting, `event=ready`, now carries the current `status`.
* Windows: `cmd=switch` moves a running tunnel to another server without
  taking it down, for a location change that lands on another gateway. Xray is
  restarted with the new server behind the same adapter, routes and DNS rule,
  and the exit's host route moves with it. The byte counters go on across it.
  The answer is `event=switched` once the new server passes the connect's
  probes, or an `event=error`, with `intact=true` when the old server still
  carries the tunnel; without it the tunnel is up, carries nothing, and has to
  be stopped and started.
* Android and Windows: `PauseTun2Socks` and `ResumeTun2Socks` cut the bridge off
  from the SOCKS port while Xray is replaced, and point it at the next one's.
  Left alone, the bridge hands the session's credentials and traffic to
  whatever takes the port in between. The Windows core does this for a switch.
* Windows: Xray's SOCKS inbound gets a loopback port that UDP can bind as well
  as TCP. The port was checked for TCP alone, and Windows can reserve a port
  for UDP alone (Hyper-V, WinNAT, WSL and Docker reserve ranges per protocol),
  so a connect could fail with "listen udp 127.0.0.1:…: bind: An attempt was
  made to access a socket in a way forbidden by its access permissions". A
  switch looks for its port before the old server is stopped.
* Windows: a PC with IPv6 switched off through `DisabledComponents` connects.
  Its tunnel adapter gets no IPv6 interface, so assigning the tunnel's IPv6
  address failed every connect with "set addresses: Element not found". IPv6
  is now left out of the tunnel only when nothing else on the machine has it
  either, so none can go around the tunnel; otherwise the connect fails and
  names the interface that has IPv6. A tunnel up without IPv6 is reported lost
  if IPv6 turns up elsewhere later, from a dock or a tethered phone say, and
  the connect fails if Windows will not report such changes. A switch to
  another server keeps that watch.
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
