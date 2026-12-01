# Jusur — Architecture (clean edition)

## Independence statement

Jusur is a single self-contained Windows product. Everything it does, it
does with its own compiled code and Windows APIs:

- **One executable** — `Jusur.exe` (.NET Framework 4.8, WinForms, all UI
  in code) hosts the tray/dashboard UI, the SOCKS5/HTTP proxy engine,
  the network monitor, the guard, the firewall lock, packaged-app
  activation, the DLL injector, hook deployment, the event store and
  the HTML/CSV report generators, the first-run wizard, and settings.
- **One hook DLL in two bitnesses** — `JusurHook64.dll` /
  `JusurHook32.dll`, compiled from the project's own C source
  (`src/native/hook/JusurHook.c`) with a pinned, hash-verified Zig
  toolchain that the build downloads and verifies.
- **No third-party runtime components.** No external proxy, no external
  redirector, no browser or browser extension, no scripting layer in
  the product. The only PowerShell in the repo is the build script,
  which runs at build time on the build machine and ships nothing.

## Mission and the fail-closed doctrine

WhatsApp Desktop (`5319275A.WhatsAppDesktop`) and WhatsApp Beta
(`5319275A.51895FA4EA97F`) must send traffic **only** out of the Wi-Fi
NIC (Syrian egress), bypassing any system VPN. Every failure mode is
designed to cut, never to leak:

- The hook answers DNS locally with fake addresses and turns every
  connect into a SOCKS5 domain CONNECT through the engine; any proxy or
  handshake failure returns `WSAECONNREFUSED`. There is no code path —
  in the DLL or in the engine — that falls back to a direct connection.
- The engine binds every outgoing socket to the current Wi-Fi IPv4 and
  refuses private/link-local destinations by default.
- The guard cuts an app the moment a direct established connection is
  observed in its process tree, cuts an app that shows no proxied
  connection after the grace period (default 120 s, configurable), and
  locks both apps if the engine dies.
- The firewall lock blocks the packages' programs from every remote
  range except the proxy addresses themselves.

## Components

### Proxy engine (`ProxyEngine.cs`, `DnsResolver.cs`)

- Listeners: SOCKS5 on 1080 and HTTP CONNECT on 808, bound to
  `127.0.0.1` plus the hotspot/ICS address (`192.168.137.1`) when the
  machine actually has it assigned; refreshed when that changes.
- Username/password auth on both protocols; the password is stored
  DPAPI-LocalMachine-protected in the config. Per-source auth-failure
  throttling (5 failures → 60 s ban).
- Outgoing sockets are explicitly bound to the Wi-Fi IPv4 before
  connecting. DNS names are resolved by the engine's own resolver over
  the Wi-Fi path (UDP with TCP retry on truncation, response codes
  surfaced into the connection log).
- Handshake deadline 15 s, relay idle timeout 300 s, at most 256
  concurrent connections. All receives run through a Poll-based
  deadline helper (`ReceiveWait`), so a spurious `WouldBlock` from any
  runtime's timeout machinery can never kill a healthy connection.
- Connection log: JSONL with rotation (5 MB × 3). A status JSON with
  today's counters (connections, bytes) is written for the UI.

### Redirector (`JusurHook.c`, `HookManager.cs`, `Injector.cs`)

- Deployed to `%ProgramData%\Jusur\hook\` (ACL: SYSTEM/Administrators
  full, Users read+execute) together with `hook.cfg` (proxy host/port/
  user + DPAPI-protected password). The C# writer and the DLL parser
  are kept in lock-step and are verified against each other by the
  selftest.
- Injection: `Jusur.exe` sweeps the launched app's whole process tree
  (root + descendants by parentage — including WebView2 children that
  live outside the package path), injecting the bitness-matching DLL
  via `OpenProcess`/`VirtualAllocEx`/`WriteProcessMemory`/
  `CreateRemoteThread`. A per-process marker (`Local\JusurHook-<pid>`)
  dedupes injections. The DLL's own `CreateProcess` hooks inject
  children born between sweeps.
- Inside the process, the DLL hooks Winsock connect/send/recv paths and
  `getaddrinfo`: external names get fake IPv4 answers from
  198.18.0.0/15; `connect()` maps a fake address back to its name and
  issues the SOCKS5 CONNECT. UDP is refused (`WSAENETUNREACH`), IPv6 is
  refused (`WSAEAFNOSUPPORT`) — both deliberately, both fail-closed.

### Activation and process tree (`Activation.cs`, `ProcessTree.cs`, `Packages.cs`)

- Apps are launched through `IApplicationActivationManager`
  (`ActivateApplication` with the AppUserModelId read from the package
  manifest) — no shell, no scripts, no external launcher.
- Package facts (family name, install location, entry points) come
  from the AppModel registry and `AppxManifest.xml`.
- The root process (`WhatsApp.Root.exe` / `WhatsApp.exe` under the
  install location) is discovered by path and the tree is tracked by
  Toolhelp parentage snapshots.

### Guard (`AppManager.cs`)

- Continuous tree watch. Presence is classified honestly: a real
  top-level window means "open"; process-only presence is reported as
  background/remnant, and «مفتوح خارج جسور» is claimed only for a real
  window Jusur did not launch.
- Leak detection via `GetExtendedTcpTable`: any tree process with an
  established direct (non-proxy) connection is a leak → the app is cut,
  an event is written, and a toast is shown.
- The launch pipeline drives the 5-step status shown in the UI
  (network → engine → tunnel → firewall → redirector), each step with
  its own live state.

### Firewall lock (`FirewallLock.cs`)

- `INetFwPolicy2` COM. For each package, one outbound block rule for
  the programs under its install location whose remote ranges are the
  **exact complement** of the allowed proxy addresses (loopback +
  hotspot when present) — the complement math is unit-tested by the
  selftest. Rules are named `Jusur-Lock-*` and rebuilt when the hotspot
  address changes. A separate `Jusur-Proxy-Inbound-Block` rule blocks
  inbound access to the proxy ports from other machines.
- `Jusur.exe --remove-locks` removes all of it (used by the
  uninstaller).

### Network monitor and tunnel check (`NetworkMonitor.cs`, `TunnelChecker.cs`)

- Wi-Fi IPv4 change → rebind the engine's outgoing side, rebuild the
  locks, relaunch running apps, re-verify the tunnel. VPN adapter
  changes are display-only.
- The tunnel check fetches `https://ipinfo.io/json` **through the
  engine**, compares the country with the expected one (default `SY`),
  and the UI shows the result plus the live age of the last check
  (interval configurable 30–3600 s, default 300). A failed check is
  shown as failed — never painted green.

### Events and reports (`EventStore.cs`, `Reports.cs`)

- JSONL event store with Arabic templates, a today summary (leaks,
  protection cuts, network changes, longest run), CSV export, and a
  self-contained HTML report generated by the app itself.
- Event rows in the UI wrap — long entries are never clipped.

### Configuration (`Config.cs`, `CoreIO.cs`)

- `%ProgramData%\Jusur\config.json`, schema-versioned, written
  atomically (temp file + replace). A config without the current
  schema marker is set aside untouched (`config.legacy-*.json`) and a
  fresh one is created — no settings are migrated from any previous
  generation; the first-run wizard recreates what matters.
- All file writes in the product are atomic; all logs rotate.

## Verification built into the product

`Jusur.exe --selftest` runs without any Windows-only API: JSON
round-trips, config round-trip + legacy set-aside, hook.cfg
writer/parser agreement (against a mirror of the DLL's own parser),
firewall complement math, DNS packet build/parse (including NXDOMAIN
and ID-mismatch rejection) plus a live loopback DNS exchange, the
event store and its Arabic rendering, and a full in-process engine
test — SOCKS5 and HTTP CONNECT echo through the real engine on
loopback, and proof that a private target is refused when policy says
so. The build script refuses to package unless the selftest passes.
