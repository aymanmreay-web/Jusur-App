# Jusur Clean v2 — Build Progress

## NEXT STAGE (registered 2026-12-02, NOT built) — 1.0.6 «متصفح كروم المحمي»
Owner staging order (2026-12-02 03:15): «لازم مراحل العمل» — stages
ship separately, each verified by him before the next begins.
1.0.3 (interface) shipped alone; the 1.0.4 startup-survival round
intervened because 1.0.3 would not start on his machine, and the
1.0.5 hotfix round intervened because 1.0.4 crashed at launch on
his machine (see both entries below), so this Chrome stage was
re-registered from 1.0.4 → 1.0.5 → 1.0.6 and begins only after the
owner verifies 1.0.5 on his machine and approves it. The spec is
recorded here so nothing agreed is lost; none of it is built yet.
- Feature: launch one of the user's EXISTING Chrome profiles
  through Jusur. «محمي من الـVPN» (owner-confirmed meaning): the
  browser exits DIRECTLY through Jusur (Syrian route), shielded
  from Urban VPN. Jusur's own hook does the forcing — no
  extensions, no external tools, no proxy flags (Chrome cannot do
  SOCKS auth; the hook carries the engine's credentials itself).
- Profile enumeration: parse %LocalAppData%\Google\Chrome\User
  Data\Local State JSON → profile.info_cache (key = profile
  directory: Default, Profile 1, Profile 4, …; value name =
  display name). chrome.exe located via registry App Paths plus
  the standard per-user/per-machine paths. Missing Chrome or no
  profiles → the card shows an honest empty state («كروم غير
  موجود على هذا الجهاز»).
- Dashboard card «متصفح كروم المحمي» (same construction discipline
  as 1.0.3 — grids, AutoSize, no absolute positioning, no
  ListView/NumericUpDown): a ComboBox listing the found profiles
  by display name (directory shown as subtext/detail), تشغيل /
  إيقاف buttons, a state line (stopped / running + hooked-process
  count for that Chrome tree), and the honest subtext: «يخرج عبر
  جسور مباشرة — إن توقف المحرك يتعطل المتصفح ولا يتسرب عبر VPN».
- Persistence: the chosen profile directory is stored in
  JusurConfig (roundtrip-covered) and pre-selected on start.
- Launch: start chrome.exe SUSPENDED with
  --profile-directory="<dir>" (default user-data dir), inject the
  hook DLL (64-bit; the 32-bit DLL exists if ever needed) using
  the SAME injector the WhatsApp path uses, then resume. Children
  inherit via the hook's CreateProcess interception. The root PID
  is tracked in AppManager alongside the WhatsApp tracking. If
  that profile is already running OUTSIDE Jusur (chrome.exe alive
  with the same profile and NO hook marker Local\JusurHook-<pid>),
  do not launch a twin — the card reports honestly («يعمل خارج
  جسور — أغلقه أولاً لتشغيله محمياً»).
- Stop: graceful — CloseMainWindow on the root process, escalate
  to tree-kill only after a timeout; clear the tracked state.
- Scope guards: Chrome is NOT added to the firewall lock set and
  is NOT treated as a guard violation when absent/stopped; the
  guard's leak logic stays WhatsApp-only. Engine death fails the
  hooked Chrome closed inherently (its connects fail) — no extra
  code beyond not adding fallbacks.
- Selftest: Local State parsing (synthetic JSON: Default +
  Profile 1 + Profile 4 → names/dirs; malformed JSON → empty, no
  throw), chosen-profile config roundtrip, launch-argument
  construction. Suite stays fully green; compile clean at
  langversion 7.2 AND 5. Ship as 1.0.6 via the update channel
  with unauthenticated verification, as its own stage.

## 1.0.5 2026-12-02 — hotfix: Framework-missing API killed every launch
Owner's 1.0.4 crash.log (the 1.0.4 crash guard working as designed)
showed every launch dying deterministically at
Packages.CandidateTier → RankCandidates → SelectVerified →
Packages.Find → AppManager.RefreshPackages → AppManager.Start:
MissingMethodException — 'System.String[] System.String.Split(Char,
System.StringSplitOptions)'. That overload exists in mono's
mscorlib (so mcs compiled it and the mono selftest passed) but NOT
in .NET Framework 4.8: mcs bound `Split('_')` to mono's exact
Split(char) instead of Framework's Split(params char[]). Same
invisible death almost certainly killed 1.0.3 too (pre-crash-log).
- Fix: every char-literal Split in src/ rewritten to the explicit
  Framework form Split(new char[] { … }) — 11 sites: Packages.cs
  ×5, DnsResolver.cs, ProxyEngine.cs, HookManager.cs,
  TunnelChecker.cs, Updater.cs, SelfTest.cs.
- Whole-tree audit for the class: .Contains('/.StartsWith('/
  .EndsWith(' (char overloads), Array.Empty, String.Create,
  Convert.ToHexString, Enum.Parse<, Path.GetRelativePath,
  HashCode., 3-arg File.Move, string.Join over non-string
  enumerables — all zero hits in forbidden form (every File.Move
  is 2-arg; every string.Join takes a string[] via ToArray()).
- Durable gate: the official
  Microsoft.NETFramework.ReferenceAssemblies.net48 package is
  cached in tools/net48-refasm; the full source now also compiles
  with mcs -nostdlib against ONLY those reference assemblies at
  langversion 5 AND 7.2 (clean). Probe-verified: the gate rejects
  both Split(char, StringSplitOptions) and Split(char) — any API
  the Framework lacks now fails the build in the sandbox.
- Selftest guard: new source.fx48-scan case scans src/*.cs for
  the forbidden patterns (built by concatenation so the scanner
  does not match itself); skips when no src tree sits beside the
  exe. Suite: 100 passed / 0 failed under mono in shipped layout.
- Ship: mcs langversion 5 (build-setup's csc dialect) + win32icon;
  app.manifest (1.0.5.0, requireAdministrator) embedded by the PE
  resource rebuild — all 9 pre-existing leaves byte-identical,
  manifest leaf == src/app.manifest. update/ regenerated
  (Jusur.exe SHA-256 in manifest.json), hook DLL payloads
  unchanged (e27850f7… / b04f0cb1…). Recovery file
  dist-recovery/Jusur-1.0.5.exe decoded from the shipped payload
  (his 1.0.4 crashes before its updater can run, so the channel
  alone cannot reach him).

## 1.0.4 2026-12-02 — startup survival: no more silent death after update
Owner report on 1.0.3: UAC consent given, then NOTHING starts —
and repeated Defender «security scan required» toasts. Audit of
the startup path found four defects:
- (A) Program.cs took the single-instance mutex with
  `new Mutex(true, "Global\Jusur.App", out created)` and never
  waited on it. When the update-relaunched 1.0.3 instance was
  killed during Defender's first-scan, the mutex was left
  ABANDONED; the owner's next launch threw
  AbandonedMutexException before any window or log line existed —
  death with zero trace.
- (B) No crash handlers and no startup trace anywhere in the
  product: any early exception was indistinguishable from "the
  app did nothing".
- (C) The handoff to a prior instance was blind: a windowless,
  hung prior instance made every later launch a no-op.
- (D) Updater.ApplyUpdate left an alive-but-unconfirmed child
  running at its 45 s supervision deadline — manufacturing
  exactly the hung prior instance of (C).
Fixes (new src/StartupGuard.cs): StartupLog (a permanent startup
trace in the data dir), CrashGuard (process-wide exception
recording), PriorInstanceProbe (a live prior instance is probed;
a windowless/hung one is dealt with instead of blindly handed
to), and Program.EnsureSingleInstance now WaitOne's the mutex
and takes over an abandoned one. ApplyUpdate kills an
unconfirmed child AT the deadline and rolls back to the .bak
generation. Main's startup body is wrapped so failures land in
the trace.
- Defender self-exclusion (owner order 2026-12-02 03:26:
  «اجعله يستثني نفسه»): every update is a brand-new UNSIGNED
  binary («Publisher: Unknown» is simply "no Authenticode
  certificate" — the permanent cure is a paid code-signing cert,
  a later owner decision), so Defender first-scans each one and
  raises the toasts. At first start, on a background thread that
  never blocks startup, the app reads the current exclusions via
  the OS's own powershell.exe (Get-MpPreference) and adds ONLY
  the missing paths (install dir + %ProgramData%\Jusur) via
  Add-MpPreference; the outcome is logged as a
  `defender_exclusion` event. (Runtime self-exclusion only — the
  installer carries no Defender [Run] entry.)
- Version 1.0.4 agrees everywhere it must: JusurVersion.Current,
  app.manifest (1.0.4.0), Jusur.iss (MyAppVersion +
  OutputBaseFilename), build-setup.ps1 setup name,
  update/manifest.json.
- Selftest: 99 passed, 0 failed (was 91): +8 defender.* cases
  (add-args flags, both paths, quote escaping, parse of
  Get-MpPreference output, target normalization, missing-diff,
  missing-none, query-args). Compile clean at langversion 7.2
  AND 5. Hook DLLs unchanged (SHA-256 identical to 1.0.3:
  64 = e27850f7…, 32 = b04f0cb1…). Jusur.exe SHA-256 24fff622…
  (update/manifest.json). The shipped exe is the langversion-5
  build with src/app.manifest (1.0.4.0, requireAdministrator)
  embedded by the PE resource rebuild — mcs drops -win32manifest;
  all 9 pre-existing resource leaves verified byte-identical and
  the suite re-run green (99/0) AFTER the embed.
- Delivery note: the owner's installed 1.0.3 cannot start, so it
  cannot self-update — 1.0.4 reaches him as a plain recovery
  binary (dist-recovery/Jusur-1.0.4.exe, SHA-256 identical to the
  channel payload) to copy over the installed Jusur.exe by hand.
  From 1.0.4 onward the channel works normally again.
- Honest limit: mono cannot prove the Windows behaviors (mutex
  takeover, MpPreference cmdlets, Defender's reaction). The
  owner's relaunch on his PC is the verdict.

## 1.0.3 2026-12-02 — dialog/interface repair, measured from the owner's screenshots
The owner supplied ground-truth screenshots of 1.0.2 on his real
Windows (1920×1080, scaled display) with measured defects A–G and
ordered work from measurements («اعتمد على القياسات و الفهم»). Each
defect traced to its code cause:
- A (header buttons overflow the LEFT edge even maximized; button
  text vertically sheared, buttons ≈28px): MainForm.BuildHeader put
  the buttons in an AutoSize FlowLayoutPanel (WrapContents=false)
  inside an AutoSize table column beside an AutoSize brand column.
  TableLayoutPanel never shrinks AutoSize columns, so when the two
  preferred widths summed past the window the layout spilled left
  under RTL mirroring. HeaderButton metrics (MinimumSize height 38,
  vertical Padding 4) also undercut Tajawal/Cairo glyph extents.
  Fix: the buttons column is Percent and the panel is Dock=Fill with
  WrapContents=true (wraps to a second row; the brand can never be
  ridden over); button MinimumSize height 46, vertical Padding 9.
- B (instant-state panel shows ONE row; the other seven spill over
  the summary section as ghost text): BuildInstantState wrapped its
  (honest) AutoSize-row grid in a GroupBox placed in an AutoSize row
  of the root table. On .NET Framework a GroupBox with
  AutoSize=false reports its DEFAULT size (200×100) as its preferred
  size, so the row allotted ~100px to eight rows of content; the
  grid overflowed its box and painted across the next section. This
  CONTRADICTS the 1.0.1 "by construction" assumption: the inner
  grids were fine — the measuring container was the lie, and mono's
  GroupBox measures children honestly, which is why every sandbox
  probe passed while the owner's screen failed. Fix: GroupBox and
  Panel wrappers are eliminated from every measured path in
  MainForm; each section is a pure TableLayoutPanel card (title row
  + content, white on a light-gray form), frames drawn by
  CellBorderStyle on the inner grids (pipeline cells, summary
  tiles), never by Panels.
- C (summary tiles clip the "0" glyphs at the bottom; labels cut):
  the same upstream cause as B — tile Panel wrappers (default-size
  preferred height) inside a GroupBox measured at ~100px total.
  Fix: tiles are bare two-row tables inside a CellBorderStyle grid.
- D (events grid column header slightly clipped at the top): the
  grid's table filled the events GroupBox edge-to-edge, so the
  header row rode under the box's title chrome. Fix: the section
  title is its own row now, and the grid table carries 4px of top
  padding.
- E (wizard steps show only the name column; horizontal scrollbar):
  WizardForm's ListView with fixed columns (64/200/316 design px,
  multiplied by a DpiScale() hack) — 580 design px of columns
  exceeded the list's width at his scaling and pushed detail/status
  out. Fix: the ListView and DpiScale() are deleted; the steps are
  a TableLayoutPanel grid (status glyph / AutoSize name column /
  wrapping detail label), rows grow with wrapped text.
- F (wizard intro clipped mid-sentence at the left edge): the intro
  Label had AutoSize=true with NO MaximumSize — an uncapped AutoSize
  label measures single-line and never wraps. Fix: MaximumSize
  (620, 0) caps on the intro and the password label.
- G (password TextBox extends past the dialog's left edge; the
  ~640px dialog smaller than its content): FixedDialog 640×520
  whose root Percent row hosted the oversized ListView; the
  horizontal overflow dragged the following rows out with it under
  RTL. Fix: the content fits by construction (grid), the dialog is
  660×560 (ClientSize = MinimumSize), and the password field has a
  MinimumSize width inside the same grid discipline.
- SettingsForm rebuilt: the 4 NumericUpDown are deleted (WinForms
  RTL mirroring tears their spinners apart on real Windows — the
  owner's 02:56 screenshot). Numeric settings are Latin-digit
  TextBoxes (LTR content) validated by the new pure helper
  IntField.Check (Config.cs; ranges taken from JusurConfig.Validate:
  ports 1–65535, tunnel interval 30–3600, guard grace 10–3600);
  every problem lands in an inline feedback label (red; success is
  green and the dialog closes itself) — no message boxes anywhere
  in the dialog. CheckBoxes: one per AutoSize row, AutoSize=true,
  full text on the box itself, MaximumSize wrap cap, generous
  padding. Root table AutoScroll=true; label column Absolute 245
  (a real minimum width); fields MinimumSize width 170; form
  MinimumSize 560×520.
- MainForm MinimumSize unchanged (1000×680 design units, scaled by
  the OS): the events row remains the root's Percent shock absorber,
  so at minimum size the grid yields space instead of rows colliding.
- NEW `--screenshot <folder>` mode (Program.cs dispatch before the
  admin gate; ScreenshotHarness.cs): builds the dashboard (via a
  TrayContext over a stub, never-started AppManager with
  FirstRunCompleted forced on), the wizard and the settings dialog
  off-screen and DrawToBitmaps each to PNG — the dashboard at its
  default size AND at MinimumSize (the header-wrap shot). Purpose:
  layout verdicts from real .NET Framework pixels on the owner's
  machine. Sandbox caveat, reproduced minimally: mono's libgdiplus
  cannot measure PrivateFontCollection fonts (FontFamilyNotFound
  inside XplatUI.GetAutoScaleSize during Form.OnFontChanged), so
  the mono proof run uses UiFonts' system-font fallback (no
  assets/fonts beside the exe) and mono's DrawToBitmap paints
  mostly backgrounds; the mode ran clean and wrote 4 non-empty
  PNGs (mainform 1168×827, mainform-min 1000×680, wizard 666×585,
  settings 606×665). On Windows the same mode renders with the
  real Tajawal/Cairo fonts. The dialogs are therefore NOT claimed
  pixel-verified from this sandbox — the owner's --screenshot run
  is the verdict.
- Selftest: 91 passed, 0 failed (was 75): +16 settings.num-* cases
  against IntField.Check (valid / trim / leading zero / empty /
  blank / alpha / negative / Arabic-Indic digits rejected /
  below-min / at-max / above-max / interval min+below / grace
  min+max / huge). Compile clean at langversion 7.2 AND 5. Hook
  DLLs rebuilt with the pinned Zig — SHA-256 identical to 1.0.2
  (source unchanged). Jusur.exe SHA-256 e097f016… (update/manifest.json).
- Also superseded: the "BLOCKED ON ONE OWNER CLICK" note in the
  1.0.2 entry below — the owner created Jusur-App, the staged tree
  was pushed (main @ 11b45255) and the channel was verified live,
  unauthenticated, the same night.

## 1.0.2 2026-12-02 — defects C + D fixed; ONE new home: Jusur-App
Owner order: «ارفعه على مستودع جديد كامل وانس المستودعات القديمة —
ارفع فقط تطبيقنا الجديد الاحترافي». The old repos are frozen from
now on (no more pushes; nothing deleted there). The single canonical
home is the new PUBLIC repo `aymanmreay-web/Jusur-App` (branch
`main`): source + update channel together.
- ⚠ BLOCKED ON ONE OWNER CLICK: the GitHub connector CANNOT create
  the repo — `create_repository` answered 403 "Resource not
  accessible by integration" (the Muse GitHub App has no
  repo-creation grant), and the repo does not exist yet (404). The
  owner creates it once: name exactly `Jusur-App`, visibility
  PUBLIC, empty — and grants the Muse GitHub App access to it in
  the installation's repository selection. Everything below is done
  and staged; the snapshot push of this tree + the live-fetch
  verification are the only steps left, and both run the moment the
  repo exists.
- Defect C (wizard firewall step, "no executables found under the
  package folder", FirewallLock.cs): hypothesis CONFIRMED in code —
  Packages trusted the first store answer, which can be a
  neutral/resource split package or a stale entry. Packages.cs now
  collects candidates from all three sources, ranks them
  (CandidateTier: main x64 = 0, other arch = 1, neutral/split = 2;
  newest version inside a tier) and returns only VERIFIED roots
  (folder exists AND carries AppxManifest.xml) via
  FindAllVerified/SelectVerified. FirewallLock.ApplyPackageLock
  walks the verified candidates until one yields executables,
  adopts the working folder into the package object (so verify +
  guard agree), and its error names every folder tried.
- Defect D (tunnel check, "A call to SSPI failed, see inner
  exception"): TunnelChecker.FetchViaProxy now authenticates with
  the explicit overload (Tls12 | Tls13); a handshake failure is
  marked (TlsHandshakeFailure) and the whole fetch retries on a
  fresh connection with Tls12 alone (Schannel on Windows 10 has no
  TLS 1.3). Program.Main sets the process-wide floor
  ServicePointManager.SecurityProtocol |= Tls12 | Tls13 for the
  HttpWebRequest paths. TunnelChecker.DescribeError flattens the
  FULL exception chain into TunnelResult.Error, which is what the
  wizard shows and AppManager logs (tunnel_check_failed /
  tunnel_rate_limited) — no more bare outer messages. The ae08d0f8
  429 classification is untouched and keeps working on top of a
  successful handshake.
- Version 1.0.2 everywhere it must agree: JusurVersion.Current,
  Jusur.iss (MyAppVersion + OutputBaseFilename), app.manifest
  (1.0.2.0), build-setup.ps1 (setup filename), update/manifest.json.
  Updater.ManifestUrl + all manifest payload URLs now point at
  https://raw.githubusercontent.com/aymanmreay-web/Jusur-App/main/update/...
- Binaries rebuilt in the sandbox: Jusur.exe via mcs (langversion 5,
  build-setup's flags) — mcs silently drops -win32manifest, so the
  manifest (requireAdministrator / dpiAware / 1.0.2.0) was embedded
  afterwards by a small PE resource rebuild; verified: manifest
  leaf present, all 9 pre-existing resource leaves byte-identical,
  selftest still green. Hook DLLs via the local Zig 0.17.1
  (PE/export verified; hashes identical to 1.0.1 — source
  unchanged). Exe SHA-256 4c8578fa…728a626 (see update/manifest.json).
- Selftest: 75 passed, 0 failed under mono (both the langversion 5
  shipping build and a langversion 7.2 build), +6 new cases:
  packages.tier-x64-main, packages.tier-neutral-split,
  packages.rank-order, packages.select-verified-x64-wins,
  packages.select-stale-skipped (synthetic tree: x64 main + neutral
  split + stale-missing), tunnel.error-flatten-includes-inner. All
  previous tunnel.* classification cases stay green.
- Binary brand assets travel as base64 companions (assets/**/*.b64,
  11 files): the connector publishes UTF-8 text only, so the repo
  carries icons/fonts/logos encoded — the same trick as the update
  payloads. build-setup.ps1 gained step 0 "Materializing brand
  assets": any missing binary is decoded from its companion before
  compiling; a tree that already has the real files is untouched.
- Publish set staged for the snapshot push (48 text files): the
  whole tree minus build/, dist/, tools/ (per .gitignore), with
  update/ at 1.0.2 and the assets' .b64 companions. Live
  end-to-end fetch verification (manifest + one payload,
  unauthenticated, decode + hash-compare) runs right after the
  push lands — it cannot run before the repo exists.

## Self-update 2026-12-02 — fixes arrive by themselves (version 1.0.1)
Owner order: «يجب ان يقوم بذلك تلقائيا بشكل ذكي» — no more manual
git pull + build + reinstall per fix. After this build is installed
once by hand, every later fix flows through the app itself.
- Version: JusurVersion.Current = "1.0.1" is the single source of
  truth; Jusur.iss (MyAppVersion + OutputBaseFilename), app.manifest
  (1.0.1.0), build-setup.ps1 and update/manifest.json all agree. The
  dashboard footer shows the version.
- Channel: update/ on this branch — manifest.json {version, notes,
  files:[{name, sha256, url, encoding}]} + the release binaries as
  base64 payloads (*.b64; the connector publishes text, so binaries
  travel base64-encoded and the updater decodes + hash-verifies
  them). URLs are the raw.githubusercontent.com URLs of this branch.
  ⚠ OWNER DECISION NEEDED: this repo is PRIVATE, and
  raw.githubusercontent.com answers 404 to unauthenticated requests —
  so the app cannot fetch the channel until either the repo becomes
  public or the update/ folder is mirrored to a small public repo
  (and Updater.ManifestUrl + the manifest payload URLs repointed at
  it — a five-minute change). The payloads themselves are verified
  present on the branch (authenticated read-back: manifest 1.0.1,
  hashes match the sandbox builds). Everything else in this entry —
  updater, swap, supervision, rollback — is built, selftested and
  rehearsed end-to-end locally; only the fetch needs that decision.
- Updater (src/Updater.cs): quiet auto-check ~8 s after startup
  (event line only when up-to-date or unreachable) + a «التحديثات»
  header button for manual checks. A newer version shows ONE calm
  dialog (version + notes + حدّث الآن/لاحقاً). Download goes to
  %ProgramData%\Jusur\update\staging, every file SHA-256-verified
  against the manifest (mismatch = abort + staging wiped). The swap
  is done by Jusur.exe itself in --apply-update mode: it waits for
  the app to exit, moves current binaries to *.bak (kept one
  generation), copies the staged ones in, writes update/pending.json,
  relaunches, and supervises — the new build confirms at startup
  (update_applied event + confirmed.flag); a build that dies
  unconfirmed is rolled back to the .bak files automatically.
  Updates are refused while WhatsApp is launched/hooked through
  Jusur (update_blocked_apps_running + a message to stop it first).
- Binaries built in the sandbox: Jusur.exe via mono mcs with the
  same flags build-setup.ps1 gives csc (winexe, x64, optimize,
  langversion 5, icon, manifest); hook DLLs via Zig 0.17.1 (Linux
  tarball, SHA-256 verified against ziglang.org's official index)
  with the same zig cc commands as the build script. DLL smoke:
  MZ + JusurHookVersion export + "JusurHook 1.0.0" all present.
- Verification: compiles clean at langversion 7.2 and 5; selftest
  69/69 under mono including hookdll.pe-and-export against the
  sandbox-built DLLs and 19 new update.* checks (version compare,
  manifest parse/roundtrip/rejection, hash accept/reject, base64
  decode + tamper rejection). END-TO-END REHEARSAL of the swap in
  the sandbox: a staged "1.0.2" applied by --apply-update to a fake
  install dir — new exe hash in place, old exe preserved as .bak,
  both DLLs swapped with .bak copies, new build relaunched,
  confirmed.flag written, pending.json cleared, update_applied
  event logged; the relaunched build's own auto-check also fired
  and logged its (expected, pre-publish) silent failure at info.

## Layout repair 2026-12-02 — no overlapping/truncated text at any DPI
Owner screenshots (01:04) showed the header nav buttons painted over
the brand, the instant-state rows stacked on top of each other, and
pipeline text truncated: the forms mixed layout panels with absolute
Location placements and fixed-height rows, so at 125–150% display
scaling the scaled text outgrew its boxes.
- MainForm/WizardForm/SafeExitForm/SettingsForm: AutoScaleMode =
  AutoScaleMode.Dpi on every form; ALL absolute positioning removed
  (zero `Location = new Point` left — statically audited). Header is a
  3-column table (brand block / spacer / buttons) that cannot collide;
  the root rows are AutoSize (only the events grid takes leftover
  space); the instant-state and network panels are true grids — one
  AutoSize row per fact, values wrap and the row grows; pipeline cells
  are inner tables (dot+title row, wrapping state row); long
  single-line values (app states, step texts) trim with AutoEllipsis
  and every dynamic label also carries its full text in a tooltip.
  Wizard rebuilt on a root table (steps list fills, password row and
  buttons are AutoSize rows; ListView column widths are multiplied by
  the live DPI factor because autoscaling does not scale them).
  SafeExitForm sizes itself (GrowAndShrink) around a wrapping message.
- Verification: compiles clean at langversion 7.2 and 5; selftest
  49/49. Sandbox render proof (mono WinForms under Xvfb, real X
  capture): full form at 96 DPI shows header/banner/pipeline/tiles/
  footer clean; per-panel geometry probes with the owner's worst-case
  strings give instant-state 16 labels / 0 overlaps / 0 short rows and
  summary+network 18 / 0. Mono caveats (sandbox-only): its nested-TLP
  preferred-height and its arrange of AutoSize+Dock=Fill labels
  deviate from .NET Framework (a label measured 280px wide inside a
  144px cell — impossible under .NET's cell-clamped arrange), and mono
  reports 96 DPI regardless of the X display's DPI setting, so a true
  scaled-DPI render could not be produced in the sandbox; the
  by-construction layout is the guarantee and the owner's PC at
  125–150% is the final proof.

## Hardening 2026-12-02 — ipinfo rate limit (HTTP 429) is not a tunnel failure
Owner evidence 01:20: opening https://ipinfo.io/json in a browser returns
429 "Rate limit hit" — the free quota is exhausted on shared exit IPs, so
the tunnel checker WILL meet 429s in the field. Previously a 429 body has
no country/ip, so the check failed with the misleading wrong-exit error
«الخروج من ؟ بدل SY» and every consumer punished it as a broken tunnel.
- TunnelChecker: FetchViaProxy now surfaces the HTTP status line, and a
  pure static Classify(httpStatus, body, expectedCountry) owns the verdict.
  TunnelResult gains Reachable (any HTTP response arrived through the
  proxy — the path carried traffic end-to-end) and RateLimited (HTTP 429
  or a parsed body status of 429). 429 → Ok=false, Reachable=true,
  RateLimited=true, Error = TunnelChecker.RateLimitError (calm Arabic:
  service busy, tunnel works, exit re-verified later). Other 4xx/5xx →
  Reachable=true, Ok=false, error names the HTTP status. 200 semantics
  unchanged (expected country + ip = Ok; foreign = wrong-country error).
- Consumers: a RateLimited result never fails a launch (the launch gate
  stops retrying and proceeds, tunnel step amber), never raises a
  failure/leak event (TunnelLoop logs tunnel_rate_limited at info on
  state change), never paints a red banner (MainForm shows the amber
  warn banner + tray Wait; the GuardTick pipeline step shows amber
  Working with the reason; GetView's TunnelText reads «يعمل — التحقق من
  الخروج مؤجّل…»). The wizard tunnel step uses a new amber SetStepWarn
  («النفق يعمل — التحقق من الخروج مؤجّل لازدحام الخدمة») that does not
  fail the wizard. The guard's unverified-cut grace never consumed
  TunnelResult (it keys on observed app traffic, ConnSeen) and still
  does not. Wrong-country keeps the exact previous failure semantics.
- Backoff: StoreTunnelResult tracks consecutive rate limits; the
  periodic checker's effective interval doubles per consecutive
  RateLimited result (2×, then capped at 4× the configured interval)
  and resets on any definitive result.
- Selftest: 49 passed, 0 failed under mono (7 new checks: tunnel.* —
  the exact owner 429 body → RateLimited+Reachable and NOT wrong-country;
  body-status 429; 200 SY → Ok; 200 foreign → wrong-country; 500 →
  Reachable, not Ok; no response → unreachable). Compiles clean at
  langversion 7.2 and 5.

## Fix round 2026-12-02 (owner's first live run, POCO hotspot)
Three defects proven by live data, all fixed:
- Network roles were conflated: the ICS hosted adapter (Local Area
  Connection* 2, 192.168.137.1, wireless type, no gateway/DNS) was picked
  as "the Wi-Fi", so the resolver had zero servers and every lookup died
  in 1 ms (dns_error). NetworkInfo now builds adapter descriptors and a
  pure Select() splits UPLINK (wireless + address + gateway; ICS excluded
  by address/alias/description; user-named adapter wins if it qualifies)
  from LISTEN (loopback + ICS address). Empty uplink DNS falls back to
  the gateway. proxy.jsonl dns_error rows now carry the resolver error
  string; a zero-server state raises a dns_no_servers event; engine start
  and network changes log a network_selected one-liner (uplink/DNS/listen).
- Package detection relied on the AppModel repository alone and reported
  both WhatsApps "not installed". Find() now tries the AppX all-user
  store registry, then a WindowsApps directory scan, then the repository;
  cards show the installed version.
- ApplyConfigChanges restarted the engine unconditionally (6 restarts in
  90 s during the wizard). It now compares an effective-config signature
  (ports, listen set, outgoing bind, auth — password as SHA-256 of the
  plaintext) and restarts only on a real change, coalescing bursts
  within 2 s into one deferred restart.
- Selftest: 42 passed, 0 failed under mono (13 new checks: netselect ×6,
  engine-sig ×4, packages ×2, dns.no-servers ×1). Compiles clean at
  langversion 7.2 and 5. (hook-dll check skips in this sandbox — no DLLs
  beside the test exe; the C source is untouched by this round.)

Owner order 2026-12-01 23:28: full clean rewrite. One compiled C# Jusur.exe
(.NET Framework 4.8, WinForms, csc) + JusurHook C DLL (zig cc). No PowerShell
in the product, no external components of any kind.

## Stages
- [x] Tree skeleton + hook source copied (own new code) + brand assets copied
- [x] Core utilities (JSON, config, DPAPI, atomic file, events)
- [x] Proxy engine + DNS resolver
- [x] Windows integration (packages, activation, process tree, injector, firewall)
- [x] Guard + app manager + tunnel checker + monitor
- [x] UI (dashboard, settings, wizard, tray) + reports
- [x] Selftest mode
- [x] Sandbox compile with mono mcs + fix loop
- [x] Sandbox selftest run under mono
- [x] Hook DLLs compiled with sandbox zig (x64+x86) + PE export verify
- [x] build-setup.ps1 + installer/Jusur.iss
- [x] README / docs/ARCHITECTURE.md / CHANGELOG.md
- [x] Push to branch agent/jusur-clean-v2 + remote read-back + leftover list
  (branch created from main ba0934f; clean tree committed as 4f2ffada;
  read-back: all 32 pushed files present, README verified as the new one;
  175 files inherited from main remain on the branch as leftovers —
  the snapshot connector cannot delete; they are the old pre-rewrite
  tree: assets/ 134, src/ 19, scripts/ 8, design/ 7, tests/ 3, docs/ 2,
  config/ 1, Jusur.exe 1. Deleting them needs a git-capable route or
  per-file delete_file calls — flagged in the delivery report.
  The 11 brand-asset binaries (icons/fonts/logos) could not travel via
  the text-only snapshot push, BUT the branch already carries copies
  at the same paths from main, and every one was verified byte-identical
  to this tree's copies by git blob SHA (icons x5, fonts x3, logos x2,
  tile x1). A fresh clone of the branch is therefore fully buildable:
  build-setup.ps1 finds assets/icons/jusur-app.ico, and the installer
  ships the tray icons + fonts next to the exe as the app expects.)

## Sandbox verification (2026-12-01, this tree)
- C# compiled CLEAN with mono mcs 6.8.0.105 at langversion 7.2 AND at
  langversion 5 (the .NET Framework csc dialect the build uses on the PC).
- Jusur.exe --selftest under mono: 30 passed, 0 failed (only skip: DPAPI,
  Windows-only by design; it runs on the PC during build-setup).
- Real defects the sandbox caught and this tree fixes:
  * ProxyEngine accept-thread race: _running was set AFTER the accept
    threads started; a thread scheduled first exited forever and the
    listener silently never accepted. Flag now set before listeners.
  * All engine/checker receives moved to a Poll-based deadline helper
    (ReceiveWait) so spurious WouldBlock can never kill a connection.
  * Wrong selftest expectation in the firewall-complement test
    (127.0.0.0 is the true predecessor of 127.0.0.1); code was right.
- Hook DLLs built with hash-verified Zig 0.17.1 (linux tarball SHA256
  3581863e...e9b17a from ziglang index.json; the Windows zip pinned in
  build-setup.ps1 is b03f477a...59562e). PE-verified: 64 = machine
  0x8664 PE32+, 32 = machine 0x14c PE32, both export JusurHookVersion
  and carry the "JusurHook 1.0.0" string.
- A live DNS resolution through the product's own DnsResolver was also
  proven in-sandbox against a real resolver (example.com, rcode 0).

## Runtime proof
None yet, by design: first run happens on the owner's PC
(fresh clone D:\JusurClean -> installer\build-setup.ps1 -> install ->
wizard -> launch WhatsApp from Jusur). Nothing here claims otherwise.

## Notes
- Target C# 7.3 ceiling; sources verified C# 5-clean for the Framework
  csc (no interpolation, no null-conditional, no nameof, no out-var).
- hook.cfg contract (from JusurHook.c LoadConfig): lines key=value,
  keys proxyHost / proxyPort / proxyUser / proxyPasswordProtected
  (base64 DPAPI-LocalMachine blob), file sits next to the DLL.
- DLL marker event: Local\JusurHook-<pid>; export: JusurHookVersion.
