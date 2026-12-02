# Jusur Clean v2 — Build Progress

## 1.0.9 2026-12-02 — MERGE: 1.0.8 diagnostics + the injection fix package, one build

### What this is
The owner chose "merge everything, one build": this release is built
directly ON TOP of the diagnostic 1.0.8 below (commit 38041cf —
leak/failure events carry image + parent + command line;
ProcessTree.Describe; explicit AutoSize on the dashboard tables) and
adds the fix package derived from the live 1.0.7 evidence. Nothing in
the 1.0.8 section was rewritten; its diagnostics are the eyes this
round's fixes are judged by. The WebView2 registry-key route was NOT
touched (not owner-approved).

### The fix package (each item ↔ the 1.0.7 evidence it answers)
1. **SeDebugPrivilege enabled at startup** (Program.cs, on the
   elevated path, right after the event store opens; new
   `DebugPrivilege.Enable` + token interop in NativeMethods.cs).
   Outcome lands as a `debug_privilege` event (ok/warn + detail) and
   a startup.log line; failure never blocks the start. Answers the
   `alloc: VirtualAllocEx failed (win32 5)` and `thread:
   CreateRemoteThread failed (win32 5)` failures — administrators
   hold SeDebugPrivilege latently, and until it is ENABLED,
   OpenProcess with VM access into AppContainer children is denied
   at the process door.
2. **Hook DLL import diet** — JusurHook64/32.dll are now linked
   FREESTANDING (`zig cc -nostdlib -rtlib=compiler-rt`, entry = the
   DLL's own DllMain; mingw headers taken from the pinned zig tree,
   `lib/libc/include/any-windows-any`; two tiny helpers — atoi,
   wcslen — added to JusurHook.c under `#ifdef
   JUSUR_HOOK_FREESTANDING`, since compiler-rt supplies
   memcpy/memset/strlen/__chkstk_ms but not those two). Verified
   with objdump, before → after:
   - BEFORE (mingw CRT link): WS2_32, CRYPT32, KERNEL32 +
     api-ms-win-crt-convert / -runtime / -string / -stdio / -heap
     (5 API-set forwarders).
   - AFTER (both DLLs): **WS2_32, CRYPT32, KERNEL32 — nothing
     else.** Answers the `loadlibrary: LoadLibraryW returned NULL`
   failures: a lowbox loader can refuse a DLL whose dependencies
   resolve through API sets it does not map.
   build-setup.ps1 gained the same recipe + a smoke check that
   FAILS the build if `api-ms-win-crt` appears in a hook DLL, and
   the selftest asserts the diet (below).
3. **Path-chain ACLs** — `HookManager.ApplyHookAcls` now also
   grants S-1-15-2-1 + S-1-15-2-2 ReadAndExecute on the PARENT
   folder (%ProgramData%\Jusur itself), not only the hook folder
   and its logs subfolder: a lowbox token walking
   C:\ProgramData\Jusur\hook\JusurHook64.dll is access-checked on
   every path component. A parent-grant failure is reported
   through the existing `hook_acl_failed` warning but does not
   fail deployment (Deploy keeps aclErr even on success now).
4. **No silent pids** — (a) `HookManager.Sweep` records every
   Inject() call in the new `Attempts` list; AppManager emits a
   `wa_hook_attempt` event once per pid per session (with image +
   Describe detail). (b) The leak path: a forest pid caught
   talking directly with NO recorded attempt gets an immediate
   attempt (`HookManager.InjectOne`) + attempt/outcome events
   BEFORE the cut completes; the cut itself is unchanged
   (fail-closed). (c) Guard cadence: 250 ms ticks for the first
   30 s after an app launch (was a flat 2 s), then back to 2 s —
   WebView2 children spawn and can connect inside the old gap.
   Answers pid 7608, which leaked in the 1.0.7 report with no
   attempt on record.
5. **Tiles** — checked, NOT re-edited: the 1.0.8 base already
   covers the summary tiles. The tile inner tables carry explicit
   AutoSize=true + GrowAndShrink, both inner rows are
   SizeType.AutoSize, the value label sits in an AutoSize row, and
   no Percent ROW exists anywhere inside a tile (Percent remains
   only on the outer grid's COLUMNS). Per the merge instruction,
   no further tile edit was made; the owner's screenshot after
   this build is still the verdict on the 1.0.8 layout fix.

### Selftest additions
`hookdll.imports-no-apiset` + `hookdll.imports-system-only` for
BOTH DLLs, backed by a new pure parser `HookManager.ImportedDllNames`
(PE import directory, byte-level). Negative-tested: swapping the
old CRT-linked DLL in makes imports-no-apiset FAIL, naming all
five forwarders.

### Verification (sandbox)
- mcs clean at langversion 5 AND 7.2; mcs -nostdlib against the
  cached net48 reference assemblies clean at both.
- Selftest: **132 passed, 0 failed** under mono in the shipped
  layout (base 1.0.8 reported 126 in its own layout; +4 are the
  import assertions, the rest is environment-dependent cases).
  Re-run AFTER the manifest embed: still 132/0.
- Jusur.exe: mcs langversion-5 build + win32icon; app.manifest
  (1.0.9.0) embedded by the PE resource rebuild — verified: all 9
  pre-existing resource leaves byte-identical, manifest leaf ==
  src/app.manifest.
- Channel (record copy; the owner's own build remains the real
  delivery): Jusur.exe bd97d4af…c5635fb · JusurHook64.dll
  35fc8c50…e10e2b499b · JusurHook32.dll da92aaf8…a427b.
  Hash-verified unauthenticated after the push.

## 1.0.8 2026-12-02 — 1.0.7 did NOT fix the leak; forensics + layout (new session, read this first)

### Status (handoff)
- The 1.0.7 hypothesis (missing S-1-15-2-2 grant) is **not confirmed**: the
  owner's live 1.0.7 report (06:10-06:11) still shows `LoadLibraryW returned
  NULL` for 5 msedgewebview2.exe children, plus NEW `VirtualAllocEx` /
  `CreateRemoteThread` **win32 5 (access denied)** for 3 more. Access denied
  on the process itself cannot be fixed by an ACL on the hook folder.
- The leak (52.97.53.242:443, pid 7608) is NOT in the failed-injection list,
  and every leaked address in every report (52.96.*, 52.97.*, 40.104.*,
  150.171.*) is Microsoft 365/Exchange space. It may be a WebView2/Windows
  process wrongly counted in the forest, or an un-attempted child. UNKNOWN
  until the process name is logged - that is what 1.0.8 adds.
- Tunnel, firewall lock and fail-closed cut all work; WhatsApp Beta is still
  killed on the first direct connection.

### Done in 1.0.8
1. `ProcessTree.Describe(pid, snapshot)`: image, parent (pid + image),
   command line (cut at 300 chars). Appended to every `leak_detected` and
   `wa_hook_failed` event detail (AppManager.cs). Selftest: describe.fields,
   describe.unknown-pid, describe.truncates.
2. MainForm: every nested TableLayoutPanel now has AutoSize=true +
   GrowAndShrink (15 places). Cause of the clipped dashboard panels in the
   owner's screenshot: AutoSize parent rows ignore AutoSize=false child
   tables on .NET Framework. mono cannot reproduce it, so this is UNVERIFIED
   on real Windows - the owner must look at the dashboard after building.
3. Version 1.0.8 (Updater.cs, app.manifest, Jusur.iss, build-setup.ps1,
   JusurHook.c HOOK_VERSION).
- Verified in sandbox: mcs langversion 5 and 7.2 compile clean; selftest
  126 passed / 0 failed (was 124).

### Dropped / not done (and why)
- Update-relaunch "port in use" (03:21:02): ALREADY fixed in 1.0.4+
  (RunBindWithRetry 10 s + ApplyUpdate honors the 60 s exit wait). That log
  line came from 1.0.3. Nothing to do.
- `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--proxy-server=...`: NOT implemented.
  WhatsApp is launched through `IApplicationActivationManager.ActivateApplication`
  (Activation.cs); a brokered packaged-app launch does NOT inherit the caller's
  environment, so setting the variable in Jusur's process does nothing. The
  only working routes are machine-wide and persistent: HKCU\Environment (hits
  every WebView2 app) or the per-exe policy value under
  HKCU\Software\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments
  (needs the exact exe name and cleanup on stop/crash). Needs an owner decision.

### Next steps for whoever continues
1. Owner builds 1.0.8 (git pull + installer\build-setup.ps1), runs WhatsApp
   Beta from Jusur, sends the new report: the leak/hook-failed lines now name
   the process, parent and command line.
2. From that: if leakers are msedgewebview2 children -> decide the registry
   policy route above. If they are unrelated Microsoft processes -> tighten
   `ProcessTree.ForestOf` (the command-line family-name tie may be too broad)
   instead of injecting.
3. Check the dashboard layout visually (see item 2 above).
- `update/manifest.json` deliberately NOT touched (needs real built hashes).

## 1.0.7 2026-12-02 — the actual root cause of the WebView2 leak (new session, continuing 1.0.6)

### Why this round exists
Owner request 2026-12-02 05:59 (full evaluation + fix + a continuously-updated
report): attached jusur-report-20261202.html (05:58:47, live on 1.0.6) +
two build-console screenshots + the dashboard screenshot. This is a NEW
Claude session picking up a long-running project (see every entry below
this one); nothing here was taken on faith — the field report was read in
full, the fix was derived from its evidence, and it is now verified by
rebuilding + selftesting in this sandbox before being described as done.

### Finding (ranked, from the owner's own live report)
1.0.6 shipped an ACL fix for exactly this symptom (WebView2 children leaking
and getting cut) granting ALL APPLICATION PACKAGES (S-1-15-2-1) read access
on the hook folder. The 05:54–05:57 section of the OWNER'S OWN 1.0.6 report
proves that fix was necessary but not sufficient:
- `واتساب بيتا اتصل عبر النفق فعلياً` (05:55:42) — the WhatsApp Beta root /
  WebView2 browser-root process now injects and tunnels correctly. 1.0.6's
  grant worked for this process class.
- Every WebView2 CHILD (renderer/GPU/utility — msedgewebview2.exe pids 7480,
  10524, 18076, 1840, 13688, 16944, 15512, 12292, 18072, 11008, 11948, 13916)
  still fails injection with the EXACT SAME message as before the 1.0.6 fix:
  `LoadLibraryW returned NULL inside the target (...bitness mismatch, or a
  DLL dependency failed)`, and the process then leaks directly and gets cut
  (40.104.2.194:443 pid 13572; 150.171.22.17:443 pid 10340).
- This split — root process fine, every child process denied, with the SAME
  exact LoadLibraryW-NULL signature 1.0.6 already diagnosed as a read-denial
  — is the signature of a **Restricted AppContainer** token. Windows access
  checks for such a token require the DACL to pass TWO separate SID-list
  checks (normal groups AND a restricted-SID list); WebView2's sandboxed
  renderer/GPU/utility processes use the restricted list, which carries
  S-1-15-2-2 (ALL RESTRICTED APPLICATION PACKAGES) in place of S-1-15-2-1.
  1.0.6 granted only S-1-15-2-1, which satisfies the first check and fails
  the second — so these specific processes, and only these, are denied.

### Fix (src/HookManager.cs)
`ApplyHookAcls` now grants BOTH S-1-15-2-1 and the new
`AllRestrictedApplicationPackagesSid` ("S-1-15-2-2") — ReadAndExecute on the
hook folder (inherited onto the DLLs + hook.cfg), Modify on the logs
subfolder — alongside the existing grants. Nothing else about the 1.0.6
verification/forensics machinery changes; it was already correct and is
what surfaced this exact failure mode cleanly in the field report.

### Verification (sandbox)
- Mono (`mono-complete`) installed fresh in this session (not present in
  the base image); compiled clean with `mcs` at **both** langversion 5 (the
  Framework `csc` dialect build-setup.ps1 uses) and langversion 7.2.
- Selftest: **124 passed, 0 failed** (was 122): +3 new cases
  (`hookacl.restricted-sid-value`, `hookacl.sids-distinct`,
  `hookacl.restricted-sid-parses`).
- Version bumped to 1.0.7 everywhere it must agree: `Updater.JusurVersion.Current`,
  `src/app.manifest` (assemblyIdentity + the `JusurHook 1.0.7` string
  build-setup.ps1 checks for), `installer/Jusur.iss` (MyAppVersion +
  OutputBaseFilename), `installer/build-setup.ps1` (setup filename
  references), `src/native/hook/JusurHook.c` (HOOK_VERSION string).
- `update/manifest.json` deliberately **NOT** touched: it is the live
  update channel and its SHA-256 hashes must point at REAL built 1.0.7
  binaries. Nothing in this sandbox can build a Windows PE the owner's
  machine will trust more than his own `csc`/Inno Setup build (every prior
  round's sandbox-built channel binary failed on his machine while his own
  build ran — see the 1.0.6 entry's delivery note). Publishing the channel
  is a separate, later step once his own 1.0.7 build exists.
- Net48 reference-assembly API gate (used in the 1.0.5 round to catch a
  Framework-incompatible API) could not be re-run here: the NuGet package
  host is not reachable from this sandbox this session (egress refused).
  Low risk: this diff adds no new API surface beyond `SecurityIdentifier` /
  `FileSystemAccessRule`, both already used and shipped in 1.0.6.
- Windows injection itself still cannot be reproduced from a Linux sandbox
  — unchanged limitation, stated plainly every round. **The owner's next
  WhatsApp launch on 1.0.7 is the actual verdict**, specifically: do the
  same msedgewebview2.exe child pids now show `ok` injection events (or at
  minimum no more `LoadLibraryW returned NULL`) in that report?

### Delivery
Pushed to `main` directly (owner's repo, this session has push access):
source + CHANGELOG.md + this entry. The owner does NOT need to wait for a
published update/ channel to get this fix — `git pull` (or re-download the
zip, as his PowerShell history shows he does) into a FRESH extraction
folder, then `installer\build-setup.ps1` as usual, rebuilds 1.0.7 with the
fix baked in. The old `D:\Jusur106\...` tree from his 05:4x build still has
the un-fixed source; re-extract to a new folder (`D:\Jusur107` or similar)
to avoid any stale `build\`/`dist\` leftovers from the elevation-gate
PowerShell session shown in his screenshots.

### If this session runs out before the owner reports back
Read this entry + the 1.0.6 entry below it for full context. Nothing is
staged/pending beyond what is described above: the fix is committed and
pushed. The only open items are (a) the owner's own rebuild + relaunch
report, and (b) once that confirms the fix, publishing a real update/
channel for 1.0.7 (decode his built Jusur.exe/DLLs to update/*.b64,
recompute hashes in manifest.json, bump its version/notes) — do NOT publish
the channel from a sandbox-built binary; past rounds prove those fail on
his machine.

## 1.0.6 2026-12-02 — finish-everything round: hook forensics + detection + interfaces + Chrome launcher
Owner order 2026-12-02 04:39 cancelled staging («قم ببرمجة مشغّل
كروم وانه كل شئ واصلح الواجهات و انه كل المطلوب وكفاك مماطلة»):
this one version carries everything that was staged — the hook
forensic/fix round, the Normal-WhatsApp detection add-on, the full
interface rework, and the Chrome launcher registered above (its
"NEXT STAGE" entry is replaced by this shipped record). No stage
remains registered after this round except what the owner orders.

### Hook forensics (evidence: owner report 2026-12-02 04:34)
Proven from source, ranked:
1. The marker was counted as proof of live hooks, but DllMain
   creates it BEFORE config/DPAPI validation — a process whose
   hook.cfg is unreadable or whose DPAPI-LocalMachine blob fails
   carries the marker with INERT hooks and connects directly.
   Separately, failure events were gated behind 3 failed sweeps at
   the 2 s guard cadence: launch 1's pid 14068 spawned, connected
   directly and was cut before its warning could ever fire.
2. Injector never read the remote thread's exit code: a
   LoadLibraryW that returned NULL inside the target (the
   AppContainer cannot-read-the-DLL signature) was indistinguishable
   from a slow success; the marker poll was 2 s.
3. Deploy() set NO ACLs. The data-dir ACL names SYSTEM,
   Administrators and Users only — nothing for ALL APPLICATION
   PACKAGES (S-1-15-2-1), the SID AppContainer processes (WhatsApp's
   WebView2 children) are judged by. The full-trust root reads the
   DLL like a normal process; the children cannot — the exact
   partial-success pattern in the report (root + some processes
   hooked, late WebView2 children never).
4. Marker namespace: named objects created inside an AppContainer
   live in its isolated object directory, invisible under Local\
   from outside — the marker alone can never prove a WebView2
   child's hook either way.
5. Discovery was parent-chain only (TreeOf from the root): WebView2
   processes spawned through brokers or reparented escaped both the
   sweep and leak classification; CutApp killed only the snapshot
   tree and never reset HookedCount (the report's stale
   «عمليات محقونة الآن: 4» with Beta stopped) and orphans survived.
6. Update port race (2026-12-02 03:21): engine Start bound once
   with no retry, and --apply-update ignored WaitForExit's timeout
   result and relaunched regardless.
Fixes shipped: verification is now marker OR module-enumeration
(namespace-free), waits 6 s; Inject returns a structured
InjectResult (stage + Win32 error + thread exit code, the
LoadLibrary-NULL case named explicitly); Deploy() creates hook\logs
and grants S-1-15-2-1 ReadAndExecute on the hook folder (inherited
by DLLs + hook.cfg) and Modify on logs only; the DLL (now
"JusurHook 1.0.6") logs to logs\hook-<pid>.log with a legacy-path
fallback and records marker/cfg/DPAPI outcomes WITH GetLastError;
the guard sweeps and classifies the app's FOREST (root tree +
package-folder processes + msedgewebview2.exe tied by command line
via NtQueryInformationProcess — the package family name sits in
their --user-data-dir); the FIRST failure events immediately with
pid + image + stage + the hook's own last log line, and a recovery
event fires when a failed pid verifies; cuts/stops/root-death kill
the whole forest from a fresh snapshot and reset the counts;
engine Start retries address-in-use binds for ~10 s;
--apply-update aborts when the old process survives its 60 s wait
and waits up to 15 s for both proxy ports to free before relaunch.
Instrumented for the owner's next launch to decide what remains a
hypothesis (whether the file-ACL denial or the namespace isolation
dominated for the WebView2 markers): the new per-attempt stage/error
events plus DLL-side gle logging distinguish them — a
"loadlibrary" stage means the file was unreadable; a "verify"
stage with a DLL log line "marker=created" means namespace
isolation. Windows injection cannot be reproduced from the
sandbox; nothing here is called runtime-proven until his PC shows
it.

### Detection (owner: «واتس العادي غير ظاهر او غير موجود»)
Traced Packages.Find for both ids: one identical code path, no
Normal-specific silent drop in ranking/SelectVerified; the
report's own meta («واتساب العادي: متوقف») proves Normal WAS
detected on his machine — the invisibility was the dashboard
card's rendering (fixed in the interface segment). Startup now
logs one explicit event per app (wa_detected: path + version /
wa_not_detected: stated plainly), and AppView already carried an
honest Installed + StateText («غير مثبّت» vs «متوقف»).

### Interfaces (owner screenshots of real 1.0.5: Settings + Wizard + main)
Unifying cause of the main-window defects: Section() put content
in a Percent-100 row under AutoSize root rows; on real .NET
Framework a Percent row measures at ~nothing during preferred-size
calculation, so sections were capped at a fraction of their content
and the overflow clipped (tiles cut, apps card = two bare color
rectangles, instant state = 1 of 8 rows). Mono measures Percent
rows by content — why sandbox probes passed. Fixes: Section content
row is AutoSize (Percent kept only for the events section, whose
root row is definite); the same Percent disease removed from the
pipeline/middle/summary/tiles grids; AppRow/SimpleRow rebuilt
(name AutoSize, state wraps with tooltip, buttons fitted);
UiFit.FitButton (TextRenderer-measured minimums — «تصغير» no longer
renders «تصح») applied to header/app/dialog/events/wizard/update/
safe-exit buttons; UiFit.WrapLabel (AutoSize + Anchor Left|Right,
never Dock=Fill) applied to every wrapping label; instant state
gained the DNS row and the tunnel row is now «الخروج عبر النفق»;
Settings: label column 245→300, captions shortened with hints as
smaller muted sub-labels, fields min-width 190, and feedback +
buttons moved to a PINNED footer outside the scroll area
(ClientSize 640x680); Wizard: intro/password labels anchored-wrap,
steps grid in a scrolling panel at preferred height (rows 5–8
reachable), name/detail columns 40/60 (no more «المسؤ/ول»),
ClientSize 680x640; tiles gained real padding; MainForm minimum
height 720. The --screenshot harness now also renders safeexit.png
and update.png (6 shots).

### Chrome launcher («متصفح كروم المحمي») — built per the registered spec
New src/ChromeLauncher.cs + dashboard card (new root row above the
events section). Profiles enumerated from Local State
profile.info_cache (directory + display name); ComboBox by display
name; choice persisted in JusurConfig.ChromeProfileDir
(roundtrip-tested); chrome.exe via App Paths registry + standard
paths; absent Chrome/profiles → honest empty states. Launch:
engine ensured, hook deployed, chrome.exe created SUSPENDED with
--profile-directory="<dir>", injected with the same injector,
resumed; children inherit via the hook. A profile already running
outside Jusur (command-line match, hook not verified) is refused
honestly on the card; a profile already running protected is
adopted. Stop: CloseMainWindow, ~3 s grace, then forest kill. Card
shows state + verified hooked-process count and the honest line:
the profile exits through Jusur directly, and if the engine stops
its connection dies rather than leaking via the VPN. Chrome is NOT
in the firewall lock set; the guard stays WhatsApp-only. Events:
chrome_started/chrome_stopped/chrome_launch_failed/chrome_outside.

### Verification (sandbox)
Compile clean at langversion 5 AND 7.2; the net48 -nostdlib
reference-assembly gate passes at both; selftest 122 passed /
0 failed (was 100 — new: forest matcher + composition, bind retry
×3, ports-free ×3, ACL plan, detection templates, Chrome Local
State parse incl. «Profile 4» + malformed → empty, launch-args,
command-line profile matching ×3, config chrome roundtrip);
--screenshot renders all 6 forms under mono/Xvfb (construction
smoke only — mono pixels are not a layout verdict). Channel exe =
langversion-5 build + win32icon + PE-resource manifest embed
verified leaf-by-leaf (10 leaves carried byte-identically, manifest
leaf == src/app.manifest 1.0.6.0); selftest re-run green AFTER the
embed. Hook DLLs rebuilt with the in-tree zig (64 f6a923c7…, 32
bcba1720…). update/ regenerated for 1.0.6 and verified
unauthenticated end-to-end after the push.
DELIVERY NOTE (plain): the owner's working delivery is his local
build — git pull + installer\build-setup.ps1 on his PC (real csc);
every owner-built version ran, every sandbox-built channel binary
failed on his machine in the 1.0.3–1.0.5 rounds. The channel copy
above is for the record/future.
POSTSCRIPT 2026-12-02: build-setup.ps1 gained a top-of-script
elevation gate (self-relaunch via RunAs when started unelevated) —
the owner's first 1.0.6 build died at the step-4 selftest because
Jusur.exe's requireAdministrator manifest cannot be Start-Process'd
from a plain shell; script-only change, no version bump.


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
