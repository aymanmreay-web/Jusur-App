# Jusur clean build (build-time only; the product itself is compiled code).
#
# Steps, each verified, honest exit code on any failure:
#   1. Compile Jusur.exe with the .NET Framework C# compiler (x64).
#   2. Resolve the pinned Zig toolchain from the per-machine shared cache
#      (%ProgramData%\Jusur\build-cache; SHA256-verified download only on
#      first use on a machine), and compile JusurHook64.dll +
#      JusurHook32.dll from the product's own C.
#   3. Smoke-check both DLLs (PE header + JusurHookVersion export string).
#   4. Run Jusur.exe --selftest; the build stops unless it fully passes.
#   5. Package dist\Jusur-Setup-1.0.9.exe with Inno Setup and write its
#      SHA256 next to it.
#
# Run from anywhere:  powershell -ExecutionPolicy Bypass -File installer\build-setup.ps1
# If started in a non-elevated shell, the script relaunches itself
# elevated (step 4 cannot launch the requireAdministrator Jusur.exe
# otherwise) and the non-elevated instance exits immediately.

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- Elevation gate
# Jusur.exe carries a requireAdministrator manifest, so step 4's
# Start-Process on the freshly built exe is refused outright from a
# non-elevated shell ("The requested operation requires elevation")
# and the build would die after the expensive steps already succeeded.
# Relaunch this same script, with the same arguments, elevated.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'أُعيد التشغيل بصلاحيات المسؤول — أكمل في النافذة الجديدة (relaunching elevated — continue in the new window)'
    $relaunchArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + $MyInvocation.MyCommand.Path + '"'
    foreach ($a in $args) { $relaunchArgs += ' "' + $a + '"' }
    try {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $relaunchArgs -WorkingDirectory (Get-Location).Path | Out-Null
    } catch {
        Write-Host 'BUILD FAILED: administrator rights are required to build Jusur; the elevation prompt was declined.'
        exit 1
    }
    exit 0
}

$installerDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root         = Split-Path -Parent $installerDir
$srcDir       = Join-Path $root 'src'
$buildDir     = Join-Path $root 'build'
$hookOutDir   = Join-Path $buildDir 'hook'
$distDir      = Join-Path $root 'dist'
$toolsDir     = Join-Path $root 'tools'
$exePath      = Join-Path $buildDir 'Jusur.exe'

$zigVersion = '0.17.1'
$zigZipName = 'zig-x86_64-windows-0.17.1.zip'
$zigUrl     = 'https://ziglang.org/download/0.17.1/zig-x86_64-windows-0.17.1.zip'
$zigSha256  = 'b03f477a1943673e02aca0f570e8030dffd536ce1f45cbc4d3326ec31159562e'

function Fail([string]$Message) {
    Write-Host ''
    Write-Host "BUILD FAILED: $Message"
    exit 1
}

function Step([string]$Message) {
    Write-Host ''
    Write-Host "== $Message"
}

function Assert-NativeOk([string]$What) {
    if ($LASTEXITCODE -ne 0) { Fail "$What exited with code $LASTEXITCODE" }
}

# ---------------------------------------------------------------- 0. Brand assets
# The published tree carries the binary brand assets (icons, fonts,
# logos) as base64 companions (<file>.b64) sitting next to where the
# real files belong, because the publishing channel moves text only.
# Materialize any missing binary from its companion before building;
# a clone that already has the real files is left untouched.
Step 'Materializing brand assets'
$assetsDir = Join-Path $root 'assets'
if (Test-Path $assetsDir) {
    $b64Files = @(Get-ChildItem -Path $assetsDir -Recurse -Filter '*.b64')
    foreach ($b64 in $b64Files) {
        $target = $b64.FullName.Substring(0, $b64.FullName.Length - 4)
        if (-not (Test-Path $target)) {
            $text = [IO.File]::ReadAllText($b64.FullName)
            [IO.File]::WriteAllBytes($target, [Convert]::FromBase64String($text))
            Write-Host "Materialized $target"
        }
    }
}

# ---------------------------------------------------------------- 1. Jusur.exe
Step 'Compiling Jusur.exe'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
}
if (-not (Test-Path $csc)) { Fail 'csc.exe not found (.NET Framework 4.x compiler is required)' }

New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
New-Item -ItemType Directory -Force -Path $hookOutDir | Out-Null

$srcFiles = Get-ChildItem -Path $srcDir -Filter '*.cs' | ForEach-Object { $_.FullName }
if ($srcFiles.Count -eq 0) { Fail 'no C# sources found under src\' }

$cscArgs = @(
    '/nologo',
    '/target:winexe',
    '/platform:x64',
    '/optimize+',
    '/langversion:5',
    ('/win32icon:' + (Join-Path $root 'assets\icons\jusur-app.ico')),
    ('/win32manifest:' + (Join-Path $srcDir 'app.manifest')),
    '/reference:System.dll',
    '/reference:System.Core.dll',
    '/reference:System.Drawing.dll',
    '/reference:System.Windows.Forms.dll',
    '/reference:System.Security.dll',
    '/reference:System.Xml.dll',
    '/reference:Microsoft.CSharp.dll',
    ('/out:' + $exePath)
) + $srcFiles

& $csc $cscArgs
Assert-NativeOk 'csc'
if (-not (Test-Path $exePath)) { Fail 'Jusur.exe was not produced' }
Write-Host "OK: $exePath"

# ---------------------------------------------------------------- 2. Hook DLLs
Step "Preparing Zig $zigVersion (pinned, hash-verified)"

# The toolchain is cached PER MACHINE, not per clone: the first build on
# a machine downloads it once into %ProgramData%\Jusur\build-cache (or
# %LocalAppData%\Jusur\build-cache when ProgramData is not writable) and
# every later clone on the same machine reuses it. The in-tree tools\
# copy from older builds is honored as a legacy fallback and, when used,
# seeds the shared cache so the next clone skips the download too.
$zigExtractName = 'zig-x86_64-windows-' + $zigVersion

function Test-DirWritable([string]$Path) {
    try {
        New-Item -ItemType Directory -Force -Path $Path | Out-Null
        $probe = Join-Path $Path '.jusur-write-probe'
        [IO.File]::WriteAllText($probe, 'ok')
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        return $true
    } catch {
        return $false
    }
}

function Get-ZigVersion([string]$Exe) {
    # Version reported by an extracted zig.exe, or '' when unusable.
    if (-not (Test-Path -LiteralPath $Exe)) { return '' }
    try {
        $out = & $Exe version 2>$null
        if ($LASTEXITCODE -ne 0) { return '' }
        return ([string]($out | Select-Object -First 1)).Trim()
    } catch {
        return ''
    }
}

function Fetch-FileResilient([string]$Url, [string]$OutFile) {
    # Resumable, retrying download; returns $true on success. Prefers
    # curl.exe (ships with Windows 10/11): -C - resumes a partial file
    # across attempts, so a dropped connection no longer kills the
    # build. Falls back to Invoke-WebRequest retries; IWR cannot
    # resume, so each of its attempts starts from a clean file.
    $curl = Get-Command 'curl.exe' -ErrorAction SilentlyContinue
    if ($curl) {
        for ($attempt = 1; $attempt -le 4; $attempt++) {
            if ($attempt -gt 1) {
                Write-Host "Retrying the download (attempt $attempt of 4)..."
                Start-Sleep -Seconds 3
            }
            $code = 1
            try {
                & $curl.Source -L -C - --retry 5 --retry-delay 3 --connect-timeout 30 -o $OutFile $Url
                $code = $LASTEXITCODE
            } catch {
                Write-Host "curl attempt $attempt could not run: $($_.Exception.Message)"
            }
            if ($code -eq 0 -and (Test-Path -LiteralPath $OutFile)) { return $true }
            Write-Host "curl attempt $attempt failed (exit code $code)."
        }
        return $false
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        if ($attempt -gt 1) {
            Write-Host "Retrying the download (attempt $attempt of 4)..."
            Start-Sleep -Seconds 3
        }
        if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
        try {
            Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
            if (Test-Path -LiteralPath $OutFile) { return $true }
            Write-Host "Download attempt $attempt produced no file."
        } catch {
            Write-Host "Download attempt $attempt failed: $($_.Exception.Message)"
        }
    }
    return $false
}

$sharedCacheBase = $null
foreach ($base in @($env:ProgramData, $env:LOCALAPPDATA)) {
    if (-not $base) { continue }
    $candidate = Join-Path $base 'Jusur\build-cache'
    if (Test-DirWritable $candidate) { $sharedCacheBase = $candidate; break }
}
$cacheZigDir = $null
$cacheZigExe = $null
if ($sharedCacheBase) {
    $cacheZigDir = Join-Path $sharedCacheBase ('zig-' + $zigVersion)
    $cacheZigExe = Join-Path $cacheZigDir 'zig.exe'
}

$legacyZigDir = Join-Path $toolsDir $zigExtractName
$legacyZigExe = Join-Path $legacyZigDir 'zig.exe'

$zigExe = $null

# (1) Shared per-machine cache.
if ($cacheZigExe -and ((Get-ZigVersion $cacheZigExe) -eq $zigVersion)) {
    $zigExe = $cacheZigExe
    Write-Host ("Zig {0}: reusing the shared cache (no download)." -f $zigVersion)
}

# (2) Legacy in-tree copy; seed the shared cache from it for next time.
if (-not $zigExe -and ((Get-ZigVersion $legacyZigExe) -eq $zigVersion)) {
    $zigExe = $legacyZigExe
    Write-Host ("Zig {0}: reusing this tree's existing copy." -f $zigVersion)
    if ($cacheZigDir -and -not (Test-Path -LiteralPath $cacheZigExe)) {
        try {
            New-Item -ItemType Directory -Force -Path $cacheZigDir | Out-Null
            Copy-Item -Path (Join-Path $legacyZigDir '*') -Destination $cacheZigDir -Recurse -Force
            Write-Host "Seeded the shared cache: $cacheZigDir"
        } catch {
            Write-Host "Warning: could not seed the shared cache ($($_.Exception.Message)); the next clone will download Zig again."
        }
    }
}

# (3) Download (resumable/retrying, hash-verified) into the shared cache.
if (-not $zigExe) {
    if (-not $sharedCacheBase) { Fail 'no writable per-machine cache location (ProgramData / LocalAppData) for the Zig toolchain' }
    $zipPath = Join-Path $sharedCacheBase $zigZipName
    if (-not (Test-Path -LiteralPath $zipPath)) {
        $legacyZip = Join-Path $toolsDir $zigZipName
        if (Test-Path -LiteralPath $legacyZip) {
            Copy-Item -LiteralPath $legacyZip -Destination $zipPath -Force
            Write-Host "Reusing the Zig zip already present in this tree: $legacyZip"
        }
    }
    if (-not (Test-Path -LiteralPath $zipPath)) {
        Write-Host "Downloading $zigUrl"
        if (-not (Fetch-FileResilient $zigUrl $zipPath)) { Fail 'Zig download failed after repeated attempts (check the connection and run the build again)' }
    }
    $hash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -ne $zigSha256) {
        # A corrupt or truncated zip (e.g. one left behind by an
        # interrupted earlier run) is deleted and fetched once more
        # from scratch; the pinned hash remains the final gate.
        Write-Host "Zig zip SHA256 mismatch (got $hash); deleting it and downloading once more."
        Remove-Item -LiteralPath $zipPath -Force
        if (-not (Fetch-FileResilient $zigUrl $zipPath)) { Fail 'Zig download failed after repeated attempts (check the connection and run the build again)' }
        $hash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne $zigSha256) { Fail "Zig zip SHA256 mismatch after a fresh download (got $hash)" }
    }
    Write-Host 'Zig zip SHA256 verified.'
    if (Test-Path -LiteralPath $cacheZigDir) { Remove-Item -LiteralPath $cacheZigDir -Recurse -Force }
    $extractDir = Join-Path $sharedCacheBase $zigExtractName
    if (Test-Path -LiteralPath $extractDir) { Remove-Item -LiteralPath $extractDir -Recurse -Force }
    Expand-Archive -Path $zipPath -DestinationPath $sharedCacheBase -Force
    Move-Item -LiteralPath $extractDir -Destination $cacheZigDir
    if ((Get-ZigVersion $cacheZigExe) -ne $zigVersion) { Fail 'zig.exe in the shared cache did not report the pinned version after extraction' }
    $zigExe = $cacheZigExe
    Write-Host ("Zig {0} cached at {1}" -f $zigVersion, $cacheZigDir)
}
if (-not $zigExe -or -not (Test-Path -LiteralPath $zigExe)) { Fail 'zig.exe not found after toolchain preparation' }

Step 'Compiling JusurHook64.dll + JusurHook32.dll'
$hookSrc = Join-Path $srcDir 'native\hook\JusurHook.c'
$dll64 = Join-Path $hookOutDir 'JusurHook64.dll'
$dll32 = Join-Path $hookOutDir 'JusurHook32.dll'
# 1.0.9 import diet: FREESTANDING link (-nostdlib; entry = the DLL's
# own DllMain; zig compiler-rt supplies memcpy/memset/strlen/chkstk;
# atoi/wcslen are tiny helpers inside JusurHook.c under
# JUSUR_HOOK_FREESTANDING) so the DLLs import ONLY kernel32/ws2_32/
# crypt32. The old mingw-CRT link pulled in five api-ms-win-crt-*
# API-set forwarders, and a lowbox (AppContainer) loader can refuse
# a DLL whose dependencies resolve through API sets it does not map
# — the LoadLibraryW-NULL failure in every WebView2 child in the
# owner's live 1.0.7 report. The mingw headers come from the pinned
# zig tree itself (lib\libc\include\any-windows-any beside zig.exe).
$zigRoot = Split-Path -Parent $zigExe
$mingwInc = Join-Path $zigRoot 'lib\libc\include\any-windows-any'
if (-not (Test-Path $mingwInc)) { Fail "mingw include dir not found: $mingwInc" }
$hookCc = @('-O2', '-shared', '-nostdlib', '-rtlib=compiler-rt', '-DJUSUR_HOOK_FREESTANDING',
    ('-I' + $mingwInc), '-Wl,--entry,DllMain')
& $zigExe cc -target x86_64-windows-gnu @hookCc -o $dll64 $hookSrc -lws2_32 -lcrypt32 -lkernel32
Assert-NativeOk 'zig cc (64-bit hook)'
& $zigExe cc -target x86-windows-gnu @hookCc -o $dll32 $hookSrc -lws2_32 -lcrypt32 -lkernel32
Assert-NativeOk 'zig cc (32-bit hook)'

Step 'Smoke-checking the hook DLLs'
foreach ($dll in @($dll64, $dll32)) {
    if (-not (Test-Path $dll)) { Fail "missing $dll" }
    $bytes = [IO.File]::ReadAllBytes($dll)
    if ($bytes.Length -lt 2 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { Fail "$dll is not a PE file" }
    $text = [Text.Encoding]::ASCII.GetString($bytes)
    if (-not $text.Contains('JusurHookVersion')) { Fail "$dll does not export JusurHookVersion" }
    if (-not $text.Contains('JusurHook 1.0.9')) { Fail "$dll version string missing" }
    if ($text.Contains('api-ms-win-crt')) { Fail "$dll imports an api-ms-win-crt forwarder (1.0.9 import diet broken)" }
    Write-Host "OK: $dll"
}

# ---------------------------------------------------------------- 3. Selftest
Step 'Running Jusur.exe --selftest'
$proc = Start-Process -FilePath $exePath -ArgumentList '--selftest' -Wait -PassThru -NoNewWindow
if ($proc.ExitCode -ne 0) { Fail "selftest failed with exit code $($proc.ExitCode)" }
Write-Host 'Selftest passed.'

# ---------------------------------------------------------------- 4. Installer
Step 'Packaging the installer'
$iscc = $null
$searched = @()
$searched += 'PATH (Get-Command ISCC.exe)'
$cmd = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
if ($cmd) { $iscc = $cmd.Source }
if (-not $iscc) {
    $candidates = @()
    if (${env:ProgramFiles(x86)}) { $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe') }
    if ($env:ProgramFiles)        { $candidates += (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe') }
    if ($env:LOCALAPPDATA)        { $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe') }
    foreach ($c in $candidates) {
        $searched += $c
        if (Test-Path -LiteralPath $c) { $iscc = $c; break }
    }
}
if (-not $iscc) {
    $appPathKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\ISCC.exe',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\ISCC.exe'
    )
    foreach ($k in $appPathKeys) {
        $searched += $k
        $item = Get-Item -Path $k -ErrorAction SilentlyContinue
        if ($item) {
            $p = [string]$item.GetValue('')
            if ($p -and (Test-Path -LiteralPath $p)) { $iscc = $p; break }
        }
    }
}
if (-not $iscc) {
    $uninstallKeys = @(
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1',
        'HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1'
    )
    foreach ($k in $uninstallKeys) {
        $searched += "$k (InstallLocation)"
        $loc = (Get-ItemProperty -Path $k -Name 'InstallLocation' -ErrorAction SilentlyContinue).InstallLocation
        if ($loc) {
            $p = Join-Path ([string]$loc) 'ISCC.exe'
            if (Test-Path -LiteralPath $p) { $iscc = $p; break }
        }
    }
}
if (-not $iscc) {
    Fail ("ISCC.exe not found (Inno Setup 6 is required). Searched:`n  - " + ($searched -join "`n  - "))
}
Write-Host "Inno Setup compiler: $iscc"

New-Item -ItemType Directory -Force -Path $distDir | Out-Null
& $iscc (Join-Path $installerDir 'Jusur.iss')
Assert-NativeOk 'ISCC'

$setupPath = Join-Path $distDir 'Jusur-Setup-1.0.9.exe'
if (-not (Test-Path $setupPath)) { Fail 'Jusur-Setup-1.0.9.exe was not produced' }
$setupHash = (Get-FileHash -Path $setupPath -Algorithm SHA256).Hash
$hashFile = $setupPath + '.sha256.txt'
Set-Content -Path $hashFile -Value "$setupHash  Jusur-Setup-1.0.9.exe" -Encoding ASCII

Write-Host ''
Write-Host 'BUILD SUCCEEDED'
Write-Host "  App:   $exePath"
Write-Host "  Setup: $setupPath"
Write-Host "  SHA256: $setupHash"
exit 0
