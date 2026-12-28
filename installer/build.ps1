# Fjord VPN - publish the client and Setup together in builds\<version>.
#
# Pipeline:
#   1. Verify input file hashes against INPUTS.csv (read-only payload/ and assets/).
#   2. Extract delivery version metadata (e.g. 0.5.0-rc.2) from payload\fjord-vpn.exe
#      and stage payload\ into build\staging preserving structure (both wintun.dll copies).
#   3. Build a deterministic solid LZX:21 Cabinet (makecab.exe) + SHA-256 manifest,
#      plus build\GeneratedMeta.cs with delivery version and PE FileVersionInfo.
#   4. Generate Fjord fox icons from assets\fjord.svg via src\IcoTool.cs:
#      - build\fjord.ico        (256,128,64,48,32,16) for Fjord-Setup-x64.exe
#      - build\fjord-uninst.ico (64,48,32,16)         for local uninstall.exe
#   5. Compile standalone build\uninstall.exe (~55 KB, without payload CAB) and then
#      compile dist\Fjord-Setup-x64.exe (x64, winexe, High-DPI, embedding payload.cab,
#      payload.sha256, and uninstall.exe).
#   6. Verify composition WITHOUT installing (in a subpath containing spaces to guard
#      argument quoting) + independent PowerShell SHA-256 double-check.
#   7. Run isolated self-test suite (T1..T6: fresh install, version metadata, repair,
#      Start Menu + Desktop shortcut moves/renames/deletions, Version A -> Version B
#      update, pre-flight zero-side-effect check, file-lock rollback, standalone
#      uninstall.exe self-cleanup, and Cyrillic + spaces path).
#   8. Print final EXE metrics (version, size, compression ratio, SHA-256).

#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$PayloadDir,
    [string]$SvgPath,
    [string]$InputsCsv,
    [switch]$Quick,
    [string]$ClientExe
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root          = $PSScriptRoot
if (!$PayloadDir) { $PayloadDir = Join-Path $Root 'payload' }
if (!$SvgPath) { $SvgPath = Join-Path $Root '..\crates\fjord-gui\assets\fjord.svg' }
if (!$Quick -and !$PSBoundParameters.ContainsKey('InputsCsv')) { $InputsCsv = Join-Path $Root 'INPUTS.csv' }
$Project       = Split-Path -Parent $Root
$WorkRoot      = Join-Path $Project 'target'
$BuildDir      = Join-Path $WorkRoot ('setup-' + [guid]::NewGuid().ToString('N'))
$Staging       = Join-Path $BuildDir 'staging'
$CabPath       = Join-Path $BuildDir 'payload.cab'
$DdfPath       = Join-Path $BuildDir 'payload.ddf'
$HashPath      = Join-Path $BuildDir 'payload.sha256'
$MetaCsPath    = Join-Path $BuildDir 'GeneratedMeta.cs'
$IcoPath       = Join-Path $BuildDir 'fjord.ico'
$UninstIcoPath = Join-Path $BuildDir 'fjord-uninst.ico'
$IcoToolSrc    = Join-Path $Root 'src\IcoTool.cs'
$IcoToolExe    = Join-Path $BuildDir 'icotool.exe'
$UninstExe     = Join-Path $BuildDir 'uninstall.exe'
# Deliberately includes a space to exercise argument quoting on every build
$VerifyDir     = Join-Path $BuildDir 'verify space check'
$SelfTestDir   = Join-Path $BuildDir 'selftest'
$DistDir       = Join-Path $BuildDir 'dist'
$ExePath       = Join-Path $DistDir 'Fjord-Setup-x64.exe'

$SrcCore       = Join-Path $Root 'src\SetupCore.cs'
$SrcInstall    = Join-Path $Root 'src\Install.cs'
$SrcUninst     = Join-Path $Root 'src\Uninstaller.cs'
$SrcUI         = Join-Path $Root 'src\SetupUI.cs'
$CscPath       = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$MakeCabPath   = Join-Path $env:WINDIR 'System32\makecab.exe'

function Write-Step([string]$Message) { Write-Host "== $Message" }
function Fail([string]$Message) { throw $Message }

function Get-PayloadFile([string]$Relative) {
    if ($ClientExe) {
        if ($Relative -eq 'fjord-vpn.exe') { return $ClientExe }
        $local = Join-Path $Project $Relative
        if (Test-Path -LiteralPath $local -PathType Leaf) { return $local }
    }
    return Join-Path $PayloadDir $Relative
}

function Publish-FjordBuild {
    $out = Join-Path $Project "builds\$deliveryVersion"
    $setupName = 'Fjord-Setup-x64.exe'
    if ((Get-Item -LiteralPath $ExePath).VersionInfo.ProductVersion -ne $deliveryVersion) {
        Fail 'Setup and client versions differ'
    }
    Move-Item -LiteralPath $ExePath -Destination $Staging
    New-Item -ItemType Directory -Force -Path "$out\cores" | Out-Null
    # Replace only the six managed files. Roll back if an executable is in use.
    $done = @()
    try {
        foreach ($rel in ($requiredPayloadFiles + $setupName)) {
            $src = Join-Path $Staging $rel
            $dst = Join-Path $out $rel
            $backup = Join-Path $BuildDir ("previous-" + $done.Count)
            if ([IO.File]::Exists($dst)) {
                [IO.File]::Replace($src, $dst, $backup)
            } else {
                [IO.File]::Move($src, $dst)
            }
            $done += @{ Path = $dst; Backup = $backup; Source = $src }
        }
    } catch {
        foreach ($entry in $done) {
            [IO.File]::Move($entry.Path, $entry.Source)
            if ([IO.File]::Exists($entry.Backup)) { [IO.File]::Move($entry.Backup, $entry.Path) }
        }
        throw
    }
    Write-Host "Client and Setup: $out"
}

# Safely quotes a single Win32 command-line argument (handles spaces and trailing backslashes).
function Format-Win32Arg([string]$Arg) {
    if ($null -eq $Arg) { return '""' }
    if ($Arg.Length -gt 0 -and $Arg -notmatch '[\s"]') { return $Arg }
    $escaped = $Arg -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

# Launches a GUI-subsystem (/target:winexe) executable synchronously with exact argument quoting.
function Invoke-WinExe([string]$FilePath, [string[]]$ArgList, [string]$WorkDir = $Root) {
    $quoted = @()
    foreach ($a in $ArgList) { $quoted += (Format-Win32Arg $a) }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = ($quoted -join ' ')
    $psi.WorkingDirectory = $WorkDir
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $code = $proc.ExitCode
    $proc.Dispose()
    return [PSCustomObject]@{
        ExitCode = $code
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

# Extracts the embedded Rust package version (e.g. 0.5.0-rc.2) from payload\fjord-vpn.exe.
function Resolve-DeliveryVersion([string]$ClientExe) {
    $vi = (Get-Item -LiteralPath $ClientExe).VersionInfo
    if (-not [string]::IsNullOrWhiteSpace($vi.ProductVersion) -and $vi.ProductVersion -ne '0.0.0.0') {
        return $vi.ProductVersion.Trim()
    }
    $bytes = [System.IO.File]::ReadAllBytes($ClientExe)
    $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
    # Match explicit UI version tag "vX.Y.Z(-rc.N)" embedded in fjord-gui binary (supports 0.x and 1.x+)
    $prefixed = [regex]::Matches($ascii, 'v(\d+\.\d+\.\d+(?:-(?:rc|beta|alpha)\.\d+)?)') |
        ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
    if (@($prefixed).Count -eq 1) {
        return @($prefixed)[0]
    }
    $bare = [regex]::Matches($ascii, '\d+\.\d+\.\d+-(?:rc|beta|alpha)\.\d+') |
        ForEach-Object { $_.Value } | Select-Object -Unique
    if (@($bare).Count -eq 1) {
        return @($bare)[0]
    }
    Fail "Could not unambiguously extract delivery version from $ClientExe"
}

if (-not (Test-Path -LiteralPath $CscPath)) { Fail "csc.exe not found at $CscPath" }
if (-not (Test-Path -LiteralPath $MakeCabPath)) { Fail "makecab.exe not found at $MakeCabPath" }
foreach ($f in @($SrcCore, $SrcInstall, $SrcUninst, $SrcUI, $IcoToolSrc, $SvgPath)) {
    if (-not (Test-Path -LiteralPath $f)) { Fail "source/asset file missing: $f" }
}
if (!$ClientExe -and !(Test-Path -LiteralPath $PayloadDir)) { Fail "payload directory missing: $PayloadDir" }

# --- 1. Verify input hashes -------------------------------------------------
$requiredPayloadFiles = @(
    'fjord-vpn.exe',
    'wintun.dll',
    'cores/wintun.dll',
    'cores/mihomo.exe',
    'cores/clash-rs.exe'
)
$payloadExpected = @{}   # relative payload path (lowercase, '/' separators) -> uppercase SHA-256
if (-not [string]::IsNullOrWhiteSpace($InputsCsv) -and (Test-Path -LiteralPath $InputsCsv)) {
    Write-Step "1/8 verify input hashes ($InputsCsv)"
    $rows = Import-Csv -LiteralPath $InputsCsv
    if ($null -eq $rows -or $rows.Count -eq 0) { Fail "INPUTS.csv has no rows" }
    foreach ($row in $rows) {
        $normRowPath = ($row.Path -replace '^\.[\\/]', '')
        $rel = ($normRowPath -replace '\\', '/')
        if ($rel.StartsWith('payload/')) {
            $subRel = $rel.Substring('payload/'.Length)
            $abs = Get-PayloadFile $subRel
        } elseif ($rel -eq 'assets/fjord.svg') {
            $abs = $SvgPath
        } else {
            $abs = Join-Path $Root $normRowPath
        }
        if (-not (Test-Path -LiteralPath $abs)) { Fail "input file missing: $($row.Path) ($abs)" }
        $actual = (Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash
        if ($actual -ne $row.SHA256.ToUpperInvariant()) {
            Fail ("hash mismatch: {0} expected {1} got {2}" -f $row.Path, $row.SHA256, $actual)
        }
        Write-Host ("PASS {0}  {1}" -f $row.Path, $actual.ToLowerInvariant())
        if ($rel.StartsWith('payload/')) {
            $payloadExpected[$rel.ToLowerInvariant()] = $actual
        }
    }
    if ($payloadExpected.Count -ne 5) { Fail "expected 5 payload files in INPUTS.csv, found $($payloadExpected.Count)" }
} else {
    Write-Step "1/8 compute input hashes (no INPUTS.csv)"
    foreach ($relFile in $requiredPayloadFiles) {
        $abs = Get-PayloadFile $relFile
        if (-not (Test-Path -LiteralPath $abs)) { Fail "required payload file missing: $abs" }
        $actual = (Get-FileHash -LiteralPath $abs -Algorithm SHA256).Hash
        $key = ('payload/' + $relFile).ToLowerInvariant()
        $payloadExpected[$key] = $actual
        Write-Host ("PASS {0}  {1}" -f $key, $actual.ToLowerInvariant())
    }
    $svgHash = (Get-FileHash -LiteralPath $SvgPath -Algorithm SHA256).Hash
    Write-Host ("PASS {0}  {1}" -f $SvgPath, $svgHash.ToLowerInvariant())
}

# --- 2. Stage payload & extract delivery version ----------------------------
Write-Step "2/8 stage payload & extract delivery version metadata"
$deliveryVersion = Resolve-DeliveryVersion (Get-PayloadFile 'fjord-vpn.exe')
if ($deliveryVersion -notmatch '^\d+\.\d+\.\d+(?:-[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*)?$') {
    Fail "Invalid delivery version: $deliveryVersion"
}
Write-Host ("PASS delivery version from payload\fjord-vpn.exe: {0}" -f $deliveryVersion)

New-Item -ItemType Directory -Path $BuildDir | Out-Null
try {
New-Item -ItemType Directory -Path $Staging -Force | Out-Null
foreach ($relFile in $requiredPayloadFiles) {
    $srcFile = Get-PayloadFile $relFile
    $dstFile = Join-Path $Staging ($relFile -replace '/', '\')
    $dstParent = Split-Path -Parent $dstFile
    if (-not (Test-Path -LiteralPath $dstParent)) { New-Item -ItemType Directory -Path $dstParent -Force | Out-Null }
    Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force
}

$fixedTime = [DateTime]::new(2026, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
$stagedFiles = Get-ChildItem -LiteralPath $Staging -Recurse -File
$stagedRel = @{}
$rawTotal = [int64]0
foreach ($f in $stagedFiles) {
    $f.LastWriteTimeUtc = $fixedTime
    $rel = 'payload/' + $f.FullName.Substring($Staging.Length + 1).Replace('\', '/')
    $stagedRel[$rel.ToLowerInvariant()] = $f.FullName
    $rawTotal += $f.Length
}
if ($stagedRel.Count -ne $payloadExpected.Count) {
    Fail "staging has $($stagedRel.Count) files, expected $($payloadExpected.Count)"
}
foreach ($key in $payloadExpected.Keys) {
    if (-not $stagedRel.ContainsKey($key)) { Fail "staging is missing payload file: $key" }
}
Write-Host ("PASS staged {0} files ({1} bytes raw)" -f $stagedRel.Count, $rawTotal)

# --- 3. Solid LZX:21 Cabinet + SHA-256 manifest + GeneratedMeta.cs ----------
$compression = if ($Quick) { 'uncompressed' } else { 'LZX:21' }
Write-Step "3/8 build $compression Cabinet (makecab.exe) and SHA-256 manifest"
$ordered = $stagedFiles | Sort-Object { $_.FullName.Substring($Staging.Length + 1) }
$manifestLines = [System.Collections.Generic.List[string]]::new()
foreach ($f in $ordered) {
    $rel = $f.FullName.Substring($Staging.Length + 1).Replace('\', '/')
    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($h -ne $payloadExpected["payload/$rel"]) { Fail "Input changed: $rel" }
    $manifestLines.Add("$h  $rel")
}
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllLines($HashPath, $manifestLines, $utf8NoBom)

# Run makecab inside $Staging using pure ASCII relative paths so Unicode/spaces in
# $PSScriptRoot never affect Win32 makecab DDF parsing. Place both wintun.dll copies
# consecutively so LZX:21's 2 MB sliding window deduplicates the second copy completely.
$ddfLines = @(
    '.OPTION EXPLICIT',
    '.Set CabinetNameTemplate=payload.cab',
    '.Set DiskDirectoryTemplate=.',
    '.Set CompressionType=LZX',
    '.Set CompressionMemory=21',
    '.Set Cabinet=ON',
    $(if ($Quick) { '.Set Compress=OFF' } else { '.Set Compress=ON' }),
    '.Set MaxDiskSize=0',
    '.Set UniqueFiles=OFF',
    '.Set InfFileName=setup.inf',
    '.Set RptFileName=setup.rpt',
    '.Set DestinationDir=',
    '"wintun.dll" "wintun.dll"',
    '.Set DestinationDir=cores',
    '"cores\wintun.dll" "wintun.dll"',
    '"cores\clash-rs.exe" "clash-rs.exe"',
    '"cores\mihomo.exe" "mihomo.exe"',
    '.Set DestinationDir=',
    '"fjord-vpn.exe" "fjord-vpn.exe"'
)
[System.IO.File]::WriteAllLines($DdfPath, $ddfLines, [System.Text.Encoding]::ASCII)

$cabPsi = New-Object System.Diagnostics.ProcessStartInfo
$cabPsi.FileName = $MakeCabPath
$cabPsi.Arguments = '/V0 /F ..\payload.ddf'
$cabPsi.WorkingDirectory = $Staging
$cabPsi.UseShellExecute = $false
$cabPsi.RedirectStandardOutput = $true
$cabPsi.RedirectStandardError = $true
$cabProc = [System.Diagnostics.Process]::Start($cabPsi)
$cabOutTask = $cabProc.StandardOutput.ReadToEndAsync()
$cabErrTask = $cabProc.StandardError.ReadToEndAsync()
$cabProc.WaitForExit()
$cabOut = $cabOutTask.GetAwaiter().GetResult()
$cabErr = $cabErrTask.GetAwaiter().GetResult()
if ($cabProc.ExitCode -ne 0) {
    Fail "makecab.exe failed (exit $($cabProc.ExitCode)): $cabOut $cabErr"
}
$cabProc.Dispose()

$stagedCab = Join-Path $Staging 'payload.cab'
if (-not (Test-Path -LiteralPath $stagedCab)) { Fail "makecab did not produce payload.cab" }
Move-Item -LiteralPath $stagedCab -Destination $CabPath -Force
Remove-Item -LiteralPath (Join-Path $Staging 'setup.inf') -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $Staging 'setup.rpt') -Force -ErrorAction SilentlyContinue

# Derive 4-part numeric FileVersion from SemVer (e.g. 0.5.0-rc.2 -> 0.5.0.2)
$numVer = '0.5.0.0'
if ($deliveryVersion -match '^(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z]+\.(\d+))?') {
    $p4 = if ($Matches[4]) { $Matches[4] } else { '0' }
    $numVer = "$($Matches[1]).$($Matches[2]).$($Matches[3]).$p4"
}
$metaCs = @"
using System.Reflection;

[assembly: AssemblyTitle("Fjord VPN Setup")]
[assembly: AssemblyDescription("Fjord VPN Per-User Installer for Windows x64")]
[assembly: AssemblyCompany("Fjord VPN")]
[assembly: AssemblyProduct("Fjord VPN")]
[assembly: AssemblyVersion("$numVer")]
[assembly: AssemblyFileVersion("$numVer")]
[assembly: AssemblyInformationalVersion("$deliveryVersion")]

namespace FjordSetup
{
    internal static class DeliveryMetadata
    {
        public const string AppVersion = "$deliveryVersion";
        public const long TotalPayloadBytes = ${rawTotal}L;
    }
}
"@
[System.IO.File]::WriteAllText($MetaCsPath, $metaCs, $utf8NoBom)

$cabBytes = (Get-Item -LiteralPath $CabPath).Length
Write-Host ("PASS $compression CAB: {0} bytes ({1:N2} MB, {2:N1}% of raw), manifest: {3} entries" -f $cabBytes, ($cabBytes / 1MB), (100.0 * $cabBytes / $rawTotal), $manifestLines.Count)

# --- 4. Icon: SVG -> multi-size ICOs ----------------------------------------
Write-Step "4/8 generate Fjord fox icons (assets\fjord.svg -> build\fjord.ico + fjord-uninst.ico)"
$cscIcoArgs = @(
    '/codepage:65001',
    '/nologo',
    '/target:exe',
    '/platform:x64',
    '/optimize+',
    ('/out:' + $IcoToolExe),
    '/r:System.dll',
    '/r:System.Drawing.dll',
    $IcoToolSrc
)
& $CscPath $cscIcoArgs
if ($LASTEXITCODE -ne 0) { Fail "icotool compilation failed (csc exit code $LASTEXITCODE)" }

& $IcoToolExe $SvgPath $IcoPath '256,128,64,48,32,16'
if ($LASTEXITCODE -ne 0) { Fail "main icon generation failed (exit $LASTEXITCODE)" }
& $IcoToolExe $SvgPath $UninstIcoPath '64,48,32,16'
if ($LASTEXITCODE -ne 0) { Fail "uninstaller icon generation failed (exit $LASTEXITCODE)" }

$icoInfo = Get-Item -LiteralPath $IcoPath
$uninstIcoInfo = Get-Item -LiteralPath $UninstIcoPath
if ($icoInfo.Length -lt 1000 -or $uninstIcoInfo.Length -lt 1000) { Fail "generated icon looks empty" }
Write-Host ("PASS icons: main {0} bytes, uninstaller {1} bytes" -f $icoInfo.Length, $uninstIcoInfo.Length)

# --- 5. Compile standalone uninstall.exe + dist\Fjord-Setup-x64.exe ---------
Write-Step "5/8 compile local uninstall.exe and dist\Fjord-Setup-x64.exe (x64, winexe)"
$cscUninstArgs = @(
    '/codepage:65001',
    '/nologo',
    '/target:winexe',
    '/platform:x64',
    '/optimize+',
    ('/out:' + $UninstExe),
    '/r:System.dll',
    '/r:System.Core.dll',
    '/r:System.Windows.Forms.dll',
    '/r:System.Drawing.dll',
    ('/win32icon:' + $UninstIcoPath),
    ('/resource:' + $HashPath + ',fjord.payload.sha256'),
    $MetaCsPath,
    $SrcCore,
    $SrcInstall,
    $SrcUninst
)
& $CscPath $cscUninstArgs
if ($LASTEXITCODE -ne 0) { Fail "uninstall.exe compilation failed (csc exit code $LASTEXITCODE)" }

New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
$cscSetupArgs = @(
    '/codepage:65001',
    '/nologo',
    '/target:winexe',
    '/platform:x64',
    '/optimize+',
    ('/out:' + $ExePath),
    '/r:System.dll',
    '/r:System.Core.dll',
    '/r:System.Windows.Forms.dll',
    '/r:System.Drawing.dll',
    ('/win32icon:' + $IcoPath),
    ('/resource:' + $CabPath + ',fjord.payload.cab'),
    ('/resource:' + $HashPath + ',fjord.payload.sha256'),
    ('/resource:' + $UninstExe + ',fjord.uninstall.exe'),
    $MetaCsPath,
    $SrcCore,
    $SrcInstall,
    $SrcUI
)
& $CscPath $cscSetupArgs
if ($LASTEXITCODE -ne 0) { Fail "Fjord-Setup-x64.exe compilation failed (csc exit code $LASTEXITCODE)" }
$cscVersion = (Get-Item -LiteralPath $CscPath).VersionInfo.FileVersion
Write-Host ("PASS compiled: uninstall.exe ({0} bytes) + {1} (csc {2})" -f (Get-Item -LiteralPath $UninstExe).Length, $ExePath, $cscVersion)

if ($Quick) {
    Write-Host "Local Setup only (no release QA)"
    Publish-FjordBuild
    return
}

# --- 6. Composition verification (no installation, path with spaces) --------
Write-Step "6/8 verify composition in isolated dir with spaces (no installation)"
if (Test-Path -LiteralPath $VerifyDir) { Remove-Item -LiteralPath $VerifyDir -Recurse -Force }
$verifyRes = Invoke-WinExe -FilePath $ExePath -ArgList @('--verify', $VerifyDir)
if ($verifyRes.ExitCode -ne 0) {
    Fail "embedded payload verification failed (exit $($verifyRes.ExitCode)): $($verifyRes.StdErr)"
}

$extracted = Get-ChildItem -LiteralPath $VerifyDir -Recurse -File
$extractedRel = @{}
foreach ($f in $extracted) {
    $rel = 'payload/' + $f.FullName.Substring($VerifyDir.Length + 1).Replace('\', '/')
    $extractedRel[$rel.ToLowerInvariant()] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
}
if ($extractedRel.Count -ne $payloadExpected.Count) {
    Fail "extracted $($extractedRel.Count) files, expected $($payloadExpected.Count)"
}
foreach ($key in $payloadExpected.Keys) {
    if (-not $extractedRel.ContainsKey($key)) { Fail "extracted payload is missing: $key" }
    if ($extractedRel[$key] -ne $payloadExpected[$key]) {
        Fail ("extracted hash mismatch: {0} expected {1} got {2}" -f $key, $payloadExpected[$key], $extractedRel[$key])
    }
    Write-Host ("PASS extracted {0}  {1}" -f $key, $extractedRel[$key].ToLowerInvariant())
}
Remove-Item -LiteralPath $VerifyDir -Recurse -Force

# --- 7. Install-logic self-test (isolated, no system changes) ---------------
Write-Step "7/8 install-logic self-test T1..T6 in isolated dir (FileStore, zero host registry/shortcut changes)"
if (Test-Path -LiteralPath $SelfTestDir) { Remove-Item -LiteralPath $SelfTestDir -Recurse -Force }
$stRes = Invoke-WinExe -FilePath $ExePath -ArgList @('--selftest', $SelfTestDir)
$resultFile = Join-Path $SelfTestDir 'result.txt'
if (Test-Path -LiteralPath $resultFile) {
    foreach ($line in (Get-Content -LiteralPath $resultFile -Encoding UTF8)) { Write-Host $line }
}
if ($stRes.ExitCode -ne 0) {
    Fail "install-logic self-test failed (EXE exit code $($stRes.ExitCode)): $($stRes.StdErr)"
}
Remove-Item -LiteralPath $SelfTestDir -Recurse -Force
Write-Host "PASS self-test: T1..T6 all passed"

# --- 8. Result --------------------------------------------------------------
Write-Step "8/8 result"
$exeHash = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash
Publish-FjordBuild
$exeInfo = Get-Item -LiteralPath (Join-Path $Project "builds\$deliveryVersion\Fjord-Setup-x64.exe")
Write-Host ("Version    : {0} (FileVersion {1})" -f $deliveryVersion, $exeInfo.VersionInfo.FileVersion)
Write-Host ("EXE size   : {0} bytes ({1:N2} MB)" -f $exeInfo.Length, ($exeInfo.Length / 1MB))
Write-Host ("EXE SHA256 : {0}" -f $exeHash.ToLowerInvariant())
Write-Host ("Payload raw: {0} bytes -> LZX:21 CAB {1} bytes ({2:N1}% of raw)" -f $rawTotal, $cabBytes, (100.0 * $cabBytes / $rawTotal))
Write-Host "BUILD OK"
} finally {
    $temp = Get-Item -LiteralPath $BuildDir
    if ($temp.Parent.FullName -eq $WorkRoot -and $temp.Name -match '^setup-[0-9a-f]{32}$' -and
        !($temp.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Remove-Item -LiteralPath $temp.FullName -Recurse -Force
    }
}
