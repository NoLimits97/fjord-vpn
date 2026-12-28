# Local builds only. Reuse Cargo's dev dependency cache and compile just the GUI.
[CmdletBinding()]
param([switch]$Setup)

$ErrorActionPreference = 'Stop'
$timer = [Diagnostics.Stopwatch]::StartNew()
$oldPath = $env:Path
Push-Location -LiteralPath $PSScriptRoot
try {
    if (!(Get-Command cargo -ErrorAction SilentlyContinue)) {
        $bin = Join-Path $HOME '.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin'
        if (!(Test-Path -LiteralPath "$bin\cargo.exe")) { throw 'Install Rust stable for Windows x64 (MSVC).' }
        $env:Path = "$bin;$oldPath"
    }
    # Flags after -- only affect this binary. The Windows GUI subsystem is
    # selected by cfg(not(debug_assertions)), as it is in a release build.
    cargo rustc --locked -p fjord-gui --bin fjord-vpn --target-dir target -- -C debuginfo=0 -C debug-assertions=off -C strip=symbols
    if ($LASTEXITCODE) { throw 'Fjord GUI compilation failed' }

    $out = Join-Path $PSScriptRoot 'target\quick'
    $payload = Join-Path $out 'payload'
    New-Item -ItemType Directory -Force -Path "$payload\cores" | Out-Null
    Copy-Item -LiteralPath 'target\debug\fjord-vpn.exe' -Destination $payload -Force
    foreach ($rel in @('wintun.dll', 'cores\wintun.dll', 'cores\mihomo.exe', 'cores\clash-rs.exe')) {
        $src = Join-Path $PSScriptRoot $rel
        if (!(Test-Path -LiteralPath $src)) { $src = Join-Path "$PSScriptRoot\installer\payload" $rel }
        if (!(Test-Path -LiteralPath $src)) {
            if ($Setup) { throw "Missing $rel (see docs/BUILD.md)" }
            Write-Warning "Missing $rel. Some VPN features will be unavailable."
            continue
        }
        $dest = Join-Path $payload $rel
        $file = Get-Item -LiteralPath $src
        $copy = Get-Item -LiteralPath $dest -ErrorAction SilentlyContinue
        if (!$copy -or $copy.Length -ne $file.Length -or $copy.LastWriteTimeUtc -ne $file.LastWriteTimeUtc) {
            Copy-Item -LiteralPath $src -Destination $dest -Force
        }
    }
    Write-Host "Local client: $payload\fjord-vpn.exe"
    if ($Setup) {
        & "$PSScriptRoot\installer\build.ps1" -Quick -PayloadDir $payload
        if ($LASTEXITCODE) { throw 'Local Setup build failed' }
    }
    Write-Host ("Local build finished in {0:N1}s" -f $timer.Elapsed.TotalSeconds)
} finally {
    Pop-Location
    $env:Path = $oldPath
}
