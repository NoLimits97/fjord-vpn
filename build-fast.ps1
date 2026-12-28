# -Setup remains accepted for existing callers. Both modes now package the client.
[CmdletBinding()]
param([switch]$Setup, [switch]$Release)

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
    if ($Release) {
        cargo build --locked --release -p fjord-gui --bin fjord-vpn --target-dir target
        $profile = 'release'
    } else {
        cargo rustc --locked -p fjord-gui --bin fjord-vpn --target-dir target -- -C debuginfo=0 -C debug-assertions=off -C strip=symbols
        $profile = 'debug'
    }
    if ($LASTEXITCODE) { throw 'Fjord GUI compilation failed' }

    $client = Join-Path $PSScriptRoot "target\$profile\fjord-vpn.exe"
    & "$PSScriptRoot\installer\build.ps1" -Quick:(!$Release) -ClientExe $client
    if ($LASTEXITCODE) { throw 'Setup build failed' }
    Write-Host ("Local build finished in {0:N1}s" -f $timer.Elapsed.TotalSeconds)
} finally {
    Pop-Location
    $env:Path = $oldPath
}
