$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The update worker must run with standard user rights.'
}
$target = $env:FJORD_UPDATE_TARGET
$url = $env:FJORD_RELEASE_URL
$token = $env:FJORD_UPDATE_ID
$parent = Get-Process -Id ([int]$env:FJORD_UPDATE_PARENT)
if ($token -notmatch '^[a-f0-9]{32}$' -or $parent.Path -ne $target) { throw 'Invalid update request' }
$guiId = [int]$env:FJORD_UPDATE_GUI
if ($guiId -ne $parent.Id) {
    $requestName = 'Local\FjordUpdate-' + $guiId + '-' + $token + '-' + $env:FJORD_RELEASE_TAG
    $request = [Threading.EventWaitHandle]::OpenExisting($requestName, [Security.AccessControl.EventWaitHandleRights]::Synchronize)
    if (!$request.WaitOne(0) -or (Get-Process -Id $guiId).ProcessName -ne $parent.ProcessName) {
        throw 'Invalid Fjord process'
    }
}
$expected = $env:FJORD_SETUP_SHA256
$size = [long]$env:FJORD_SETUP_SIZE
if ($expected -notmatch '^[0-9a-f]{64}$' -or $size -le 0 -or $size -gt 256MB) {
    throw 'Invalid installer metadata'
}

# Download in a fresh per-user directory. Never replace the running client.
$dir = Join-Path ([IO.Path]::GetTempPath()) ('FjordSetup-' + [Guid]::NewGuid().ToString('N'))
$setup = Join-Path $dir 'Fjord-Setup-x64.exe'
$null = [IO.Directory]::CreateDirectory($dir)
$process = $null
$started = $null
try {
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $setup -TimeoutSec 135
    # Hold a read-only share through process creation so the verified bytes
    # cannot be overwritten or removed between hashing and launch.
    $stream = [IO.File]::Open($setup, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -ne $size) { throw 'Incorrect installer size' }
        $actual = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        if ($actual -ne $expected) { throw 'Installer SHA-256 mismatch' }
        if ($parent.HasExited -or !(Get-Process -Id $guiId -ErrorAction SilentlyContinue)) {
            throw 'Update was cancelled'
        }
        $info = [Diagnostics.ProcessStartInfo]::new($setup)
        $info.WorkingDirectory = $dir
        $info.UseShellExecute = $false
        $process = [Diagnostics.Process]::Start($info)
    } finally {
        $stream.Dispose()
    }
    if (!$process.WaitForInputIdle(15000) -or $process.HasExited) {
        throw 'Setup did not open'
    }
    $name = 'Local\FjordSetupStarted-' + $token
    $started = [Threading.EventWaitHandle]::new($true, [Threading.EventResetMode]::ManualReset, $name)
    $process.WaitForExit()
} finally {
    if ($started) { $started.Dispose() }
    if ($process) { $process.Dispose() }
    Remove-Item -LiteralPath $setup -Force -ErrorAction SilentlyContinue
    try { [IO.Directory]::Delete($dir) } catch { }
}
