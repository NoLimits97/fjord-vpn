$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Install-FjordFile($SourceFile, $DestinationFile, $BackupFile) {
    for ($attempt = 0; ; $attempt++) {
        try {
            [IO.File]::Replace($SourceFile, $DestinationFile, $BackupFile)
            return
        } catch {
            if ($attempt -ge 6 -or !(Test-Path -LiteralPath $SourceFile -PathType Leaf)) { throw }
            Start-Sleep -Milliseconds 250
        }
    }
}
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
$dir = [IO.Path]::GetDirectoryName($target)
$prefix = Join-Path $dir ('fjord-update-' + $token)
$stage = $prefix + '.exe'
$backup = $prefix + '.previous'
$ready = $prefix + '.ready'
$verified = $prefix + '.verified'
$child = $null
try {
    $sum = Invoke-WebRequest -UseBasicParsing -Uri ($url + '.sha256') -TimeoutSec 30
    $text = if ($sum.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($sum.Content) } else { [string]$sum.Content }
    $expected = ($text.TrimStart([char]0xFEFF).Trim() -split '\s+')[0]
    if ($expected -notmatch '^[0-9a-f]{64}$') { throw 'Invalid checksum' }
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $stage -TimeoutSec 120
    if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $expected) { throw 'Invalid download' }
    if ($parent.HasExited -or !(Get-Process -Id $guiId -ErrorAction SilentlyContinue)) { throw 'Update was cancelled' }
    [IO.File]::WriteAllText($verified, $token)
    if (-not $parent.WaitForExit(30000)) { throw 'Fjord did not exit' }
    # The elevated GUI owns the VPN session. A standard-user worker cannot
    # reliably open its process handle, so wait for the PID to disappear.
    if ($guiId -ne $parent.Id) {
        for ($i = 0; Get-Process -Id $guiId -ErrorAction SilentlyContinue; $i++) {
            if ($i -ge 120) { throw 'Fjord GUI did not exit' }
            Start-Sleep -Milliseconds 250
        }
    }
    if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $expected) { throw 'Stage changed' }
    Install-FjordFile $stage $target $backup
    try {
        $env:FJORD_UPDATE_HANDSHAKE = $token
        $child = Start-Process -FilePath $target -WorkingDirectory $dir -PassThru
        for ($i = 0; $i -lt 180; $i++) {
            if ($child.HasExited) { break }
            if ([IO.File]::Exists($ready) -and [IO.File]::ReadAllText($ready) -eq [string]$child.Id) {
                Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
                return
            }
            Start-Sleep -Milliseconds 250
        }
        throw 'Startup not confirmed'
    } catch {
        if ($child -and -not $child.HasExited) { $child.Kill(); $child.WaitForExit() }
        $env:FJORD_UPDATE_HANDSHAKE = $null
        # Windows PowerShell 5.1 binds $null to an empty path. The stage
        # was consumed above, so reuse it for the rejected executable.
        Install-FjordFile $backup $target $stage
        Start-Process -FilePath $target -WorkingDirectory $dir
        throw
    }
} finally {
    Remove-Item -LiteralPath $stage,$verified,$ready -Force -ErrorAction SilentlyContinue
}
