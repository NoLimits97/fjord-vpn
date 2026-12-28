$ErrorActionPreference = 'Stop'
$exe = $env:FJORD_DESKTOP_EXE
$dir = [IO.Path]::GetDirectoryName($exe)
if ($env:FJORD_DESKTOP_ACTION -eq 'shortcut') {
    $desktop = [Environment]::GetFolderPath('DesktopDirectory')
    $destination = Join-Path $desktop 'Fjord VPN (Admin).lnk'
    $tmp = Join-Path $desktop ([guid]::NewGuid().ToString('N') + '.lnk')
    try {
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($tmp)
        $link.TargetPath = $exe
        $link.WorkingDirectory = $dir
        $link.IconLocation = "$exe,0"
        $link.Save()
        # Shell Link Header, LinkFlags.RunAsUser (0x2000). Keep the standard UAC prompt.
        $bytes = [IO.File]::ReadAllBytes($tmp)
        if ($bytes.Length -lt 76 -or $bytes[0] -ne 76) { throw 'Invalid shortcut' }
        $bytes[21] = $bytes[21] -bor 0x20
        [IO.File]::WriteAllBytes($tmp, $bytes)
        [IO.File]::Move($tmp, $destination)
    } finally {
        if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
    }
    exit 0
}
if ($env:FJORD_DESKTOP_ACTION -ne 'standard') { throw 'Unknown desktop action' }
$id = $env:FJORD_DESKTOP_REQUEST
$windows = (New-Object -ComObject Shell.Application).Windows()
$location = [object][int]0
$root = [object][int]0
$hwnd = 0
$desktop = $windows.FindWindowSW([ref]$location, [ref]$root, 8, [ref]$hwnd, 1)
$desktop.Document.Application.ShellExecute($exe, "--fjord-standard=$id", $dir, 'open', 1)
for ($i=0; $i -lt 60; $i++) {
    $ready = $null
    if ([Threading.EventWaitHandle]::TryOpenExisting("Local\FjordStandard-$id", [ref]$ready)) {
        $ready.Dispose()
        exit 0
    }
    Start-Sleep -Milliseconds 100
}
throw 'The standard process did not start'
