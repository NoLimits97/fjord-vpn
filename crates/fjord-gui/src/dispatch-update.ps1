$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
# Ask the desktop shell to start a fresh copy under the interactive user's
# normal token. Only a PID, random request ID and validated version cross UAC.
$parent = Get-Process -Id ([int]$env:FJORD_UPDATE_PARENT)
if ($parent.Path -ne $env:FJORD_UPDATE_TARGET) { throw 'Invalid update request' }
$dir = [IO.Path]::GetDirectoryName($parent.Path)
$prefix = Join-Path $dir ('fjord-update-' + $env:FJORD_UPDATE_ID)
$windows = (New-Object -ComObject Shell.Application).Windows()
$location = [object][int]0
$root = [object][int]0
$hwnd = 0
$desktop = $windows.FindWindowSW([ref]$location, [ref]$root, 8, [ref]$hwnd, 1)
$arguments = '--fjord-update=' + $parent.Id + ':' + $env:FJORD_UPDATE_ID + ':' + $env:FJORD_RELEASE_TAG
# Bind the worker to a live, user-initiated request without writing a script to disk.
$requestName = 'Local\FjordUpdate-' + $parent.Id + '-' + $env:FJORD_UPDATE_ID + '-' + $env:FJORD_RELEASE_TAG
$request = [Threading.EventWaitHandle]::new($true, [Threading.EventResetMode]::ManualReset, $requestName)
$desktop.Document.Application.ShellExecute($parent.Path, $arguments, $dir, 'open', 0)

# The GUI watches the verified marker. Keep its error pipe and request alive.
while (!$parent.HasExited) {
    if ([IO.File]::Exists($prefix + '.failed')) {
        [Console]::Error.WriteLine([IO.File]::ReadAllText($prefix + '.failed'))
        exit 1
    }
    Start-Sleep -Milliseconds 250
}
