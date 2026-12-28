@echo off
setlocal
set "SLINT_BACKEND=winit-software"
set "FJORD_EXE=%~dp0fjord-vpn.exe"
if not exist "%FJORD_EXE%" set "FJORD_EXE=%~dp0target\release\fjord-vpn.exe"
powershell.exe -NoProfile -Command "Start-Process -FilePath $env:FJORD_EXE -WorkingDirectory (Split-Path -LiteralPath $env:FJORD_EXE) -Verb RunAs"
