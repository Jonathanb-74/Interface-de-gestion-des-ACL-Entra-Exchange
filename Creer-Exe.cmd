@echo off
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0Creer-Exe.ps1" %*
echo.
pause
