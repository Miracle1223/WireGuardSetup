@echo off
setlocal

if "%~1"=="" goto usage
if "%~2"=="" goto usage

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0vpn-benchmark.ps1" -ServerName "%~1" -SpeedtestServerId "%~2"
exit /b %errorlevel%

:usage
echo Usage: %~nx0 SERVER_NAME SPEEDTEST_SERVER_ID
echo Example: %~nx0 W-Kansas-1 12345
exit /b 2
