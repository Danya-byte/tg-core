@echo off
chcp 65001 >nul
title tg-native (calls)
cd /d "%~dp0"

REM Voice/video call desync needs Administrator + WinDivert.dll + WinDivert64.sys.
REM This script self-elevates via UAC and runs tg-native with -calls -cover.

net session >nul 2>&1
if errorlevel 1 (
  echo Requesting Administrator rights...
  powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
  exit /b
)

if not exist "WinDivert.dll" echo [!] WinDivert.dll not found next to the exe - calls won't work.
echo Running tg-native with call desync (Administrator). Close window to stop.
tg-native.exe -port 2443 -cover -calls
pause
