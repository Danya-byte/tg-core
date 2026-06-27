@echo off
title tg-native
cd /d "%~dp0"
echo Starting tg-native (visible). Close this window to stop.
tg-native.exe -port 2443
pause
