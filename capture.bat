@echo off
chcp 65001 >nul
title tg-native fingerprint capture
cd /d "%~dp0"

set "cport=2444"
if not "%~1"=="" set "cport=%~1"

echo Capturing your browser's TLS fingerprint on port %cport%.
echo.
echo   1) Keep this window open.
echo   2) Open  https://localhost:%cport%  in the browser you use for Telegram Web.
echo   3) Accept the certificate warning.
echo.
echo It saves the fingerprint and exits by itself.
echo.
tg-native.exe -capture %cport%
pause
