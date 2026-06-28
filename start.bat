@echo off
chcp 65001 >nul
title tg-native launcher
cd /d "%~dp0"

:menu
cls
echo ================================================================
echo                     tg-native  -  launcher
echo ================================================================
echo.
if not exist "tg-native.exe" (
  echo   [!] tg-native.exe not found in this folder.
  echo       Run option [8] to build it ^(requires Go^), or drop the
  echo       prebuilt tg-native.exe next to this script.
  echo.
)
echo   1^) Capture browser fingerprint   ^(do this ONCE, first run^)
echo   2^) Run  - local only             ^(127.0.0.1, visible window^)
echo   3^) Run  - local + cover traffic  ^(better masking^)
echo   4^) Run  - LAN / remote clients   ^(0.0.0.0^)
echo   5^) Run  - hidden in background   ^(no window, logs to file^)
echo   6^) Run  - with call desync       ^(needs Admin + WinDivert.dll^)
echo   7^) Stop tg-native
echo   8^) Build tg-native.exe           ^(requires Go^)
echo   0^) Exit
echo.
set "choice="
set /p "choice=Select: "

if "%choice%"=="1" goto capture
if "%choice%"=="2" goto runlocal
if "%choice%"=="3" goto runcover
if "%choice%"=="4" goto runlan
if "%choice%"=="5" goto runhidden
if "%choice%"=="6" goto runcalls
if "%choice%"=="7" goto stop
if "%choice%"=="8" goto build
if "%choice%"=="0" goto :eof
goto menu

:capture
echo.
set "cport=2444"
set /p "cport=Capture port [2444]: "
echo Opening capture server. Now open  https://localhost:%cport%  in your browser,
echo accept the certificate warning, then come back here. It exits automatically.
tg-native.exe -capture %cport%
echo.
pause
goto menu

:runlocal
echo.
call :checkrunning || goto menu
call :askport
echo Starting (local only). Close this window or press Ctrl+C to stop.
tg-native.exe -port %port%
pause
goto menu

:runcover
echo.
call :checkrunning || goto menu
call :askport
set "ftd="
set /p "ftd=fake-TLS masking domain (optional, e.g. www.microsoft.com): "
if defined ftd (
  tg-native.exe -port %port% -cover -fake-tls-domain "%ftd%"
) else (
  tg-native.exe -port %port% -cover
)
pause
goto menu

:runlan
echo.
call :checkrunning || goto menu
call :askport
echo Listening on 0.0.0.0 - reachable from your LAN / the internet.
echo Make sure the port is forwarded / firewall-allowed if you want remote access.
tg-native.exe -host 0.0.0.0 -port %port% -cover
pause
goto menu

:runhidden
echo.
call :checkrunning || goto menu
echo Launching hidden (no console). Logs go to %%APPDATA%%\tg-native\tg-native.log
wscript.exe "%~dp0run-hidden.vbs"
echo Started in background. Use option [7] to stop.
pause
goto menu

:runcalls
echo.
echo Call desync needs Administrator rights and WinDivert.dll + WinDivert64.sys
echo in this folder. Elevating...
call :checkrunning || goto menu
call :askport
powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~dp0tg-native.exe' -ArgumentList '-port','%port%','-cover','-calls'"
echo If a UAC prompt appeared, accept it. A new (admin) window will run tg-native.
pause
goto menu

:stop
echo.
taskkill /IM tg-native.exe /F >nul 2>&1
echo tg-native stopped.
pause
goto menu

:build
echo.
call :findgo
if not defined GO (
  echo [!] Go not found in PATH or common locations. Get it at https://go.dev/dl/
  pause
  goto menu
)
echo Using Go: %GO%
echo Building tg-native.exe ...
"%GO%" build -o tg-native.exe .
if errorlevel 1 ( echo Build FAILED. ) else ( echo Build OK -^> tg-native.exe )
pause
goto menu

:findgo
set "GO="
for /f "delims=" %%i in ('where go 2^>nul') do if not defined GO set "GO=%%i"
if defined GO exit /b 0
for %%p in ("%ProgramFiles%\Go\bin\go.exe" "%LOCALAPPDATA%\Programs\Go\bin\go.exe" "C:\Go\bin\go.exe") do (
  if exist "%%~p" set "GO=%%~p" & exit /b 0
)
for /f "delims=" %%d in ('dir /b /ad /o-n "%USERPROFILE%\sdk\go*" 2^>nul') do (
  if exist "%USERPROFILE%\sdk\%%d\bin\go.exe" set "GO=%USERPROFILE%\sdk\%%d\bin\go.exe" & exit /b 0
)
exit /b 0

:askport
set "port=2443"
set /p "port=Listen port [2443]: "
exit /b 0

:checkrunning
tasklist /FI "IMAGENAME eq tg-native.exe" 2>nul | find /I "tg-native.exe" >nul
if errorlevel 1 exit /b 0
echo.
echo   [!] tg-native is ALREADY running. Starting another one on the same
echo       port will fail (and no proxy link will be shown).
echo.
set "kill="
set /p "kill=Stop the running instance now? [y/N]: "
if /I "%kill%"=="y" (
  taskkill /IM tg-native.exe /F >nul 2>&1
  echo   Stopped. Continuing...
  exit /b 0
)
echo   Left it running. Tip: use a different port, or pick [7] Stop first.
pause
exit /b 1
