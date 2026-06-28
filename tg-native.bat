@echo off
chcp 65001 >nul
setlocal EnableExtensions
title tg-native
cd /d "%~dp0"

REM ====================================================================
REM  tg-native - all-in-one: build (if needed) -> capture -> run.
REM  Just double-click this file. Everything else is automatic.
REM ====================================================================

set "EXE=%~dp0tg-native.exe"
set "PORT=2443"
set "CAPPORT=2444"
set "FP=%APPDATA%\tg-native\fingerprint.bin"

echo ================================================================
echo                          tg-native
echo            https://github.com/Danya-byte/tg-core
echo ================================================================
echo.

REM --- 1) make sure we have a real exe -------------------------------
call :need_exe || goto :fail

REM --- 2) make sure we have a browser fingerprint --------------------
if not exist "%FP%" (
  echo [step 2/3] No browser fingerprint yet - capturing it once.
  echo            Your browser will open and show a security warning - that is NORMAL.
  echo            Just let it load once; this window finishes by itself.
  echo.
  "%EXE%" -capture %CAPPORT%
  echo.
  if not exist "%FP%" (
    echo [!] Fingerprint was not captured. Falling back to the built-in one.
    echo     You can retry later by deleting "%FP%" and running this again.
    echo.
  ) else (
    echo [ok] Fingerprint saved.
    echo.
  )
) else (
  echo [step 2/3] Browser fingerprint already present - skipping capture.
  echo.
)

REM --- 3) free the port, then run -----------------------------------
echo [step 3/3] Starting the proxy on port %PORT% ...
tasklist /FI "IMAGENAME eq tg-native.exe" 2>nul | find /I "tg-native.exe" >nul
if not errorlevel 1 (
  echo            An old tg-native instance is running - stopping it first.
  taskkill /IM tg-native.exe /F >nul 2>&1
  REM give the OS a moment to release the socket
  ping -n 2 127.0.0.1 >nul
)
echo.
echo  Read the banner below: copy the  tg://proxy?...  link into Telegram
echo  (Settings - Data and Storage - Proxy), or just click it.
echo  Close this window or press Ctrl+C to stop.
echo ----------------------------------------------------------------
echo.
"%EXE%" -port %PORT% -cover
echo.
echo tg-native stopped.
pause
exit /b 0

REM ====================================================================
:need_exe
if exist "%EXE%" (
  REM sanity: a real PE starts with "MZ"; reject a corrupt/0-byte file
  set "MZ="
  for /f "usebackq" %%a in (`powershell -NoProfile -Command "$b=[System.IO.File]::ReadAllBytes('%EXE%'); if($b.Length -ge 2 -and $b[0]-eq77 -and $b[1]-eq90){'MZ'}" 2^>nul`) do set "MZ=%%a"
  if defined MZ exit /b 0
  echo [!] tg-native.exe looks corrupt - rebuilding.
)
echo [step 1/3] Building tg-native.exe ...
call :findgo
if not defined GO (
  echo [!] tg-native.exe is missing and Go was not found to build it.
  echo     Either put a prebuilt tg-native.exe next to this script,
  echo     or install Go from https://go.dev/dl/ and run this again.
  exit /b 1
)
echo            Using Go: %GO%
"%GO%" build -o "%EXE%" .
if errorlevel 1 (
  echo [!] Build FAILED.
  exit /b 1
)
echo [ok] Built tg-native.exe
echo.
exit /b 0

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

:fail
echo.
echo Something went wrong above. Read the message, fix it, and run again.
pause
exit /b 1
