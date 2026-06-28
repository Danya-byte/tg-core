@echo off
chcp 65001 >nul
title tg-native build
cd /d "%~dp0"

call :findgo
if not defined GO (
  echo [!] Go was not found in PATH or common locations.
  echo     Download it from https://go.dev/dl/ then re-run this script.
  pause
  exit /b 1
)

echo Using Go: %GO%
echo Building tg-native.exe ...
"%GO%" build -o tg-native.exe .
if errorlevel 1 (
  echo Build FAILED.
  pause
  exit /b 1
)
echo Build OK  -^>  %~dp0tg-native.exe
pause
exit /b 0

:findgo
REM 1) PATH
set "GO="
for /f "delims=" %%i in ('where go 2^>nul') do if not defined GO set "GO=%%i"
if defined GO exit /b 0
REM 2) standard installers
for %%p in ("%ProgramFiles%\Go\bin\go.exe" "%LOCALAPPDATA%\Programs\Go\bin\go.exe" "C:\Go\bin\go.exe") do (
  if exist "%%~p" set "GO=%%~p" & exit /b 0
)
REM 3) JetBrains / "go install golang.org/dl" SDKs in %USERPROFILE%\sdk\go*\bin
for /f "delims=" %%d in ('dir /b /ad /o-n "%USERPROFILE%\sdk\go*" 2^>nul') do (
  if exist "%USERPROFILE%\sdk\%%d\bin\go.exe" set "GO=%USERPROFILE%\sdk\%%d\bin\go.exe" & exit /b 0
)
exit /b 0
