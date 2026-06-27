@echo off
del "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\tg-native.lnk" 2>nul
taskkill /IM tg-native.exe /F >nul 2>&1
echo Autostart removed and tg-native stopped.
pause
