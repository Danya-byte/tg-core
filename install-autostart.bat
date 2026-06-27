@echo off
set "VBS=%~dp0run-hidden.vbs"
set "LNK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\tg-native.lnk"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%LNK%'); $s.TargetPath='wscript.exe'; $s.Arguments='\"%VBS%\"'; $s.WindowStyle=7; $s.Save()"
echo Autostart installed (runs hidden at logon): "%LNK%"
echo Starting now...
wscript.exe "%VBS%"
echo Done. tg-native is running in the background.
pause
