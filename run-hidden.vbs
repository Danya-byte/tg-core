' Launches tg-native.exe with no console window, logging to %APPDATA%\tg-native.
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
exe = fso.GetParentFolderName(WScript.ScriptFullName) & "\tg-native.exe"
logdir = sh.ExpandEnvironmentStrings("%APPDATA%") & "\tg-native"
If Not fso.FolderExists(logdir) Then fso.CreateFolder(logdir)
sh.Run """" & exe & """ -port 2443 -log """ & logdir & "\tg-native.log""", 0, False
