@echo off
rem Guest-side repair, run from the interactive desktop (Win+R) when the OEM
rem hook never wrote C:\OEM\setup.done. It enables WinRM/RDP and registers the
rem interactive runner task, logging every step to \\host.lan\Data\fix-setup.log.
rem Never run this over WinRM: Enable-PSRemoting restarts WinRM and kills the
rem WinRM child that owns the call.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File \\host.lan\Data\fix-setup.ps1
exit /b %ERRORLEVEL%
