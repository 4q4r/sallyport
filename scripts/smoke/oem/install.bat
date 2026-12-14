@echo off
rem Guest-side OEM hook. dockur copies this file to C:\OEM\install.bat and the
rem answer file starts it at SetupComplete; the dockur logon script retries it
rem when the first run happened before the local account existed. setup.done is
rem written only after every step in setup.ps1 succeeded, so a partial first run
rem is retried instead of treated as final.
setlocal
if exist "C:\OEM\setup.done" exit /b 0
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\OEM\setup.ps1" >> "C:\OEM\install.log" 2>&1
exit /b 0
