@echo off
rem Removes the disposable fixture and proves the guest is clean again. The Go
rem staging under C:\W14\go, C:\W14\gomod, C:\W14\gopath and C:\W14\gocache is
rem removed too: the whole guest is destroyed by smoke.sh teardown, this step
rem only proves the fixture itself left no trace. The WinRdpMCP task installed by
rem the 10-install-task scenario is stopped and removed first: a running task
rem holds its staged binary open, so the tree cannot be deleted before it ends.
setlocal EnableExtensions
echo == installed task before cleanup ==
schtasks /query /tn WinRdpMCP 2>nul | findstr /C:"WinRdpMCP"
echo == stop the task and the agent process it started ==
schtasks /end /tn WinRdpMCP >nul 2>&1
echo end_rc=%ERRORLEVEL%
powershell -NoProfile -Command "Get-Process -Name sallyport -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq 'C:\W14\sallyport.exe' } | ForEach-Object { 'stopping_pid=' + $_.Id; Stop-Process -Id $_.Id -Force }"
schtasks /delete /tn WinRdpMCP /f
echo delete_rc=%ERRORLEVEL%
schtasks /query /tn WinRdpMCP >nul 2>&1
set task_rc=%ERRORLEVEL%
if "%task_rc%"=="0" (echo WinRdpMCP PRESENT) else (echo WinRdpMCP ABSENT)
if "%task_rc%"=="0" (echo TASK PRESENT) else (echo TASK ABSENT)
echo == before ==
dir C:\W14 2>nul
if exist C:\W14\small.txt del /f /q C:\W14\small.txt
if exist C:\W14\large.bin del /f /q C:\W14\large.bin
if exist C:\W14\large-readback.bin del /f /q C:\W14\large-readback.bin
echo == fixture presence after delete ==
if exist C:\W14\small.txt (echo small.txt PRESENT) else (echo small.txt ABSENT)
if exist C:\W14\large.bin (echo large.bin PRESENT) else (echo large.bin ABSENT)
echo == W14 tree after delete ==
dir C:\W14 2>nul
rem The contract asks for verified cleanup, not just file deletion: remove the
rem whole staging tree so no fixture, toolchain or read-back copy survives.
rmdir /s /q C:\W14 2>nul
if exist C:\W14 (echo W14 PRESENT) else (echo W14 ABSENT)
echo == agent staging dir in the share ==
dir \\host.lan\Data\w14-agent 2>nul
echo == process and listener state after cleanup ==
powershell -NoProfile -Command "$p = @(Get-Process -Name sallyport,sallyport-windows-amd64,win-rdp-mcp -ErrorAction SilentlyContinue); if ($p.Count -eq 0) { 'NO_SALLYPORT_OR_WINRDP_PROCESS' } else { 'PROCESSES_PRESENT=' + $p.Count }"
powershell -NoProfile -Command "$l = @(Get-NetTCPConnection -LocalPort 8090 -State Listen -ErrorAction SilentlyContinue); if ($l.Count -eq 0) { '8090_CLOSED' } else { '8090_OPEN' }"
echo cleanup_rc=0
