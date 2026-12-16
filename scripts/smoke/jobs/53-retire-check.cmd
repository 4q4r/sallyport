@echo off
rem Post-retire process check: the agent must be GONE, not merely detached from
rem the channel. Three image names cover every staging path used on this guest:
rem the controller's staged copy (win-rdp-mcp.exe), the share binary run
rem directly by 52-agent-retire.cmd (sallyport-windows-amd64.exe) and the
rem installer's copy (sallyport.exe). tasklist truncates the 27-character image
rem name in its default table, so the plain findstr is a coarse first look; the
rem exact IMAGENAME queries and the PowerShell count are the checks that decide.
rem The job records evidence and always exits 0; the verdict is the
rem WINRDP_PROCESSES= line, read by the controller.
setlocal EnableExtensions
echo == tasklist, default table (long image names are truncated) ==
tasklist | findstr /I "sallyport win-rdp-mcp"
echo findstr_rc=%ERRORLEVEL%
echo == exact image name: win-rdp-mcp.exe ==
tasklist /fi "IMAGENAME eq win-rdp-mcp.exe" /fo csv /nh
echo winrdp_query_rc=%ERRORLEVEL%
echo == exact image name: sallyport-windows-amd64.exe ==
tasklist /fi "IMAGENAME eq sallyport-windows-amd64.exe" /fo csv /nh
echo sallyport_query_rc=%ERRORLEVEL%
echo == process count (sallyport* and win-rdp-mcp) ==
powershell -NoProfile -Command "$p = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'sallyport*' -or $_.ProcessName -eq 'win-rdp-mcp' }); $p | ForEach-Object { 'process=' + $_.ProcessName + ' pid=' + $_.Id }; 'WINRDP_PROCESSES=' + $p.Count"
echo count_rc=%ERRORLEVEL%
echo retire_check_done=1
exit /b 0
