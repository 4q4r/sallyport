@echo off
rem Stock install path, exercised on the guest rather than by the controller:
rem the unified binary registers the WinRdpMCP scheduled task whose action is
rem   <binary> agent -transport streamable-http -config <path>
rem The task registration is read back from the OS task store, the task is
rem started, and the standalone loopback MCP endpoint is probed. The fixture
rem cleanup job stops the task, removes it and deletes the staged copy.
setlocal EnableExtensions
set "SRC=\\host.lan\Data\bin\sallyport-windows-amd64.exe"
set "ASSETS=\\host.lan\Data\agent"
set "DEST=C:\W14\sallyport.exe"
set "CFG=C:\W14\agent.toml"
if not exist "%SRC%" echo PRODUCT_BINARY_ABSENT
if not exist "%SRC%" exit /b 0
if not exist "%ASSETS%\agent.toml" echo AGENT_ASSETS_ABSENT
if not exist "%ASSETS%\agent.toml" exit /b 0
if not exist "%ASSETS%\win.pass" echo AGENT_PASSWORD_ABSENT
if not exist "%ASSETS%\win.pass" exit /b 0
if not exist C:\W14 mkdir C:\W14
echo == stage the binary and a local agent config ==
copy /y "%SRC%" "%DEST%" >nul
echo copy_binary_rc=%ERRORLEVEL%
copy /y "%ASSETS%\win.pass" "C:\W14\win.pass" >nul
echo copy_password_rc=%ERRORLEVEL%
powershell -NoProfile -Command "$text = (Get-Content -Raw '%ASSETS%\agent.toml').Replace('\\host.lan\Data\agent\win.pass', 'C:\W14\win.pass'); Set-Content -Path 'C:\W14\agent.toml' -Value $text -Encoding ASCII; Get-Content 'C:\W14\agent.toml'"
echo == sha256 of the staged binary (must equal the controller's agent) ==
powershell -NoProfile -Command "(Get-FileHash 'C:\W14\sallyport.exe' -Algorithm SHA256).Hash.ToLower()"
echo == install registers the WinRdpMCP task ==
"%DEST%" install -binary "%DEST%" -config "%CFG%"
echo install_rc=%ERRORLEVEL%
echo == task registration (schtasks list) ==
schtasks /query /tn WinRdpMCP /fo LIST /v > C:\W14\task-list.txt 2>&1
echo query_rc=%ERRORLEVEL%
type C:\W14\task-list.txt | findstr /C:"TaskName" /C:"Task To Run" /C:"Logon Mode" /C:"Schedule Type" /C:"Status"
echo == task action read back from the task store ==
powershell -NoProfile -Command "$t = Get-ScheduledTask -TaskName 'WinRdpMCP'; $t.Actions | ForEach-Object { 'exec=' + $_.Execute; 'args=' + $_.Arguments }; $t.Principal | ForEach-Object { 'logon_type=' + $_.LogonType; 'run_level=' + $_.RunLevel }; $t.Triggers | ForEach-Object { 'trigger=' + $_.CimClass.CimClassName }"
echo == start the registered task ==
schtasks /run /tn WinRdpMCP
echo run_rc=%ERRORLEVEL%
echo == probe the standalone loopback health endpoint ==
powershell -NoProfile -Command "$deadline = (Get-Date).AddSeconds(30); $ok = $false; while ((Get-Date) -lt $deadline -and -not $ok) { try { $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 4 'http://127.0.0.1:8090/health'; 'health_status=' + [int]$r.StatusCode; 'health_body=' + $r.Content.Trim(); $ok = $true } catch { Start-Sleep -Milliseconds 500 } }; if (-not $ok) { 'health_status=unreachable' }"
echo == probe the MCP endpoint with an initialize request ==
powershell -NoProfile -Command "$body = @{jsonrpc = '2.0'; id = 1; method = 'initialize'; params = @{protocolVersion = '2026-07-28'; capabilities = @{}; clientInfo = @{name = 'w14-install-task'; version = '1'}}} | ConvertTo-Json -Depth 6 -Compress; try { $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 -Method Post -ContentType 'application/json' -Headers @{Accept = 'application/json, text/event-stream'} -Body $body 'http://127.0.0.1:8090/mcp'; 'mcp_status=' + [int]$r.StatusCode; 'mcp_body=' + $r.Content.Substring(0, [Math]::Min(400, $r.Content.Length)) } catch { 'mcp_error=' + $_.Exception.Message }"
echo install_task_probe_done=1
