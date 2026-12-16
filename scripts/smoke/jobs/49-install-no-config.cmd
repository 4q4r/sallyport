@echo off
rem Negative control for the install path (fix 2): with no -config the unified
rem binary must refuse, print the reason on stderr and exit 2 without registering
rem anything. Staging is the same as 48-install-task.cmd, so the only difference
rem between the two jobs is the missing flag. Unlike 48, a missing input is a
rem failure here: a job that never reaches the refusal must not exit 0.
rem
rem The task state is printed BEFORE the call as well: scenario 10 leaves its
rem registered task behind, and a leftover would otherwise be misread as a
rem failure of this refusal. Remove it first with 50-fixture-cleanup.cmd.
setlocal EnableExtensions
set "SRC=\\host.lan\Data\bin\sallyport-windows-amd64.exe"
set "ASSETS=\\host.lan\Data\agent"
set "DEST=C:\W14\sallyport.exe"
set "CFG=C:\W14\agent.toml"
if not exist "%SRC%" echo PRODUCT_BINARY_ABSENT
if not exist "%SRC%" exit /b 10
if not exist "%ASSETS%\agent.toml" echo AGENT_ASSETS_ABSENT
if not exist "%ASSETS%\agent.toml" exit /b 11
if not exist "%ASSETS%\win.pass" echo AGENT_PASSWORD_ABSENT
if not exist "%ASSETS%\win.pass" exit /b 12
if not exist C:\W14 mkdir C:\W14
echo == stage the binary and a local agent config ==
copy /y "%SRC%" "%DEST%" >nul
echo copy_binary_rc=%ERRORLEVEL%
copy /y "%ASSETS%\win.pass" "C:\W14\win.pass" >nul
echo copy_password_rc=%ERRORLEVEL%
powershell -NoProfile -Command "$text = (Get-Content -Raw '%ASSETS%\agent.toml').Replace('\\host.lan\Data\agent\win.pass', 'C:\W14\win.pass'); Set-Content -Path 'C:\W14\agent.toml' -Value $text -Encoding ASCII; Get-Content 'C:\W14\agent.toml'"
echo == sha256 of the staged binary (must equal the controller's agent) ==
powershell -NoProfile -Command "(Get-FileHash 'C:\W14\sallyport.exe' -Algorithm SHA256).Hash.ToLower()"
echo == task state before the refusal ==
schtasks /query /tn WinRdpMCP >nul 2>&1
if errorlevel 1 (echo WinRdpMCP_BEFORE=absent) else (echo WinRdpMCP_BEFORE=present)
echo == install without -config must refuse and register nothing ==
"%DEST%" install -binary "%DEST%" 2>&1
set "INSTALL_RC=%ERRORLEVEL%"
echo install_rc=%INSTALL_RC%
echo == task registration after the refusal (schtasks, /fo LIST /v) ==
schtasks /query /tn WinRdpMCP /fo LIST /v > C:\W14\task-query.txt 2>&1
echo query_rc=%ERRORLEVEL%
type C:\W14\task-query.txt
schtasks /query /tn WinRdpMCP >nul 2>&1
if errorlevel 1 (set "TASK_ABSENT=1") else (set "TASK_ABSENT=0")
echo == task registration after the refusal (Get-ScheduledTask) ==
set "PS_TASK=WinRdpMCP_TASK=unknown"
for /f "usebackq delims=" %%T in (`powershell -NoProfile -Command "$t = Get-ScheduledTask -TaskName 'WinRdpMCP' -ErrorAction SilentlyContinue; if ($null -eq $t) { 'WinRdpMCP_TASK=absent' } else { 'WinRdpMCP_TASK=present' }"`) do set "PS_TASK=%%T"
echo %PS_TASK%
echo == verdict ==
if not "%INSTALL_RC%"=="2" goto :fail
if not "%TASK_ABSENT%"=="1" goto :fail
if not "%PS_TASK%"=="WinRdpMCP_TASK=absent" goto :fail
echo install_no_config_verdict=PASS
exit /b 0
:fail
echo install_no_config_verdict=FAIL
exit /b 1
