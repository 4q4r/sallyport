@echo off
rem Foreground retire measurement for fix 1. 45-manual-agent.cmd launches the
rem same agent through Start-Process so the runner task is not held busy, but
rem that path cannot report the agent's exit status on this guest: the launching
rem shell exits at once and the -PassThru object it wrote has no ExitCode left
rem to read. Here the agent runs in the FOREGROUND of the job, with no
rem Start-Process, no "start /b" and no redirection, so cmd waits for it and
rem %ERRORLEVEL% is the agent's own status. The runner already captures the
rem job's stdout and stderr, so <id>.out carries agent_rc=<n> and <id>.err
rem carries the agent's diagnostics.
rem
rem The negative control is the job hanging until the harness timeout: when the
rem controller's bye is not delivered the agent never exits, no agent_rc line
rem appears, and scenario 13 fails at its .done wait instead of passing on a
rem detached process. The build id is derived from the staged binary (first 16
rem hex of its sha256), exactly as the controller derives it; a hard-coded value
rem went stale whenever the agent was rebuilt.
setlocal EnableExtensions
set "EXE=\\host.lan\Data\bin\sallyport-windows-amd64.exe"
set "CFG=\\host.lan\Data\agent\agent.toml"
if not exist "%EXE%" echo PRODUCT_BINARY_ABSENT
if not exist "%EXE%" exit /b 10
if not exist "%CFG%" echo AGENT_CONFIG_ABSENT
if not exist "%CFG%" exit /b 11
for /f "usebackq delims=" %%B in (`powershell -NoProfile -Command "$h=(Get-FileHash '%EXE%' -Algorithm SHA256).Hash.ToLower(); $h"`) do set "SHA=%%B"
for /f "usebackq delims=" %%B in (`powershell -NoProfile -Command "$h=(Get-FileHash '%EXE%' -Algorithm SHA256).Hash.ToLower(); $h.Substring(0,16)"`) do set "BUILD=%%B"
echo == binary identity (must match the controller-staged agent) ==
echo sha256=%SHA%
echo build=%BUILD%
echo == foreground agent: the controller adopts it, then retires it ==
"%EXE%" agent -transport rdpvc -build %BUILD% -config "%CFG%"
set "AGENT_RC=%ERRORLEVEL%"
echo agent_rc=%AGENT_RC%
exit /b %AGENT_RC%
