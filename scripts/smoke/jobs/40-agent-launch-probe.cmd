@echo off
rem Decisive experiment for the agent-bootstrap defect. The controller launches
rem "win-rdp-mcp.exe --transport rdpvc --build <16 hex>" with no subcommand and
rem no -config. This job reproduces that command with the byte-identical binary
rem staged on the Samba share, inside the same interactive session, and captures
rem what the product actually answers. The build id is derived from the staged
rem binary (first 16 hex of its sha256), exactly as the controller derives it;
rem a hard-coded value went stale whenever the agent was rebuilt.
setlocal EnableExtensions
set "EXE=\\host.lan\Data\bin\sallyport-windows-amd64.exe"
for /f "usebackq delims=" %%B in (`powershell -NoProfile -Command "$h=(Get-FileHash '%EXE%' -Algorithm SHA256).Hash.ToLower(); $h"`) do set "SHA=%%B"
for /f "usebackq delims=" %%B in (`powershell -NoProfile -Command "$h=(Get-FileHash '%EXE%' -Algorithm SHA256).Hash.ToLower(); $h.Substring(0,16)"`) do set "BUILD=%%B"
echo == binary identity (must match the controller-staged agent) ==
echo sha256=%SHA%
echo build=%BUILD%
echo == product help (top-level command set) ==
"%EXE%" --help
echo help_rc=%ERRORLEVEL%
echo == controller launch command, verbatim shape ==
cmd /d /c "%EXE% --transport rdpvc --build %BUILD%"
echo launch_rc=%ERRORLEVEL%
echo == agent subcommand with the same flags, no config ==
"%EXE%" agent --transport rdpvc --build %BUILD%
echo agent_rc=%ERRORLEVEL%
echo == agent subcommand help ==
"%EXE%" agent --help
echo agent_help_rc=%ERRORLEVEL%
