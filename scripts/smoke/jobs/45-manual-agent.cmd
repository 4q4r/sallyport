@echo off
rem Launches the agent with the CORRECTED command shape, from the interactive
rem session, as the decisive experiment for the agent-bootstrap defect:
rem   sallyport agent -transport rdpvc -build <16 hex> -config <path>
rem The controller instead runs "win-rdp-mcp.exe --transport rdpvc --build ..."
rem with no subcommand and no -config, which exits 2 before any channel opens.
rem Start-Process returns immediately so the runner task does not stay busy; the
rem agent PID is recorded so teardown can kill exactly that process if needed.
powershell -NoProfile -ExecutionPolicy Bypass -File \\host.lan\Data\agent\launch-agent.ps1
echo launch_rc=%ERRORLEVEL%
