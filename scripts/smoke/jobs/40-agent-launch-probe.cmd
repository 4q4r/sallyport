@echo off
rem Decisive experiment for the agent-bootstrap defect. The controller launches
rem "win-rdp-mcp.exe --transport rdpvc --build <16 hex>" with no subcommand and
rem no -config. This job reproduces that command with the byte-identical binary
rem staged on the Samba share (sha256 9432a35c...), inside the same interactive
rem session, and captures what the product actually answers.
setlocal EnableExtensions
set "EXE=\\host.lan\Data\bin\sallyport-windows-amd64.exe"
echo == binary identity (must match the controller-staged agent) ==
powershell -NoProfile -Command "$h=(Get-FileHash '\\host.lan\Data\bin\sallyport-windows-amd64.exe' -Algorithm SHA256).Hash.ToLower(); 'sha256=' + $h; 'build=' + $h.Substring(0,16); 'matches_9432a35c=' + ($h.StartsWith('9432a35cbe7ab81d'))"
echo == product help (top-level command set) ==
"%EXE%" --help
echo help_rc=%ERRORLEVEL%
echo == controller launch command, verbatim shape ==
cmd /d /c "%EXE% --transport rdpvc --build 9432a35cbe7ab81d"
echo launch_rc=%ERRORLEVEL%
echo == agent subcommand with the same flags, no config ==
"%EXE%" agent --transport rdpvc --build 9432a35cbe7ab81d
echo agent_rc=%ERRORLEVEL%
echo == agent subcommand help ==
"%EXE%" agent --help
echo agent_help_rc=%ERRORLEVEL%
