@echo off
rem Reproduces, natively and inside the interactive session, the exact command
rem the controller issues to start its in-session agent. \\tsclient\mcp is the
rem RDP drive mapping the controller creates for this session, so this job runs
rem in the only context where that path exists. The build token is derived the
rem same way the controller derives it: the first 16 hex digits of the binary's
rem SHA-256.
setlocal EnableExtensions
echo == mapped drive ==
dir \\tsclient\mcp
if errorlevel 1 (
  echo MAPPING_ABSENT
  exit /b 21
)
echo == binary identity ==
powershell -NoProfile -Command "$h=(Get-FileHash '\\tsclient\mcp\win-rdp-mcp.exe' -Algorithm SHA256).Hash.ToLower(); 'sha256=' + $h; 'build=' + $h.Substring(0,16)"
echo == help output ==
\\tsclient\mcp\win-rdp-mcp.exe --help
echo help_rc=%ERRORLEVEL%
echo == controller launch command, verbatim ==
powershell -NoProfile -Command "$h=(Get-FileHash '\\tsclient\mcp\win-rdp-mcp.exe' -Algorithm SHA256).Hash.ToLower(); $cmd='cmd /c \\tsclient\mcp\win-rdp-mcp.exe --transport rdpvc --build ' + $h.Substring(0,16); $cmd; cmd /d /c $cmd; 'launch_rc=' + $LASTEXITCODE"
echo == agent subcommand with the same flags ==
powershell -NoProfile -Command "$h=(Get-FileHash '\\tsclient\mcp\win-rdp-mcp.exe' -Algorithm SHA256).Hash.ToLower(); cmd /d /c ('\\tsclient\mcp\win-rdp-mcp.exe agent --transport rdpvc --build ' + $h.Substring(0,16) + ' -config C:\W14\sallyport.toml'); 'agent_rc=' + $LASTEXITCODE"
