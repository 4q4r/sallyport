@echo off
rem Guest profile: edition, build, architecture, session and RDP policy. Runs in
rem the interactive session through SallyportRunner, so it can also show which
rem session the job landed in. Every line is a command the report can quote.
echo == ver ==
ver
echo == whoami /all groups (trimmed) ==
whoami
whoami /groups | findstr /C:"Administrators" /C:"Remote Desktop Users"
echo == session ==
query session
echo == os ==
powershell -NoProfile -Command "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,InstallDate | Format-List"
echo == computer ==
powershell -NoProfile -Command "Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model,SystemType,TotalPhysicalMemory,NumberOfLogicalProcessors | Format-List"
echo == processor ==
powershell -NoProfile -Command "Get-CimInstance Win32_Processor | Select-Object Name,Architecture,AddressWidth | Format-List"
echo == rdp policy ==
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v UserAuthentication
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v PortNumber
echo == wtsapi via PowerShell ==
powershell -NoProfile -Command "Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public class Wts{[DllImport(\"wtsapi32.dll\",SetLastError=true)]public static extern bool WTSEnumerateSessions(IntPtr h,int r,int v,out IntPtr p,out int c);[DllImport(\"wtsapi32.dll\")]public static extern void WTSFreeMemory(IntPtr p);}'; $p=[IntPtr]::Zero; $c=0; if([Wts]::WTSEnumerateSessions([IntPtr]::Zero,0,1,[ref]$p,[ref]$c)){ 'sessions=' + $c } else { 'WTSEnumerateSessions failed: ' + [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error()).Message }"
echo == time ==
powershell -NoProfile -Command "(Get-Date).ToString('o') + ' ' + (Get-TimeZone).Id"
echo == product binary (windows/amd64) ==
if not exist \\host.lan\Data\bin\sallyport-windows-amd64.exe echo PRODUCT_BINARY_ABSENT
if not exist \\host.lan\Data\bin\sallyport-windows-amd64.exe exit /b 0
\\host.lan\Data\bin\sallyport-windows-amd64.exe health
echo health_rc=%ERRORLEVEL%
\\host.lan\Data\bin\sallyport-windows-amd64.exe --help >nul 2>&1
echo help_rc=%ERRORLEVEL%
echo == prebuilt windows/amd64 frame test binary ==
if not exist \\host.lan\Data\bin\rdp-amd64.test.exe echo TEST_BINARY_ABSENT
if not exist \\host.lan\Data\bin\rdp-amd64.test.exe exit /b 0
\\host.lan\Data\bin\rdp-amd64.test.exe -test.run "Frame" -test.v
echo test_rc=%ERRORLEVEL%
