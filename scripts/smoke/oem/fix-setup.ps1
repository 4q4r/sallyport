# Guest-side repair pass. Logs to the Samba share so the host can read progress
# without WinRM. Every step is individually caught: one failure must not hide the
# state of the others. Enable-PSRemoting runs in a bounded job because it can
# block on the firewall/network-profile check on a fresh Windows install.
$ErrorActionPreference = 'Stop'
$share = '\\host.lan\Data'
$log = Join-Path $share 'fix-setup.log'
function Log([string]$m) {
    $line = '{0} {1}' -f (Get-Date).ToString('o'), $m
    Add-Content -Path $log -Value $line -Encoding UTF8
}
Log ('start user=' + $env:USERNAME + ' session=' + [System.Diagnostics.Process]::GetCurrentProcess().SessionId)
try {
    $ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
    Log ('fDenyTSConnections=' + $ts.fDenyTSConnections)
} catch { Log ('rdp-key FAIL ' + $_.Exception.Message) }
try {
    $svc = Get-Service WinRM
    Log ('winrm-before status=' + $svc.Status + ' startType=' + $svc.StartType)
} catch { Log ('winrm-before FAIL ' + $_.Exception.Message) }
try {
    $job = Start-Job -ScriptBlock { Enable-PSRemoting -SkipNetworkProfileCheck -Force }
    if (Wait-Job $job -Timeout 240) {
        Receive-Job $job | ForEach-Object { Log ('psremoting: ' + $_) }
        Log 'psremoting completed'
    } else {
        Stop-Job $job
        Log 'psremoting TIMEOUT after 240s'
    }
    Remove-Job $job -Force
} catch { Log ('psremoting FAIL ' + $_.Exception.Message) }
try { Set-Service WinRM -StartupType Automatic; Log 'winrm-starttype=Automatic' } catch { Log ('winrm-starttype FAIL ' + $_.Exception.Message) }
try { Start-Service WinRM; Log ('winrm-after=' + (Get-Service WinRM).Status) } catch { Log ('winrm-start FAIL ' + $_.Exception.Message) }
try {
    Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $true -Force
    Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $true -Force
    Log 'winrm-basic ok'
} catch { Log ('winrm-basic FAIL ' + $_.Exception.Message) }
try {
    Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0 -Force
    if (-not (Get-NetFirewallRule -DisplayName 'Sallyport RDP 3389' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName 'Sallyport RDP 3389' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 | Out-Null
        Log 'rdp-firewall added'
    } else { Log 'rdp-firewall present' }
} catch { Log ('rdp-enable FAIL ' + $_.Exception.Message) }
try {
    if (-not (Get-NetFirewallRule -DisplayName 'Sallyport WinRM 5985' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName 'Sallyport WinRM 5985' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5985 | Out-Null
        Log 'winrm-firewall added'
    } else { Log 'winrm-firewall present' }
    $l = Get-NetTCPConnection -LocalPort 5985 -State Listen -ErrorAction SilentlyContinue
    Log ('listen5985=' + [bool]$l)
} catch { Log ('winrm-firewall FAIL ' + $_.Exception.Message) }
$task = $null
try {
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/d /c "C:\OEM\run-job.cmd"' -WorkingDirectory 'C:\OEM'
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User 'sallyport'
    $principal = New-ScheduledTaskPrincipal -UserId 'sallyport' -LogonType Interactive
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 4)
    Register-ScheduledTask -TaskName 'SallyportRunner' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    $task = Get-ScheduledTask -TaskName 'SallyportRunner'
    Log ('task state=' + $task.State + ' logon=' + $task.Principal.LogonType)
} catch { Log ('task FAIL ' + $_.Exception.Message) }
$listening = Get-NetTCPConnection -LocalPort 5985 -State Listen -ErrorAction SilentlyContinue
if ($listening -and $task) {
    Set-Content -Path 'C:\OEM\setup.done' -Value (Get-Date).ToString('o') -Encoding ASCII
    Log 'setup.done written'
} else {
    Log 'setup.done NOT written'
}
Log 'result=finished'
