# Guest-side setup. Runs as SYSTEM from C:\OEM\install.bat at SetupComplete and
# again as the local account from the dockur logon script when the first run was
# too early. Never restart WinRM from inside this script: when it is invoked
# over WinRM, Restart-Service kills the WinRM process tree and the script with
# it (recorded incident, R3 provisioning report section 4). Every step is
# idempotent and setup.done is written only when all of them succeeded.
$ErrorActionPreference = 'Stop'
$log = 'C:\OEM\setup.log'
$account = 'sallyport'
$script:failures = @()

function Write-Log([string]$message) {
    $line = '{0} {1}' -f (Get-Date).ToString('o'), $message
    Add-Content -Path $log -Value $line -Encoding UTF8
}

function Step([string]$name, [scriptblock]$body) {
    try {
        & $body
        Write-Log ('OK ' + $name)
    } catch {
        $script:failures += $name
        Write-Log ('FAIL ' + $name + ': ' + $_.Exception.Message)
    }
}

Write-Log ('start user=' + $env:USERNAME + ' computer=' + $env:COMPUTERNAME + ' session=' + [System.Diagnostics.Process]::GetCurrentProcess().SessionId)

Step 'rdp-enable' {
    Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0 -Force
    netsh advfirewall firewall add rule name='Sallyport RDP 3389' dir=in action=allow protocol=TCP localport=3389 | Out-Null
    # NLA stays enabled: the controller ships a CredSSP implementation.
}

Step 'winrm-enable' {
    Enable-PSRemoting -SkipNetworkProfileCheck -Force | Out-Null
    Start-Service WinRM
    Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $true -Force
    Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $true -Force
    # 5985 is published on 127.0.0.1 only by compose; it never reaches the LAN.
    netsh advfirewall firewall add rule name='Sallyport WinRM 5985' dir=in action=allow protocol=TCP localport=5985 | Out-Null
    if (-not (Get-NetTCPConnection -LocalPort 5985 -State Listen -ErrorAction SilentlyContinue)) {
        throw 'no listener on 5985'
    }
}

Step 'runner-task' {
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/d /c "C:\OEM\run-job.cmd"' -WorkingDirectory 'C:\OEM'
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $account
    $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 4)
    Register-ScheduledTask -TaskName 'SallyportRunner' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    $task = Get-ScheduledTask -TaskName 'SallyportRunner' -ErrorAction Stop
    if ($task.Principal.LogonType -ne 'Interactive') {
        throw ('logon type is ' + $task.Principal.LogonType)
    }
}

Step 'marker' {
    if ($script:failures.Count -ne 0) {
        throw ('earlier failures: ' + ($script:failures -join ', '))
    }
    Set-Content -Path 'C:\OEM\setup.done' -Value (Get-Date).ToString('o') -Encoding ASCII
}

if ($script:failures.Count -eq 0) {
    Write-Log 'result=ready'
} else {
    Write-Log ('result=pending:' + ($script:failures -join ','))
}
