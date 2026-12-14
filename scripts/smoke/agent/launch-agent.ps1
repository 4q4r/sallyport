$ErrorActionPreference = 'Stop'
$exe = '\\host.lan\Data\bin\sallyport-windows-amd64.exe'
$config = '\\host.lan\Data\agent\agent.toml'
$args = @('agent', '-transport', 'rdpvc', '-build', '9432a35cbe7ab81d', '-config', $config)
$p = Start-Process -FilePath $exe -ArgumentList $args -PassThru `
    -RedirectStandardOutput '\\host.lan\Data\agent\agent.out' `
    -RedirectStandardError '\\host.lan\Data\agent\agent.err'
Set-Content -Path '\\host.lan\Data\agent\agent.pid' -Value $p.Id
Set-Content -Path '\\host.lan\Data\agent\agent.started' -Value (Get-Date).ToString('o')
"agent_pid=$($p.Id)"
