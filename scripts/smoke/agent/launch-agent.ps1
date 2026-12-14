$ErrorActionPreference = 'Stop'
$exe = '\\host.lan\Data\bin\sallyport-windows-amd64.exe'
$config = '\\host.lan\Data\agent\agent.toml'
# The controller derives its pinned agent build from the sha256 of the staged
# binary (first 16 hex characters), so the manual launch must carry the same
# value. It is read from the binary itself instead of a hard-coded literal,
# which went stale whenever the agent was rebuilt from a new commit.
$sha = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
$build = $sha.Substring(0, 16)
Set-Content -Path '\\host.lan\Data\agent\agent.build' -Value ("sha256=$sha`nbuild=$build")
$args = @('agent', '-transport', 'rdpvc', '-build', $build, '-config', $config)
$p = Start-Process -FilePath $exe -ArgumentList $args -PassThru `
    -RedirectStandardOutput '\\host.lan\Data\agent\agent.out' `
    -RedirectStandardError '\\host.lan\Data\agent\agent.err'
Set-Content -Path '\\host.lan\Data\agent\agent.pid' -Value $p.Id
Set-Content -Path '\\host.lan\Data\agent\agent.started' -Value (Get-Date).ToString('o')
"agent_pid=$($p.Id) agent_build=$build agent_sha256=$sha"
