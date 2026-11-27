#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$guard = Join-Path $root 'bin\LocalOnlyGuard.exe'
if (-not (Test-Path -LiteralPath $guard)) { & (Join-Path $root 'Build.ps1') }

$out = Join-Path $root 'artifacts'
New-Item -ItemType Directory -Path $out -Force | Out-Null
$fixture = Join-Path $out ('guard-fixture-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
$probe = Join-Path $fixture 'LocalOnlyProbe.exe'
Copy-Item -LiteralPath $guard -Destination $probe

$before = @(Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" })
$remote = [Net.Dns]::GetHostAddresses('api.github.com') | Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
if (-not $remote) { throw '无法获得用于连通性测试的 IPv4 地址。' }

$v4 = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$v6 = [Net.Sockets.TcpListener]::new([Net.IPAddress]::IPv6Loopback, 0)
$v4.Start()
$v6.Start()
$results = [ordered]@{}

try {
    & $probe probe $remote.IPAddressToString 443 | Out-Null
    $results.externalBaselineConnected = $LASTEXITCODE -eq 0
    if (-not $results.externalBaselineConnected) { throw '外网基线连接失败，无法判断后续阻断是否由本工具造成。' }

    $baselineV6 = & $probe probe '::1' $v6.LocalEndpoint.Port
    $results.ipv6Baseline = $baselineV6 | ConvertFrom-Json

    & $guard add $probe | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '添加隔离规则失败。' }
    & $guard status $probe | Out-Null
    $results.fourVerifiedFilters = $LASTEXITCODE -eq 0

    $blocked = & $probe probe $remote.IPAddressToString 443
    $results.externalBlockedWithAccessDenied = $LASTEXITCODE -eq 10
    $results.externalProbeResult = $blocked | ConvertFrom-Json

    & $probe probe '127.0.0.1' $v4.LocalEndpoint.Port | Out-Null
    $results.ipv4LoopbackAllowed = $LASTEXITCODE -eq 0

    $loop6 = & $probe probe '::1' $v6.LocalEndpoint.Port
    $v6Connected = $LASTEXITCODE -eq 0
    $results.ipv6ProbeResult = $loop6 | ConvertFrom-Json
    $results.ipv6LoopbackUnchanged = $v6Connected -eq [bool]$results.ipv6Baseline.connected

    & $guard probe $remote.IPAddressToString 443 | Out-Null
    $results.otherApplicationUnaffected = $LASTEXITCODE -eq 0
}
finally {
    & $guard remove $probe | Out-Null
    $results.isolatedFiltersRemoved = $LASTEXITCODE -eq 0
    $v4.Stop()
    $v6.Stop()
}

& $probe probe $remote.IPAddressToString 443 | Out-Null
$results.externalRestoredAfterRollback = $LASTEXITCODE -eq 0
$after = @(Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" })
$results.globalFirewallProfilesUnchanged = ($before -join ';') -eq ($after -join ';')
$results.testedAt = [DateTimeOffset]::Now.ToString('o')

$json = $results | ConvertTo-Json -Depth 4
$json | Set-Content -LiteralPath (Join-Path $out 'network-guard-tests.json') -Encoding UTF8
$json
$failed = @($results.Keys | Where-Object { $results[$_] -is [bool] -and -not $results[$_] })
if ($failed.Count) { throw ('集成测试失败：' + ($failed -join ', ')) }

