#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$source = Join-Path $root 'src\LocalOnlyGuard.cs'
$outputDirectory = Join-Path $root 'bin'
$output = Join-Path $outputDirectory 'LocalOnlyGuard.exe'
$compilerCandidates = @(
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
)
$compiler = $compilerCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $compiler) { throw '找不到 Windows 自带的 C# 编译器 csc.exe。' }

New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
& $compiler /nologo /target:exe /optimize+ /out:$output $source
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $output)) { throw '构建失败。' }

$hash = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash
Write-Output "构建完成：$output"
Write-Output "SHA256：$hash"

