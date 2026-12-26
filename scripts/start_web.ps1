param(
    [int]$Port = 18788,
    [int]$DiscoveryPort = 18791,
    [string]$Token = "",
    [string]$Artifacts = "",
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $Root "target\release\ai-dump-mcp.exe"

if (-not (Test-Path $Exe)) {
    & "$PSScriptRoot\build.ps1" -HostOnly
}
if (-not $Artifacts) {
    $Artifacts = Join-Path $Root "artifacts"
}

$argsList = @("web", "--port", "$Port", "--discovery-port", "$DiscoveryPort", "--artifacts", $Artifacts)
if ($Token) { $argsList += @("--token", $Token) }
if (-not $NoOpen) { $argsList += "--open" }

& $Exe @argsList
