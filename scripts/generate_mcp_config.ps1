param(
    [ValidateSet("lan", "adb-stdio", "adb-forward", "tcp")]
    [string]$Mode = "lan",
    [string]$Serial = "",
    [string]$AdbPath = $(if ($env:REA_ADB_PATH) { $env:REA_ADB_PATH } else { "adb" }),
    [string]$Tcp = "",
    [int]$LocalPort = 18790,
    [int]$DiscoveryPort = 18791,
    [string]$Token = "",
    [string]$Artifacts = "",
    [string]$Output = "mcp_config.local.json"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $Root "target\release\ai-dump-mcp.exe"
if (-not (Test-Path $Exe)) {
    throw "Build ai-dump-mcp first: .\scripts\build.ps1 -HostOnly"
}
if (-not $Artifacts) {
    $Artifacts = Join-Path $Root "artifacts"
}

$argsList = @("--mode", $Mode, "--artifacts", $Artifacts)
switch ($Mode) {
    "lan" {
        $argsList += @("--discovery-port", "$DiscoveryPort")
        if ($Tcp) { $argsList += @("--tcp", $Tcp) }
        if ($Token) { $argsList += @("--token", $Token) }
    }
    "tcp" {
        $endpoint = if ($Tcp) { $Tcp } else { "127.0.0.1:18790" }
        $argsList += @("--tcp", $endpoint)
        if ($Token) { $argsList += @("--token", $Token) }
    }
    "adb-forward" {
        $argsList += @("--adb", $AdbPath, "--local-port", "$LocalPort")
        if ($Serial) { $argsList += @("--serial", $Serial) }
    }
    "adb-stdio" {
        $argsList += @("--adb", $AdbPath)
        if ($Serial) { $argsList += @("--serial", $Serial) }
    }
}

$config = [ordered]@{
    mcpServers = [ordered]@{
        "ai-mcp-dump" = [ordered]@{
            command = $Exe
            args    = $argsList
        }
    }
}

$json = $config | ConvertTo-Json -Depth 6
$outPath = if ([System.IO.Path]::IsPathRooted($Output)) { $Output } else { Join-Path $Root $Output }
Set-Content -Path $outPath -Value $json -Encoding UTF8
Write-Host "Wrote MCP config to $outPath"
