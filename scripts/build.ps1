param(
    [switch]$HostOnly,
    [switch]$AndroidOnly,
    [switch]$PackageModule,
    [string]$NdkHome = $env:ANDROID_NDK_HOME
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

function Select-Toolchain {
    $link = Get-Command link.exe -ErrorAction SilentlyContinue
    if ($link) { return $null }
    $installed = (rustup toolchain list) -join "`n"
    if ($installed -match "stable-x86_64-pc-windows-gnu") {
        return "+stable-x86_64-pc-windows-gnu"
    }
    return $null
}

$Toolchain = Select-Toolchain
if ($Toolchain) {
    Write-Host "==> Using toolchain $Toolchain"
}

function Invoke-Cargo {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$CargoArgs)
    if ($Toolchain) {
        & cargo $Toolchain @CargoArgs
    } else {
        & cargo @CargoArgs
    }
}

function Invoke-Rustup {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$RustupArgs)
    if ($Toolchain) {
        $tcName = $Toolchain.TrimStart('+')
        & rustup @RustupArgs --toolchain $tcName
    } else {
        & rustup @RustupArgs
    }
}

try {
    if (-not $AndroidOnly) {
        Write-Host "==> Building PC MCP server (ai-dump-mcp)..."
        Invoke-Cargo build --release -p ai-dump-mcp
        if ($LASTEXITCODE -ne 0) { throw "ai-dump-mcp build failed" }
    }

    if (-not $HostOnly) {
        if (-not $NdkHome -or -not (Test-Path $NdkHome)) {
            throw "ANDROID_NDK_HOME not found. Set -NdkHome or ANDROID_NDK_HOME."
        }
        $env:ANDROID_NDK_HOME = $NdkHome
        $targetInstalled = (Invoke-Rustup target list --installed) -contains "aarch64-linux-android"
        if (-not $targetInstalled) {
            Write-Host "==> Adding Rust target aarch64-linux-android..."
            Invoke-Rustup target add aarch64-linux-android
            if ($LASTEXITCODE -ne 0) { throw "rustup target add failed" }
        }

        Write-Host "==> Building Android ARM64 agent (ai-dump-agent)..."
        $cargoNdk = Get-Command cargo-ndk -ErrorAction SilentlyContinue
        if ($cargoNdk) {
            Invoke-Cargo ndk -t arm64-v8a -P 30 build --release -p ai-dump-agent
        } else {
            # Direct NDK clang linker fallback when cargo-ndk is not installed.
            $prebuilt = Get-ChildItem -Directory "$NdkHome\toolchains\llvm\prebuilt" | Select-Object -First 1
            if (-not $prebuilt) { throw "NDK LLVM prebuilt directory not found under $NdkHome" }
            $clang = Join-Path $prebuilt.FullName "bin\aarch64-linux-android30-clang.cmd"
            if (-not (Test-Path $clang)) {
                $clang = Join-Path $prebuilt.FullName "bin\aarch64-linux-android30-clang"
            }
            $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $clang
            $env:CC_aarch64_linux_android = $clang
            Invoke-Cargo build --release --target aarch64-linux-android -p ai-dump-agent
        }
        if ($LASTEXITCODE -ne 0) { throw "ai-dump-agent build failed" }
    }

    if ($PackageModule) {
        $agentBin = Join-Path $Root "target\aarch64-linux-android\release\ai-dump-agent"
        if (-not (Test-Path $agentBin)) {
            throw "Android agent binary not found at $agentBin"
        }
        $distDir = Join-Path $Root "dist"
        $stageDir = Join-Path $distDir "module_stage"
        if (Test-Path $stageDir) { Remove-Item -Recurse -Force $stageDir }
        New-Item -ItemType Directory -Force -Path (Join-Path $stageDir "bin") | Out-Null
        Copy-Item "$Root\module\*" $stageDir -Recurse -Force
        Copy-Item $agentBin (Join-Path $stageDir "bin\ai-dump-agent") -Force
        $zipPath = Join-Path $distDir "Ai-MCP-Dump-v0.1.0-arm64.zip"
        if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
        $py = Get-Command python -ErrorAction SilentlyContinue
        if ($py) {
            # Use forward slashes and Unix exec bits so Android unzip / KernelSU extracts cleanly.
            $pyScript = @'
import os, sys, zipfile
stage, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for root, _, files in os.walk(stage):
        for name in sorted(files):
            full = os.path.join(root, name)
            arc = os.path.relpath(full, stage).replace("\\", "/")
            info = zipfile.ZipInfo.from_file(full, arc)
            info.create_system = 3
            mode = 0o755 if (arc.startswith("bin/") or arc.endswith(".sh")) else 0o644
            info.external_attr = (0o100000 | mode) << 16
            with open(full, "rb") as f:
                data = f.read()
            if arc.endswith((".sh", ".prop", ".rule")):
                data = data.replace(b"\r\n", b"\n")
            zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
'@
            $pyScript | & python - $stageDir $zipPath
            if ($LASTEXITCODE -ne 0) { throw "ZIP packaging failed" }
        } else {
            Add-Type -AssemblyName System.IO.Compression
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [System.IO.Compression.ZipFile]::Open($zipPath, [System.IO.Compression.ZipArchiveMode]::Create)
            try {
                Get-ChildItem -Recurse -File $stageDir | ForEach-Object {
                    $rel = $_.FullName.Substring($stageDir.Length + 1).Replace('\', '/')
                    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $_.FullName, $rel) | Out-Null
                }
            } finally {
                $zip.Dispose()
            }
        }
        Remove-Item -Recurse -Force $stageDir
        Write-Host "==> Packaged KernelSU module: $zipPath"
    }
} finally {
    Pop-Location
}
