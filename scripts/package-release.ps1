param(
    [string]$Version = '0.1.0',
    [string]$OutputRoot = '',
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = Join-Path $repoRoot 'release-artifacts'
}
$OutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)
$releaseName = "benchcheck-v$Version-win-x64"
$releaseRoot = Join-Path $OutputRoot $releaseName

if (Test-Path -LiteralPath $releaseRoot) {
    throw "Release directory already exists; choose a new OutputRoot or remove it after review: $releaseRoot"
}

if (-not $SkipBuild) {
    Push-Location $repoRoot
    try {
        cargo build --workspace --release --target x86_64-pc-windows-msvc --offline
        if ($LASTEXITCODE -ne 0) { throw 'Windows x64 Rust release build failed' }
        Push-Location (Join-Path $repoRoot 'dashboard')
        try {
            npm run build
            if ($LASTEXITCODE -ne 0) { throw 'Dashboard production build failed' }
        }
        finally { Pop-Location }
    }
    finally { Pop-Location }
}

$binaryRoot = Join-Path $repoRoot 'target\x86_64-pc-windows-msvc\release'
$dashboardRoot = Join-Path $repoRoot 'dashboard\dist'
$centralBinary = Join-Path $binaryRoot 'benchcheck-server.exe'
$agentBinary = Join-Path $binaryRoot 'benchcheck-agent.exe'
foreach ($required in @($centralBinary, $agentBinary, (Join-Path $dashboardRoot 'index.html'))) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required release input is missing: $required"
    }
}

$centralRoot = Join-Path $releaseRoot 'Central'
$agentRoot = Join-Path $releaseRoot 'Agent'
New-Item -ItemType Directory -Path $centralRoot,$agentRoot | Out-Null
Copy-Item -LiteralPath $centralBinary -Destination $centralRoot
Copy-Item -LiteralPath $agentBinary -Destination $agentRoot
Copy-Item -LiteralPath $dashboardRoot -Destination (Join-Path $centralRoot 'dashboard') -Recurse
Copy-Item -LiteralPath (Join-Path $repoRoot 'config\central.env.example') -Destination $centralRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'config\agent.env.example') -Destination $agentRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\ADMIN_GUIDE.md') -Destination $centralRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\SECURITY.md') -Destination $centralRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\DEPLOYMENT_WINDOWS.md') -Destination $centralRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\PILOT_RUNBOOK.md') -Destination $centralRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\PORTABLE_INSTALL.md') -Destination $centralRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\AGENT_GUIDE.md') -Destination $agentRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\SECURITY.md') -Destination $agentRoot
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\DEPLOYMENT_WINDOWS.md') -Destination $agentRoot

$readme = @'
BENCHCHECK portable Windows x64 release

This is an unsigned portable package, not an installer. It does not install or register Windows services and does not change firewall rules.

Central: copy Central\central.env.example to a protected local configuration file, fill in absolute paths, load the environment variables in the current process, then run Central\benchcheck-server.exe. Set BENCHCHECK_WEB_ROOT to Central\dashboard. For LAN Agents, configure the TLS PEM chain/key and a scoped firewall rule manually; see DEPLOYMENT_WINDOWS.md.

Agent: install/configure the college CA PEM path, enroll interactively with Agent\benchcheck-agent.exe enroll --server https://<central-san-host>:8081, approve it in the local dashboard, then run Agent\benchcheck-agent.exe run. Credential protection is current-user DPAPI; this portable package is not a service package.

Persistent data is not removed by this package. Back up and restore with the commands in DEPLOYMENT_WINDOWS.md. Do not use cleartext HTTP over a LAN.
'@
Set-Content -LiteralPath (Join-Path $releaseRoot 'README.txt') -Value $readme -Encoding utf8

$centralZip = Join-Path $OutputRoot "$releaseName-Central-portable.zip"
$agentZip = Join-Path $OutputRoot "$releaseName-Agent-portable.zip"
Compress-Archive -LiteralPath $centralRoot -DestinationPath $centralZip -CompressionLevel Optimal
Compress-Archive -LiteralPath $agentRoot -DestinationPath $agentZip -CompressionLevel Optimal

$manifestPath = Join-Path $releaseRoot 'SHA256SUMS.txt'
$files = Get-ChildItem -LiteralPath $releaseRoot -File -Recurse | Where-Object FullName -ne $manifestPath
$lines = foreach ($file in $files) {
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($file.FullName.Substring($releaseRoot.Length + 1))"
}
$centralZipHash = (Get-FileHash -LiteralPath $centralZip -Algorithm SHA256).Hash.ToLowerInvariant()
$agentZipHash = (Get-FileHash -LiteralPath $agentZip -Algorithm SHA256).Hash.ToLowerInvariant()
$lines += "$centralZipHash  $([IO.Path]::GetFileName($centralZip))"
$lines += "$agentZipHash  $([IO.Path]::GetFileName($agentZip))"
Set-Content -LiteralPath $manifestPath -Value $lines -Encoding ascii

Write-Output "Portable release directory: $releaseRoot"
Write-Output "Central portable archive: $centralZip"
Write-Output "Agent portable archive: $agentZip"
Write-Output "Installer status: not produced; service-backed installers are not implemented."
