param(
    [Parameter(Mandatory = $true)]
    [string]$ReportDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Cargo {
    param([string[]]$CargoArguments)
    & rustup run $script:Toolchain cargo @CargoArguments --target-dir $script:CandidateTarget
    if ($LASTEXITCODE -ne 0) {
        throw "Cargo command failed: $($CargoArguments -join ' ')"
    }
}

function Get-CandidateHashes([string]$Directory) {
    $result = [ordered]@{}
    foreach ($name in @('shield.exe', 'shield-admission-allow.exe', 'shield-admission-deny.exe', 'examples\pilot_draft.exe', 'examples\pilot_preflight.exe')) {
        $result[$name] = (Get-FileHash -LiteralPath (Join-Path $Directory $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    return $result
}

$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Push-Location -LiteralPath $root
try {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Use an approved standard-user runner; do not build or run native checks elevated'
    }
    if ($ReportDirectory -notmatch '^[A-Za-z]:\\' -or
        $ReportDirectory.Substring(2) -match '[:*?\[\]]') {
        throw 'Select a new absolute local report directory'
    }
    $ReportDirectory = [IO.Path]::GetFullPath($ReportDirectory).TrimEnd('\')
    $parent = [IO.Path]::GetDirectoryName($ReportDirectory)
    if (-not $parent -or -not [IO.Directory]::Exists($parent)) { throw 'Select an existing private parent directory' }
    $script:CandidateTarget = "$ReportDirectory.cargo-target"
    foreach ($path in @($ReportDirectory, $script:CandidateTarget)) {
        if (Test-Path -LiteralPath $path) { throw 'Refusing to reuse an existing report or Cargo target directory' }
    }
    New-Item -ItemType Directory -Path $ReportDirectory | Out-Null
    New-Item -ItemType Directory -Path $script:CandidateTarget | Out-Null
    $buildInputs = [ordered]@{}
    foreach ($name in @('Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml')) {
        $buildInputs[$name] = (Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $text = Get-Content -LiteralPath 'rust-toolchain.toml' -Raw
    $match = [regex]::Match($text, '(?m)^channel\s*=\s*"([^"]+)"\s*$')
    if (-not $match.Success) { throw 'Pinned toolchain channel is missing' }
    $script:Toolchain = $match.Groups[1].Value
    $rustc = & rustup run $script:Toolchain rustc --version
    if ($LASTEXITCODE -ne 0) {
        throw 'Pre-provision the pinned Rust/MSVC toolchain on the authorized disposable runner'
    }
    Write-Output $rustc
    Invoke-Cargo -CargoArguments @('build', '--locked', '--bins', '--examples')
    $debug = Join-Path $script:CandidateTarget 'debug\shield.exe'
    $doctor = & $debug doctor
    if ($LASTEXITCODE -ne 0) { throw 'Native environment inventory failed' }
    $environment = ($doctor -join [Environment]::NewLine) | ConvertFrom-Json
    if ($environment.elevated -ne $false) {
        throw 'Native tests require a non-elevated process; do not bypass the runtime elevation guard'
    }
    Invoke-Cargo -CargoArguments @('test', '--locked', '--all-targets')
    Invoke-Cargo -CargoArguments @('build', '--release', '--locked', '--bins', '--examples')
    Invoke-Cargo -CargoArguments @('test', '--release', '--locked', '--all-targets')
    $hashes = [ordered]@{}
    foreach ($configuration in @('debug', 'release')) {
        $directory = Join-Path $script:CandidateTarget $configuration
        $before = Get-CandidateHashes $directory
        & (Join-Path $PSScriptRoot 'pilot-handoff-smoke.ps1') -ExamplesDirectory (Join-Path $directory 'examples')
        $image = Join-Path $directory 'shield.exe'
        $report = Join-Path $ReportDirectory "$configuration.json"
        & $image selftest --report $report
        if ($LASTEXITCODE -ne 0) { throw "$configuration native canaries failed" }
        $result = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
        $after = Get-CandidateHashes $directory
        foreach ($name in $before.Keys) {
            if ($before[$name] -cne $after[$name]) { throw "$configuration candidate changed during standalone checks: $name" }
        }
        if ($result.binary_sha256 -cne $before['shield.exe'] -or
            $result.all_passed -ne $true -or
            @($result.observations).Count -ne 8 -or
            @($result.observations | Where-Object { $_.passed -ne $true }).Count -ne 0) {
            throw "$configuration report does not bind eight passing scoped observations to the exact executable"
        }
        $hashes[$configuration] = $after
    }
    foreach ($name in $buildInputs.Keys) {
        if ($buildInputs[$name] -cne (Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash.ToLowerInvariant()) {
            throw "Build input changed during candidate checks: $name"
        }
    }
    $summary = [ordered]@{
        schema_version = 1; scope = 'software_checks_only'; integrated_gate_pass = $false
        toolchain = $script:Toolchain; rustc = [string]$rustc
        build_input_sha256 = $buildInputs
        windows = [ordered]@{ edition = $environment.environment.edition; build = $environment.environment.build
            revision = $environment.environment.revision; architecture = $environment.environment.architecture }
        standalone_binary_sha256 = $hashes
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($summary | ConvertTo-Json -Depth 6))
    $stream = [IO.File]::Open((Join-Path $ReportDirectory 'software-checks.json'), [IO.FileMode]::CreateNew)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    Write-Output "Software checks passed; scoped reports: $ReportDirectory; fresh build outputs: $script:CandidateTarget. No integrated protection gate is certified."
} finally {
    Pop-Location
}
