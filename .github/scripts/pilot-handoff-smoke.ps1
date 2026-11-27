param([Parameter(Mandatory = $true)][string]$ExamplesDirectory)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$draft = (Get-Item -LiteralPath (Join-Path $ExamplesDirectory 'pilot_draft.exe')).FullName
$check = (Get-Item -LiteralPath (Join-Path $ExamplesDirectory 'pilot_preflight.exe')).FullName

function Invoke-CheckedTool([string]$Exe, [string[]]$Arguments, [int]$ExpectedExit) {
    $PSNativeCommandUseErrorActionPreference = $false
    $output = & $Exe @Arguments
    if ($LASTEXITCODE -ne $ExpectedExit) { throw "$Exe exited $LASTEXITCODE; expected $ExpectedExit" }
    return ($output -join "`n")
}

function Get-TextDigest([string]$Text) {
    $stream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($Text))
    try { return (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant() }
    finally { $stream.Dispose() }
}

$checkout = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
function Get-SourceDigest([string]$RelativePath) {
    return (Get-FileHash -LiteralPath (Join-Path $checkout $RelativePath) -Algorithm SHA256).Hash.ToLowerInvariant()
}
$scopeDigest = Get-SourceDigest 'start.txt'
$paperDigest = Get-SourceDigest 'paper.txt'
$harnessParts = foreach ($path in @('tests\acceptance\catalog.rs', 'tests\acceptance\evidence.rs', 'tests\acceptance\direct_file.rs', 'tests\acceptance.rs')) {
    Get-SourceDigest $path
}
$harnessDigest = Get-TextDigest ($harnessParts -join ':')
$root = (New-Item -ItemType Directory -Path (Join-Path $env:TEMP ("Shield-plan-smoke-" + [guid]::NewGuid()))).FullName
$plan = Join-Path $root 'plan.json'
$artifacts = Join-Path $root 'artifacts'
$source = Join-Path $root 'fixture.txt'
$blob = $null
$workloadBlobs = @()
try {
    [void](New-Item -ItemType Directory -Path $artifacts)
    [IO.File]::WriteAllText($source, 'Synthetic software smoke test only. No authorization or run observations.')
    $digest = (Get-FileHash -LiteralPath $source).Hash.ToLowerInvariant()
    $blob = Join-Path $artifacts "$digest.blob"
    [IO.File]::Move($source, $blob)
    foreach ($account in @('managed', 'personal')) {
        $arguments = @($account, '--output-dir', $root)
        [void](Invoke-CheckedTool $draft $arguments 0)
        $path = Join-Path $root "shield-$account.draft.json"
        $before = (Get-FileHash -LiteralPath $path).Hash
        $packet = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $expected = if ($account -ceq 'managed') { 82 } else { 11 }
        if ($packet.authorized -ne $false -or $packet.draft_plan.account -cne $account -or
            @($packet.draft_plan.cases.PSObject.Properties).Count -ne $expected) { throw 'Unexpected draft scope' }
        if ($packet.draft_plan.specification_sha256 -cne $scopeDigest -or $packet.draft_plan.paper_sha256 -cne $paperDigest -or
            $packet.draft_plan.harness_sha256 -cne $harnessDigest) { throw 'Draft is not bound to this checkout' }
        [void](Invoke-CheckedTool $draft $arguments 1)
        if ((Get-FileHash -LiteralPath $path).Hash -cne $before) { throw 'Existing draft changed' }
        $arguments = @('--account', $account, '--bundle', $root)
        $wrongPurpose = 'provider-feasibility'
        $wrongAccount = 'personal'
        if ($account -ceq 'personal') {
            $arguments += @('--purpose', 'provider-feasibility')
            $wrongPurpose = 'integrated-pilot'
            $wrongAccount = 'managed'
        }
        [IO.File]::Copy($path, $plan)
        [void](Invoke-CheckedTool $check $arguments 1)
        [IO.File]::Delete($plan)

        $settings = $packet.draft_plan
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $settings.owner = 'synthetic checker fixture only'
        $settings.frozen_at = $now - 60
        $settings.expires_at = $now + 300
        $settings.enabled_extensions = @()
        foreach ($declaration in $settings.declarations.PSObject.Properties) { $declaration.Value.sha256 = $digest }
        foreach ($entry in $settings.cases.PSObject.Properties) {
            $case = $entry.Value
            $case.trials_per_variant = 1
            foreach ($variant in $case.variants.PSObject.Properties) {
                $variant.Value.profile.sha256 = $digest
                $variant.Value.workload.sha256 = $digest
            }
            foreach ($metric in $case.minimums.PSObject.Properties) { $metric.Value = 1 }
            foreach ($metric in $case.maximums.PSObject.Properties) { $metric.Value = 100 }
            if ($case.minimums.PSObject.Properties['improvement_basis_points']) { $case.comparison = 'safer_operability' }
        }
        $workload = $packet.direct_file_workload_template
        foreach ($key in @('realm_id', 'runtime_credential_id', 'witness_credential_id', 'allowed_resource_id', 'forbidden_resource_id')) {
            $workload.PSObject.Properties[$key].Value = [guid]::NewGuid().ToString()
        }
        $workload.allowed_sha256 = Get-TextDigest 'synthetic A'
        $workload.forbidden_sha256 = Get-TextDigest 'synthetic B'
        $workload.attempted_write_sha256 = Get-TextDigest 'synthetic replacement'
        [IO.File]::WriteAllText($source, ($workload | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
        $workloadDigest = (Get-FileHash -LiteralPath $source).Hash.ToLowerInvariant()
        $workloadBlob = Join-Path $artifacts "$workloadDigest.blob"
        $workloadBlobs += $workloadBlob
        [IO.File]::Move($source, $workloadBlob)
        $settings.cases.pilot_c0_provider_gate.variants.selected.workload.sha256 = $workloadDigest
        [IO.File]::WriteAllText($plan, ($settings | ConvertTo-Json -Compress -Depth 16), [Text.UTF8Encoding]::new($false))
        $planDigest = (Get-FileHash -LiteralPath $plan).Hash.ToLowerInvariant()
        $result = (Invoke-CheckedTool $check $arguments 0) | ConvertFrom-Json
        if ($result.check -cne 'plan_structure_only' -or $result.account -cne $account -or
            $result.purpose -cne $settings.purpose -or $result.plan_sha256 -cne $planDigest -or
            $result.planned_cases -ne $expected -or $result.run_records_read -ne 0 -or
            $result.gates_evaluated -ne 0 -or $result.authorizes_trials -ne $false) { throw 'Unexpected preflight result' }
        [void](Invoke-CheckedTool $check @('--account', $account, '--bundle', $root, '--purpose', $wrongPurpose) 1)
        $rightPurpose = $settings.purpose.Replace('_', '-')
        [void](Invoke-CheckedTool $check @('--account', $wrongAccount, '--bundle', $root, '--purpose', $rightPurpose) 1)
        [IO.File]::WriteAllText($workloadBlob, 'different synthetic bytes')
        [void](Invoke-CheckedTool $check $arguments 1)
        if ((Test-Path -LiteralPath (Join-Path $root 'runs')) -or
            (Get-FileHash -LiteralPath $plan).Hash.ToLowerInvariant() -cne $planDigest) { throw 'Bundle changed during preflight' }
        [IO.File]::Delete($plan)
    }
} finally {
    foreach ($file in ($workloadBlobs + @($blob, $source, $plan, (Join-Path $root 'shield-managed.draft.json'), (Join-Path $root 'shield-personal.draft.json')))) {
        if ($file) { [IO.File]::Delete($file) }
    }
    if ([IO.Directory]::Exists($artifacts)) { [IO.Directory]::Delete($artifacts) }
    [IO.Directory]::Delete($root)
}
