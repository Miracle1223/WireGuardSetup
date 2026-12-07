[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$')]
    [string]$ServerName,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+$')]
    [string]$SpeedtestServerId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$runCount = 3

$speedtest = Get-Command -Name 'speedtest.exe' -CommandType Application -ErrorAction SilentlyContinue
if (-not $speedtest) {
    $localSpeedtest = Join-Path $PSScriptRoot 'speedtest.exe'
    if (Test-Path -LiteralPath $localSpeedtest -PathType Leaf) {
        $speedtestPath = $localSpeedtest
    }
    else {
        throw 'Ookla Speedtest CLI not found. Put speedtest.exe beside this script or add it to PATH.'
    }
}
else {
    $speedtestPath = $speedtest.Source
}

$resultsDirectory = Join-Path $env:LOCALAPPDATA 'WireGuardSetup'
if (-not (Test-Path -LiteralPath $resultsDirectory -PathType Container)) {
    New-Item -Path $resultsDirectory -ItemType Directory -Force | Out-Null
}
$resultsPath = Join-Path $resultsDirectory 'vpn-benchmark-results.csv'

Write-Host 'This will run three upload/download tests, use bandwidth, and send test traffic and your public egress IP to Ookla.'
Write-Host 'Review Ookla terms and privacy information before continuing: https://www.speedtest.net/about/terms and https://www.speedtest.net/about/privacy'
$confirmation = (Read-Host 'Type Y or YES to continue').Trim()
if ($confirmation -notmatch '^(?i:y|yes)$') {
    Write-Host 'Benchmark cancelled.'
    exit 1
}

function Get-Median {
    param([double[]]$Values)

    $sorted = @($Values | Sort-Object)
    $middle = [int][Math]::Floor($sorted.Count / 2)
    if (($sorted.Count % 2) -eq 1) {
        return [double]$sorted[$middle]
    }

    return ([double]$sorted[$middle - 1] + [double]$sorted[$middle]) / 2
}

$newResults = @()
for ($run = 1; $run -le $runCount; $run++) {
    Write-Host "Running test $run of $runCount for $ServerName (Speedtest server $SpeedtestServerId)..."
    $output = & $speedtestPath --accept-license --accept-gdpr --format=json --progress=no "--server-id=$SpeedtestServerId" 2>&1
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        if ($output) {
            Write-Host 'Speedtest diagnostic output:'
            $output | ForEach-Object { Write-Host "  $_" }
        }
        throw "Ookla Speedtest failed on run $run with exit code $exitCode."
    }

    $result = ($output -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop
    if (-not $result.ping -or -not $result.download -or -not $result.upload -or -not $result.server) {
        throw "Ookla Speedtest returned incomplete data on run $run."
    }
    if ([string]$result.server.id -ne $SpeedtestServerId) {
        throw "Ookla Speedtest used server ID $($result.server.id), not the requested ID $SpeedtestServerId."
    }
    if ($null -eq $result.ping.latency -or $null -eq $result.ping.jitter -or
        $null -eq $result.download.bandwidth -or $null -eq $result.upload.bandwidth) {
        throw "Ookla Speedtest omitted a required metric on run $run."
    }

    $downloadMbps = [double]$result.download.bandwidth * 8 / 1000000
    $uploadMbps = [double]$result.upload.bandwidth * 8 / 1000000
    $latencyMs = [double]$result.ping.latency
    $jitterMs = [double]$result.ping.jitter
    if ($downloadMbps -le 0 -or $uploadMbps -le 0 -or $latencyMs -le 0 -or $jitterMs -lt 0) {
        throw "Ookla Speedtest returned an invalid metric on run $run."
    }

    $newResults += [pscustomobject][ordered]@{
        TimestampUtc     = [DateTime]::UtcNow.ToString('o')
        ServerName       = $ServerName
        SpeedtestServerId = $SpeedtestServerId
        SpeedtestServer  = [string]$result.server.name
        SpeedtestLocation = [string]$result.server.location
        EgressIp         = [string]$result.interface.externalIp
        LatencyMs        = [Math]::Round($latencyMs, 2)
        JitterMs         = [Math]::Round($jitterMs, 2)
        DownloadMbps     = [Math]::Round($downloadMbps, 2)
        UploadMbps       = [Math]::Round($uploadMbps, 2)
    }
}

$existingResults = @()
if (Test-Path -LiteralPath $resultsPath -PathType Leaf) {
    $existingResults = @(Import-Csv -LiteralPath $resultsPath)
}

$preservedResults = @($existingResults | Where-Object {
    $_.ServerName -ne $ServerName -or $_.SpeedtestServerId -ne $SpeedtestServerId
})
$allResults = @($preservedResults) + @($newResults)
$allResults | Export-Csv -LiteralPath $resultsPath -NoTypeInformation -Encoding UTF8

$comparisonResults = @($allResults | Where-Object { $_.SpeedtestServerId -eq $SpeedtestServerId })
$summaries = @(
    $comparisonResults |
        Group-Object -Property ServerName |
        ForEach-Object {
            $group = $_.Group
            [pscustomobject]@{
                ServerName        = $_.Name
                Samples           = $group.Count
                EgressIp          = [string]$group[-1].EgressIp
                SpeedtestServer   = [string]$group[-1].SpeedtestServer
                LatencyMs         = Get-Median -Values ([double[]]@($group | ForEach-Object { [double]$_.LatencyMs }))
                JitterMs          = Get-Median -Values ([double[]]@($group | ForEach-Object { [double]$_.JitterMs }))
                DownloadMbps      = Get-Median -Values ([double[]]@($group | ForEach-Object { [double]$_.DownloadMbps }))
                UploadMbps        = Get-Median -Values ([double[]]@($group | ForEach-Object { [double]$_.UploadMbps }))
            }
        }
)

$maxDownload = ($summaries | Measure-Object -Property DownloadMbps -Maximum).Maximum
$maxUpload = ($summaries | Measure-Object -Property UploadMbps -Maximum).Maximum
$minLatency = ($summaries | Measure-Object -Property LatencyMs -Minimum).Minimum
$minJitter = ($summaries | Measure-Object -Property JitterMs -Minimum).Minimum
$rankedResults = @(
    foreach ($summary in $summaries) {
        $score = $null
        if ($summaries.Count -ge 2) {
            $downloadFactor = $summary.DownloadMbps / $maxDownload
            $uploadFactor = $summary.UploadMbps / $maxUpload
            $latencyFactor = $minLatency / $summary.LatencyMs
            $jitterFactor = (1 + $minJitter) / (1 + $summary.JitterMs)
            $score = [Math]::Round(
                100 * [Math]::Pow(
                    $downloadFactor * $uploadFactor * $latencyFactor * $jitterFactor,
                    0.25
                ),
                1
            )
        }
        [pscustomobject]@{
            ServerName      = $summary.ServerName
            Score           = $score
            DownloadMbps    = $summary.DownloadMbps
            UploadMbps      = $summary.UploadMbps
            LatencyMs       = $summary.LatencyMs
            JitterMs        = $summary.JitterMs
            Samples         = $summary.Samples
            EgressIp        = $summary.EgressIp
            SpeedtestServer = $summary.SpeedtestServer
        }
    }
)

Write-Host ''
Write-Host "Results for $ServerName (median of $runCount runs):"
$currentResult = $rankedResults | Where-Object { $_.ServerName -eq $ServerName }
$currentResult | Format-Table ServerName, Score, DownloadMbps, UploadMbps, LatencyMs, JitterMs, EgressIp -AutoSize
Write-Host "Comparison using Speedtest server ${SpeedtestServerId}:"
$rankedResults |
    Sort-Object -Property Score -Descending |
    Format-Table ServerName, Score, DownloadMbps, UploadMbps, LatencyMs, JitterMs, Samples -AutoSize

if ($rankedResults.Count -ge 2) {
    $best = $rankedResults | Sort-Object -Property Score -Descending | Select-Object -First 1
    Write-Host "Best balanced result so far: $($best.ServerName) (score $($best.Score)/100)"
}
else {
    Write-Host 'Run this benchmark while connected to at least one other VPS to calculate balanced scores.'
}

Write-Host "Saved results to: $resultsPath"
