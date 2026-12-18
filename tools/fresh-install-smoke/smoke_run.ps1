<#
.SYNOPSIS
    One repeatable fresh-install smoke run: empty data, empty cache, no
    mods, a fixed time budget, and an honest record of how it ended.

.DESCRIPTION
    The run never touches an existing install's saves, settings, or
    caches. It creates new data and cache folders inside -OutDir, sets
    LARP_NO_MODS=1, launches through the documented
    `run "<game_exe>" --execute` entry point, waits -Seconds, records
    whether the window was still responding, then asks the window to
    close and waits -GraceSeconds.

    How the process ended matters as much as whether it started, so the
    script records it plainly. If the close request does not end the
    process inside the grace period, the script stops it and writes
    "forced" to stop.txt. A forced stop is a finding, not a cleanup
    detail to hide: it is how the window-recreation shutdown bug in the
    accompanying report was caught, twice, in two independent runs.

    What this proves is narrow. Reaching a responsive window with
    presented frames is initial launch. It is not world loading, not
    sustained gameplay, and not a performance measurement -- the cache
    is cold by design, and nothing here replays input or resets driver
    caches. Treat the frame numbers as a sanity check on the run's
    shape, and use tools/frame-report for anything you intend to quote.

    You supply your own title. Nothing here downloads, copies, or
    modifies it; larp reads it exactly as it would in normal use.

    Provenance, so nobody has to guess: the protocol is the one Astra
    used on 2026-12-18, but the original launch commands were not saved
    as a script. This file is a reconstruction from that run's written
    protocol and its artifacts (stop.txt, exit.txt, window.txt, separate
    stdout/stderr). The Python tools beside it are the originals,
    cleaned up. Run with -DryRun first and read the plan.

.EXAMPLE
    .\smoke_run.ps1 -LarpExe C:\larp\bin\larp.exe -GameExe D:\title\game.exe `
        -OutDir .\runs\reference -Seconds 90

.EXAMPLE
    .\smoke_run.ps1 -LarpExe C:\larp\bin\larp.exe -GameExe D:\title\game.exe `
        -OutDir .\runs\reference -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$LarpExe,
    [Parameter(Mandatory)][string]$GameExe,
    [Parameter(Mandatory)][string]$OutDir,
    [ValidateRange(5, 3600)][int]$Seconds = 90,
    [ValidateRange(1, 300)][int]$GraceSeconds = 10,
    [ValidateSet('series-x', 'series-s')][string]$Console,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

$out = [IO.Path]::GetFullPath($OutDir)
$data = Join-Path $out 'data'
$cache = Join-Path $out 'cache'
$arguments = @('run', "`"$GameExe`"", '--execute')
if ($Console) { $arguments += @('--console', $Console) }

Write-Host "larp      $LarpExe"
Write-Host "title     $GameExe"
Write-Host "arguments $($arguments -join ' ')"
Write-Host "data      $data   (new, empty)"
Write-Host "cache     $cache   (new, empty)"
Write-Host "env       LARP_NO_MODS=1"
Write-Host "budget    $Seconds s, then a close request and $GraceSeconds s of grace"

if ($DryRun) {
    Write-Host 'dry run: nothing was created and nothing was launched'
    exit 0
}

foreach ($exe in $LarpExe, $GameExe) {
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "not found: $exe"
    }
}
if (Test-Path -LiteralPath $out) {
    # Reusing a run directory would quietly turn a fresh-install test
    # into a warm-cache one, and the logs would not say so.
    throw "$out already exists; each run gets a new directory"
}
New-Item -ItemType Directory -Force -Path $data, $cache | Out-Null

$saved = @{}
foreach ($name in 'LARP_DATA_DIR', 'LARP_CACHE_DIR', 'LARP_NO_MODS', 'LARP_GAME_DIR') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}
$process = $null
try {
    $env:LARP_DATA_DIR = $data
    $env:LARP_CACHE_DIR = $cache
    $env:LARP_NO_MODS = '1'
    Remove-Item Env:LARP_GAME_DIR -ErrorAction SilentlyContinue

    $process = Start-Process -FilePath $LarpExe -ArgumentList $arguments -PassThru `
        -RedirectStandardOutput (Join-Path $out 'stdout.log') `
        -RedirectStandardError (Join-Path $out 'stderr.log')
    $process.Id | Set-Content -LiteralPath (Join-Path $out 'pid.txt')
    Write-Host "started pid $($process.Id); waiting $Seconds s"

    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline -and -not $process.HasExited) {
        Start-Sleep -Milliseconds 500
        $process.Refresh()
    }

    if ($process.HasExited) {
        'exited on its own inside the budget' |
            Set-Content -LiteralPath (Join-Path $out 'stop.txt')
    }
    else {
        $process.Refresh()
        [pscustomobject]@{
            Id              = $process.Id
            MainWindowTitle = $process.MainWindowTitle
            Responding      = $process.Responding
            CPU             = $process.CPU
        } | Format-List | Out-String |
            Set-Content -LiteralPath (Join-Path $out 'window.txt')

        $asked = $process.CloseMainWindow()
        if ($process.WaitForExit($GraceSeconds * 1000)) {
            "graceful (close request delivered: $asked)" |
                Set-Content -LiteralPath (Join-Path $out 'stop.txt')
        }
        else {
            # Say so in the artifact, not just on the console. Whoever
            # reads this run later needs to know the exit code below
            # belongs to the harness, not to larp.
            "forced: still running $GraceSeconds s after the close request " +
            "(close request delivered: $asked); exit.txt is the harness stop, " +
            'not a larp exit code' |
                Set-Content -LiteralPath (Join-Path $out 'stop.txt')
            $process.Kill()
            $process.WaitForExit()
        }
    }
    $process.ExitCode | Set-Content -LiteralPath (Join-Path $out 'exit.txt')
}
finally {
    foreach ($name in $saved.Keys) {
        [Environment]::SetEnvironmentVariable($name, $saved[$name])
    }
}

Write-Host "run recorded in $out"
Write-Host (Get-Content -LiteralPath (Join-Path $out 'stop.txt') -Raw)
