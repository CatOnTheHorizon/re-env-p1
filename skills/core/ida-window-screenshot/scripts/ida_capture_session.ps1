#requires -Version 5.1
<#
.SYNOPSIS
    Single-instance IDA screenshot session driver.

.DESCRIPTION
    The ONLY sanctioned way to run scripted (non-interactive) IDA captures.
    It launches IDA exactly once for a whole shot plan, waits for the in-IDA
    runner to write its manifest, validates every frame, and refuses to start
    when another IDA already has the same database open.

    Why: launching IDA per frame cold-starts auto-analysis every time (tens of
    seconds to minutes per frame) and looks like the window flickering open and
    closed. One session = one launch = all frames.

.PARAMETER Database
    Path to the .i64/.idb to open.

.PARAMETER Plan
    Path to the shot plan JSON consumed by ida_shot_plan.py.

.PARAMETER IdaExe
    Optional explicit IDA GUI executable (ida.exe; NOT idat.exe).

.PARAMETER TimeoutMinutes
    Hard cap for the whole session (default 30).

.PARAMETER AllowParallel
    Bypass the "another IDA already has this DB open" guard. Rarely correct.

.PARAMETER DryRun
    Print the exact command line without launching.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File ida_capture_session.ps1 `
      -Database E:\virus\case\sample.i64 `
      -Plan C:\case\screenshots\shot_plan.json
#>
param(
    [Parameter(Mandatory = $true)][string]$Database,
    [Parameter(Mandatory = $true)][string]$Plan,
    [string]$IdaExe = "",
    [int]$TimeoutMinutes = 30,
    [switch]$AllowParallel,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message, [int]$Code) {
    Write-Host ""
    Write-Host "[ida-capture] STOP: $Message" -ForegroundColor Red
    exit $Code
}

function Resolve-IdaExe {
    param([string]$Explicit)
    if ($Explicit) {
        if (Test-Path -LiteralPath $Explicit) { return (Resolve-Path -LiteralPath $Explicit).Path }
        Fail "IDA executable not found: $Explicit" 1
    }
    $candidates = @()
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $root) { continue }
        $candidates += Get-ChildItem -LiteralPath $root -Directory -Filter "IDA*" -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName "ida.exe" }
    }
    $found = $candidates | Where-Object { Test-Path -LiteralPath $_ } |
        Sort-Object -Descending | Select-Object -First 1
    if (-not $found) {
        Fail "IDA not found under Program Files; pass -IdaExe explicitly (ida.exe, not idat.exe)" 1
    }
    return $found
}

function Ensure-IdaWindow([int]$ProcessId) {
    if (-not ("IdaCaptureNative" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class IdaCaptureNative {
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
}
"@
    }
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
        if (-not $proc) { return }
        if ($proc.MainWindowHandle -ne 0) {
            [IdaCaptureNative]::ShowWindow($proc.MainWindowHandle, 3) | Out-Null
            [IdaCaptureNative]::SetForegroundWindow($proc.MainWindowHandle) | Out-Null
            return
        }
        Start-Sleep -Milliseconds 500
    }
}

if (-not (Test-Path -LiteralPath $Database)) { Fail "database not found: $Database" 1 }
if (-not (Test-Path -LiteralPath $Plan)) { Fail "plan not found: $Plan" 1 }

$Database = (Resolve-Path -LiteralPath $Database).Path
$Plan = (Resolve-Path -LiteralPath $Plan).Path
$IdaExe = Resolve-IdaExe -Explicit $IdaExe
$scriptPath = Join-Path $PSScriptRoot "ida_shot_plan.py"
if (-not (Test-Path -LiteralPath $scriptPath)) { Fail "runner missing: $scriptPath" 1 }

# IDA 9.x ships a single ida.exe for both 32/64-bit databases; idat.exe is the
# text-mode binary and cannot render widgets.
if ([System.IO.Path]::GetFileName($IdaExe).ToLowerInvariant() -eq "idat.exe") {
    Fail "idat.exe is text mode and cannot capture widgets; use ida.exe" 1
}

$planDir = Split-Path -Parent $Plan
$planObj = Get-Content -LiteralPath $Plan -Raw | ConvertFrom-Json
if (-not $planObj.out_dir) { Fail "plan missing out_dir" 1 }
$outDir = [string]$planObj.out_dir
if (-not [System.IO.Path]::IsPathRooted($outDir)) {
    $outDir = Join-Path $planDir $outDir
}
$manifestPath = Join-Path $outDir "_capture_manifest.json"
$lockPath = Join-Path $planDir ".ida_capture.lock"
$logPath = Join-Path $planDir "capture_session.log"
$dbBase = [System.IO.Path]::GetFileName($Database)
$shotCount = @($planObj.shots).Count
if ($shotCount -lt 1) { Fail "plan has no shots; add entries under 'shots'" 1 }

# ---- Guard 1: another IDA already has this database open -------------------
$existing = @(Get-Process -Name ida, ida64, idapro -ErrorAction SilentlyContinue | Where-Object {
        $_.MainWindowTitle -and $_.MainWindowTitle.Contains($dbBase)
    })
if ($existing.Count -gt 0 -and -not $AllowParallel) {
    $pids = ($existing | ForEach-Object { $_.Id }) -join ", "
    Fail ("IDA already has $dbBase open (PID $pids). Do NOT start a second instance. " +
        "Capture from the live window with capture_window.ps1, or close it first. " +
        "Use -AllowParallel only if you deliberately need a second database handle.") 2
}

# ---- Guard 2: a capture session lock --------------------------------------
if (Test-Path -LiteralPath $lockPath) {
    $lockPid = 0
    try { $lockPid = [int](Get-Content -LiteralPath $lockPath -Raw).Trim() } catch { }
    if ($lockPid -gt 0 -and (Get-Process -Id $lockPid -ErrorAction SilentlyContinue)) {
        Fail "another capture session is running (PID $lockPid); wait for it instead of relaunching" 3
    }
    Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
}

# ---- Relaunch-loop visibility --------------------------------------------
$priorLaunches = 0
if (Test-Path -LiteralPath $logPath) {
    $priorLaunches = @(Get-Content -LiteralPath $logPath | Where-Object { $_ -match [regex]::Escape($dbBase) }).Count
}
if ($priorLaunches -ge 2) {
    Write-Host ""
    Write-Host "[ida-capture] WARNING: $priorLaunches prior capture launches recorded for $dbBase." -ForegroundColor Yellow
    Write-Host "  Repeated launches usually mean a bad frame is being 'fixed' by restarting IDA." -ForegroundColor Yellow
    Write-Host "  Fix the plan or the live view instead; a launch-per-frame loop is forbidden." -ForegroundColor Yellow
}

$argList = @(
    "-A",
    "-S`"$scriptPath`"",
    "`"$Database`""
)
$commandLine = "$IdaExe $($argList -join ' ')"

if ($DryRun) {
    Write-Host "[ida-capture] dry run:"
    Write-Host "  $commandLine"
    Write-Host "  IDA_SHOT_JOB=$Plan"
    exit 0
}

New-Item -ItemType Directory -Path $outDir -Force | Out-Null
if (Test-Path -LiteralPath $manifestPath) { Remove-Item -LiteralPath $manifestPath -Force }

$env:IDA_SHOT_JOB = $Plan
$launchTime = Get-Date
Write-Host "[ida-capture] launching IDA once for $shotCount frame(s): $commandLine"
$proc = Start-Process -FilePath $IdaExe -ArgumentList $argList -PassThru
Set-Content -LiteralPath $lockPath -Value $proc.Id -Encoding ASCII

try {
    Ensure-IdaWindow -ProcessId $proc.Id

    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $manifestReady = $false
    while ((Get-Date) -lt $deadline) {
        $p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
        if (-not $p) { break }
        if (Test-Path -LiteralPath $manifestPath) {
            $age = (Get-Date) - (Get-Item -LiteralPath $manifestPath).LastWriteTime
            if ($age.TotalSeconds -lt ($TimeoutMinutes * 60)) { $manifestReady = $true; break }
        }
        Start-Sleep -Seconds 2
    }

    $p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
    if ($p) {
        Write-Host "[ida-capture] timeout after $TimeoutMinutes minute(s); IDA (PID $($proc.Id)) is still running." -ForegroundColor Red
        Write-Host "  Do not launch another instance. Inspect the open window, or close it deliberately." -ForegroundColor Red
        exit 4
    }

    if (-not $manifestReady -and -not (Test-Path -LiteralPath $manifestPath)) {
        Fail "IDA exited without writing a manifest (script error before capture); check the plan JSON" 1
    }

    # ---- Validate every frame ---------------------------------------------
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

    if ($manifest.blocked_by_audit) {
        Write-Host "[ida-capture] capture BLOCKED by the annotation audit: no frames were taken." -ForegroundColor Red
        Write-Host "  Detail: $(Join-Path $outDir '_annotate_audit.txt')" -ForegroundColor Yellow
        Write-Host "  Fix the renames/Chinese comments (prep_script or the live IDB) and re-run this plan." -ForegroundColor Yellow
        exit 6
    }

    if (@($manifest.shots).Count -eq 0) {
        Fail "manifest contains no frames; check the plan's shots[]" 1
    }

    $okCount = 0
    $failCount = 0
    foreach ($shot in @($manifest.shots)) {
        $sizeOk = $false
        $bytes = 0
        if ($shot.path -and (Test-Path -LiteralPath $shot.path)) {
            $bytes = (Get-Item -LiteralPath $shot.path).Length
            $sizeOk = $bytes -gt 4096
        }
        $dimsOk = ($shot.width -ge 300 -and $shot.height -ge 150)
        if ($shot.ok -and $sizeOk -and $dimsOk) {
            $okCount++
            Write-Host ("  OK   {0} ({1}x{2}, {3:N0} bytes)" -f $shot.path, $shot.width, $shot.height, $bytes)
        } else {
            $failCount++
            Write-Host ("  FAIL {0} ok={1} {2}x{3} bytes={4} {5}" -f $shot.path, $shot.ok, $shot.width, $shot.height, $bytes, $shot.error) -ForegroundColor Red
        }
    }

    $duration = [int]((Get-Date) - $launchTime).TotalSeconds
    $line = "{0}`t{1}`tpid={2}`tshots={3}/{4}`t{5}s`tplan={6}" -f `
        (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $dbBase, $proc.Id, $okCount, ($okCount + $failCount), $duration, $Plan
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8

    Write-Host ""
    Write-Host "[ida-capture] session finished in ${duration}s: $okCount ok, $failCount failed (launch #$($priorLaunches + 1) for this DB)"
    if ($failCount -gt 0) { exit 5 }
    exit 0
}
finally {
    Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
    Remove-Item Env:\IDA_SHOT_JOB -ErrorAction SilentlyContinue
}
