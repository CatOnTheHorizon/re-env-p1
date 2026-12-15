# re-env-p1 doctor: check Python, dependencies, config and tool paths
# Usage: powershell -ExecutionPolicy Bypass -File doctor\check.ps1

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$script:okCount = 0
$script:warnCount = 0
$script:missCount = 0

function Report {
    param([string]$Status, [string]$Message)
    switch ($Status) {
        "OK"   { $script:okCount++ }
        "WARN" { $script:warnCount++ }
        "MISS" { $script:missCount++ }
    }
    Write-Host ("[{0}] {1}" -f $Status, $Message)
}

Write-Host "== re-env-p1 doctor =="
Write-Host "Package root: $root"
Write-Host ""

# --- Python ---
$python = $null
foreach ($cand in @("python", "python3", "py")) {
    $cmd = Get-Command $cand -ErrorAction SilentlyContinue
    if ($cmd) {
        $ver = & $cand -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -eq 0 -and $ver) {
            $python = $cand
            $parts = $ver.Split(".")
            if ([int]$parts[0] -gt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 10)) {
                Report "OK" "Python $ver ($cand)"
            } else {
                Report "WARN" "Python $ver found ($cand), 3.10+ recommended"
            }
            break
        }
    }
}
if (-not $python) { Report "MISS" "Python not found in PATH (need 3.10+)" }

# --- Python packages ---
if ($python) {
    $mods = @("pefile","requests","docx","openpyxl","oletools","capstone","unicorn","yara","yara_x","lxml","cryptography")
    $modList = ($mods | ForEach-Object { "'$_'" }) -join ","
    $pyCode = "import importlib.util as u; mods=[$modList]; print(','.join(m for m in mods if u.find_spec(m) is None))"
    $missing = & $python -c $pyCode 2>$null
    if ($LASTEXITCODE -ne 0) {
        Report "WARN" "Could not check Python packages"
    } elseif ([string]::IsNullOrWhiteSpace($missing)) {
        Report "OK" "All Python packages present"
    } else {
        Report "MISS" ("Missing Python packages: " + $missing + " (run: python -m pip install -r requirements.txt)")
    }
}

# --- Config files ---
$pathsFile = Join-Path $root "config\paths.json"
$toolsFile = Join-Path $root "config\tools.json"
$credFile  = Join-Path $root "config\credentials.md"

if (Test-Path $pathsFile) { Report "OK" "config\paths.json exists" }
else { Report "WARN" "config\paths.json missing (copy from paths.example.json)" }

if (Test-Path $toolsFile) { Report "OK" "config\tools.json exists" }
else { Report "WARN" "config\tools.json missing (copy from tools.example.json)" }

if (Test-Path $credFile) { Report "OK" "config\credentials.md exists" }
else { Report "WARN" "config\credentials.md missing (optional; copy from example)" }

# --- Tool paths ---
if (Test-Path $pathsFile) {
    try {
        $paths = Get-Content $pathsFile -Raw | ConvertFrom-Json
        $checked = 0
        foreach ($p in $paths.PSObject.Properties) {
            $val = $p.Value
            if ($val -is [string] -and $val -ne "" -and $p.Name -notin @("case_root", "python")) {
                $checked++
                if (Test-Path $val) { Report "OK" ("tool path: {0} = {1}" -f $p.Name, $val) }
                else { Report "MISS" ("tool path not found: {0} = {1}" -f $p.Name, $val) }
            }
        }
        if ($checked -eq 0) { Report "WARN" "No tool paths configured in config\paths.json yet" }
    } catch {
        Report "WARN" "Failed to parse config\paths.json"
    }
}

# --- Tools selection ---
if (Test-Path $toolsFile) {
    try {
        $tools = Get-Content $toolsFile -Raw | ConvertFrom-Json
        Write-Host ""
        Write-Host "Selected tools:"
        Write-Host ("  disassembler = {0}" -f $tools.disassembler)
        Write-Host ("  debugger     = {0}" -f $tools.debugger)
        Write-Host ("  sandbox      = {0}" -f $tools.sandbox)
        Write-Host ("  intel        = {0}" -f $tools.intel)
        Write-Host ("  sample_egress= {0}" -f $tools.sample_egress)
    } catch {
        Report "WARN" "Failed to parse config\tools.json"
    }
}

# --- Sanity: skill directories ---
$skillsCore = Join-Path $root "skills\core"
$skillsOpt  = Join-Path $root "skills\optional"
if (Test-Path $skillsCore) {
    $n = (Get-ChildItem $skillsCore -Directory).Count
    Report "OK" "skills\core: $n skills"
} else { Report "MISS" "skills\core missing" }
if (Test-Path $skillsOpt) {
    $n = (Get-ChildItem $skillsOpt -Directory).Count
    Report "OK" "skills\optional: $n skills"
}

Write-Host ""
Write-Host ("Summary: {0} OK, {1} WARN, {2} MISS" -f $script:okCount, $script:warnCount, $script:missCount)
if ($script:missCount -gt 0) { exit 1 } else { exit 0 }
