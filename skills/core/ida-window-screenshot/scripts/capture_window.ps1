param(
    [string]$ProcessName = "",
    [int]$ProcessId = 0,
    [string]$TitleRegex = "",
    [string]$OutputDir = ".",
    [string]$OutputFile = "",
    [switch]$ListWindows
)

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

$signature = @"
using System;
using System.Runtime.InteropServices;

public static class NativeWindowApi
{
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

    [DllImport("user32.dll")]
    public static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, int nFlags);
}
"@

Add-Type -TypeDefinition $signature -ErrorAction SilentlyContinue

function Get-VisibleMainWindows {
    Get-Process |
        Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle } |
        ForEach-Object {
            [PSCustomObject]@{
                ProcessName = $_.ProcessName
                Id = $_.Id
                Handle = $_.MainWindowHandle
                Title = $_.MainWindowTitle
            }
        }
}

$windows = Get-VisibleMainWindows

if ($ListWindows) {
    $windows |
        Sort-Object ProcessName, Title |
        Format-Table -AutoSize ProcessName, Id, Handle, Title
    exit 0
}

if ($ProcessName) {
    $windows = $windows | Where-Object { $_.ProcessName -ieq $ProcessName }
}

if ($ProcessId -ne 0) {
    $windows = $windows | Where-Object { $_.Id -eq $ProcessId }
}

if ($TitleRegex) {
    $windows = $windows | Where-Object { $_.Title -match $TitleRegex }
}

$target = $windows | Select-Object -First 1
if (-not $target) {
    throw "No matching visible window found. Try -ListWindows, then pass -ProcessName or -TitleRegex."
}

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

if (-not $OutputFile) {
    $safeName = ($target.ProcessName + "_" + $target.Id + "_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".png")
    $OutputFile = $safeName
}

$outPath = Join-Path $OutputDir $OutputFile

[NativeWindowApi]::ShowWindow($target.Handle, 9) | Out-Null
[NativeWindowApi]::SetForegroundWindow($target.Handle) | Out-Null
Start-Sleep -Milliseconds 500

$rect = New-Object NativeWindowApi+RECT
if (-not [NativeWindowApi]::GetWindowRect($target.Handle, [ref]$rect)) {
    throw "GetWindowRect failed for handle $($target.Handle)."
}

$width = $rect.Right - $rect.Left
$height = $rect.Bottom - $rect.Top
if ($width -le 0 -or $height -le 0) {
    throw "Window has invalid bounds: $width x $height."
}

$bitmap = New-Object System.Drawing.Bitmap $width, $height
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
try {
    $hdc = $graphics.GetHdc()
    try {
        $printed = [NativeWindowApi]::PrintWindow($target.Handle, $hdc, 2)
    }
    finally {
        $graphics.ReleaseHdc($hdc)
    }

    if (-not $printed) {
        $graphics.CopyFromScreen($rect.Left, $rect.Top, 0, 0, $bitmap.Size)
    }

    $bitmap.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
}
finally {
    $graphics.Dispose()
    $bitmap.Dispose()
}

[PSCustomObject]@{
    Path = (Resolve-Path -LiteralPath $outPath).Path
    ProcessName = $target.ProcessName
    ProcessId = $target.Id
    Title = $target.Title
    Width = $width
    Height = $height
} | ConvertTo-Json -Depth 3
