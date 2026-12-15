param(
    [Parameter(Mandatory = $true)] [string]$InputFile,
    [Parameter(Mandatory = $true)] [string]$OutputFile,
    [int]$Left = 0,
    [int]$Top = 231,
    [int]$Right = 0,
    [int]$Bottom = 0
)

Add-Type -AssemblyName System.Drawing

$source = New-Object System.Drawing.Bitmap($InputFile)
try {
    if ($Right -eq 0) { $Right = $source.Width }
    if ($Bottom -eq 0) { $Bottom = $source.Height }

    if ($Left -lt 0 -or $Top -lt 0 -or $Right -gt $source.Width -or $Bottom -gt $source.Height -or $Right -le $Left -or $Bottom -le $Top) {
        throw "Invalid crop rectangle ($Left,$Top)-($Right,$Bottom) for $($source.Width)x$($source.Height)."
    }

    $rect = [System.Drawing.Rectangle]::new($Left, $Top, ($Right - $Left), ($Bottom - $Top))
    $cropped = $source.Clone($rect, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $parent = Split-Path -Parent $OutputFile
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent | Out-Null
        }
        $cropped.Save($OutputFile, [System.Drawing.Imaging.ImageFormat]::Png)
        [PSCustomObject]@{
            Path = (Resolve-Path -LiteralPath $OutputFile).Path
            Width = $cropped.Width
            Height = $cropped.Height
            Crop = "$Left,$Top,$Right,$Bottom"
        } | ConvertTo-Json
    }
    finally {
        $cropped.Dispose()
    }
}
finally {
    $source.Dispose()
}
