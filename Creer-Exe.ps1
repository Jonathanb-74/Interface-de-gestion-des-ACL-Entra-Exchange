<#
.SYNOPSIS
    Crée Gestion-AccesBoites.exe : un exe unique qui contient Gestion-AccesBoites.ps1 et son icône.

.DESCRIPTION
    Utilise le compilateur C# fourni avec Windows (.NET Framework 4) : rien n'est téléchargé.
    L'exe embarque une copie du script : relancez Creer-Exe après chaque modification de Gestion-AccesBoites.ps1.

.PARAMETER NouvelleIcone
    Redessine app.ico même s'il existe déjà.

.EXAMPLE
    powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\Creer-Exe.ps1
#>
[CmdletBinding()]
param([switch]$NouvelleIcone)

$ErrorActionPreference = 'Stop'

# Le rendu de l'icône (WPF) exige un thread STA.
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    $relaunch = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($NouvelleIcone) { $relaunch += '-NouvelleIcone' }
    & (Get-Process -Id $PID).Path @relaunch
    exit $LASTEXITCODE
}

$root = $PSScriptRoot
$scriptPath = Join-Path $root 'Gestion-AccesBoites.ps1'
$iconPath = Join-Path $root 'app.ico'
$sourcePath = Join-Path $root 'source\Lanceur.cs'
$manifestPath = Join-Path $root 'source\app.manifest'
$exePath = Join-Path $root 'Gestion-AccesBoites.exe'

function New-AppIcon {
    <# Dessine l'icône (enveloppe + cadenas sur la couleur d'accent de l'appli) et l'écrit au format .ico. #>
    param([string]$Path)
    Add-Type -AssemblyName PresentationCore, WindowsBase

    $accent = [System.Windows.Media.Color]::FromRgb(0x0E, 0x6B, 0x6B)
    $accentBrush = New-Object System.Windows.Media.SolidColorBrush $accent
    $white = [System.Windows.Media.Brushes]::White

    function New-Polyline([double[]]$xy) {
        # Ligne brisée ouverte à partir de couples x, y déjà en pixels.
        $geo = New-Object System.Windows.Media.StreamGeometry
        $ctx = $geo.Open()
        $ctx.BeginFigure((New-Object System.Windows.Point $xy[0], $xy[1]), $false, $false)
        for ($i = 2; $i -lt $xy.Count; $i += 2) { $ctx.LineTo((New-Object System.Windows.Point $xy[$i], $xy[$i + 1]), $true, $true) }
        $ctx.Close()
        $geo
    }

    function Get-Frame([int]$n) {
        $visual = New-Object System.Windows.Media.DrawingVisual
        $dc = $visual.RenderOpen()
        $u = [double]$n
        $dc.DrawRoundedRectangle($accentBrush, $null, (New-Object System.Windows.Rect 0, 0, $u, $u), 0.2 * $u, 0.2 * $u)

        if ($n -lt 32) {
            # Petites tailles : l'enveloppe seule, plus grande, pour rester lisible.
            $pen = New-Object System.Windows.Media.Pen $white, ([Math]::Max(1.25, 0.09 * $u))
            $pen.LineJoin = 'Round'
            $dc.DrawRoundedRectangle($null, $pen, (New-Object System.Windows.Rect (0.17 * $u), (0.28 * $u), (0.66 * $u), (0.44 * $u)), 0.05 * $u, 0.05 * $u)
            $dc.DrawGeometry($null, $pen, (New-Polyline @((0.17 * $u), (0.30 * $u), (0.5 * $u), (0.53 * $u), (0.83 * $u), (0.30 * $u))))
        }
        else {
            $pen = New-Object System.Windows.Media.Pen $white, (0.065 * $u)
            $pen.LineJoin = 'Round'
            $dc.DrawRoundedRectangle($null, $pen, (New-Object System.Windows.Rect (0.16 * $u), (0.26 * $u), (0.58 * $u), (0.40 * $u)), 0.04 * $u, 0.04 * $u)
            $dc.DrawGeometry($null, $pen, (New-Polyline @((0.16 * $u), (0.29 * $u), (0.45 * $u), (0.49 * $u), (0.74 * $u), (0.29 * $u))))

            # Pastille cadenas : l'accès est contrôlé.
            $center = New-Object System.Windows.Point (0.73 * $u), (0.71 * $u)
            $dc.DrawEllipse($white, (New-Object System.Windows.Media.Pen $accentBrush, (0.05 * $u)), $center, 0.2 * $u, 0.2 * $u)
            $body = New-Object System.Windows.Rect (0.645 * $u), (0.705 * $u), (0.17 * $u), (0.125 * $u)
            $dc.DrawRoundedRectangle($accentBrush, $null, $body, 0.025 * $u, 0.025 * $u)
            $shackle = New-Object System.Windows.Media.StreamGeometry
            $ctx = $shackle.Open()
            $ctx.BeginFigure((New-Object System.Windows.Point (0.68 * $u), (0.71 * $u)), $false, $false)
            $ctx.LineTo((New-Object System.Windows.Point (0.68 * $u), (0.655 * $u)), $true, $true)
            $ctx.ArcTo((New-Object System.Windows.Point (0.78 * $u), (0.655 * $u)), (New-Object System.Windows.Size (0.05 * $u), (0.05 * $u)), 0, $false, 'Clockwise', $true, $true)
            $ctx.LineTo((New-Object System.Windows.Point (0.78 * $u), (0.71 * $u)), $true, $true)
            $ctx.Close()
            $dc.DrawGeometry($null, (New-Object System.Windows.Media.Pen $accentBrush, (0.035 * $u)), $shackle)
        }
        $dc.Close()

        $rtb = New-Object System.Windows.Media.Imaging.RenderTargetBitmap $n, $n, 96, 96, ([System.Windows.Media.PixelFormats]::Pbgra32)
        $rtb.Render($visual)
        # Le format .ico attend un alpha non prémultiplié.
        $bgra = New-Object System.Windows.Media.Imaging.FormatConvertedBitmap $rtb, ([System.Windows.Media.PixelFormats]::Bgra32), $null, 0
        $pixels = New-Object byte[] ($n * $n * 4)
        $bgra.CopyPixels($pixels, $n * 4, 0)
        $pixels
    }

    # Chaque image est une DIB 32 bits (lignes de bas en haut, puis un masque AND vide) : format lu par tous les outils.
    $sizes = 16, 20, 24, 32, 40, 48, 64, 256
    $images = foreach ($n in $sizes) {
        $pixels = Get-Frame $n
        $ms = New-Object System.IO.MemoryStream
        $bw = New-Object System.IO.BinaryWriter $ms
        $maskStride = [int]([Math]::Ceiling($n / 32.0) * 4)
        $bw.Write([int]40); $bw.Write([int]$n); $bw.Write([int]($n * 2)); $bw.Write([int16]1); $bw.Write([int16]32)
        $bw.Write([int]0); $bw.Write([int]($n * $n * 4 + $maskStride * $n)); $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0)
        for ($row = $n - 1; $row -ge 0; $row--) { $bw.Write($pixels, $row * $n * 4, $n * 4) }
        $bw.Write((New-Object byte[] ($maskStride * $n)))
        $bw.Flush()
        , $ms.ToArray()
    }

    $file = New-Object System.IO.MemoryStream
    $w = New-Object System.IO.BinaryWriter $file
    $w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $n = $sizes[$i]
        $dim = if ($n -ge 256) { 0 } else { $n }
        $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
        $w.Write([int16]1); $w.Write([int16]32); $w.Write([int]$images[$i].Length); $w.Write([int]$offset)
        $offset += $images[$i].Length
    }
    foreach ($img in $images) { $w.Write($img) }
    $w.Flush()
    [System.IO.File]::WriteAllBytes($Path, $file.ToArray())
}

# 1. Le script doit être valide : un exe qui embarque un script cassé ne s'ouvrirait pas.
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) {
    $first = $parseErrors[0]
    throw "Gestion-AccesBoites.ps1 contient une erreur de syntaxe (ligne $($first.Extent.StartLineNumber)) : $($first.Message)"
}

# 2. Icône.
if ($NouvelleIcone -or -not (Test-Path $iconPath)) {
    New-AppIcon -Path $iconPath
    Write-Host "Icône créée : $iconPath"
}

# 3. Compilation avec le csc.exe de .NET Framework 4, présent sur tous les Windows récents.
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw "Compilateur C# introuvable : .NET Framework 4 n'est pas installé sur ce poste." }

$cscArgs = @(
    '/nologo', '/target:winexe', '/optimize+', '/platform:anycpu', '/codepage:65001',
    "/out:$exePath",
    "/win32icon:$iconPath",
    "/win32manifest:$manifestPath",
    "/resource:$scriptPath,Gestion-AccesBoites.ps1",
    "/resource:$iconPath,app.ico",
    '/reference:System.Windows.Forms.dll', '/reference:System.Drawing.dll',
    $sourcePath
)
$output = & $csc @cscArgs 2>&1
if ($LASTEXITCODE -ne 0) {
    $output | ForEach-Object { Write-Host $_ }
    throw "La compilation a échoué (code $LASTEXITCODE)."
}

$exe = Get-Item $exePath
Write-Host ("Exe créé : {0} ({1:N0} Ko)" -f $exe.FullName, ($exe.Length / 1KB))
Write-Host 'Il contient la version actuelle de Gestion-AccesBoites.ps1 : relancez Creer-Exe après chaque modification du script.'
