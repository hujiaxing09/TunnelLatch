# Regenerate the original artwork and Windows icon locally with GDI+.
using namespace System.Drawing
using namespace System.Drawing.Drawing2D
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$assets = Join-Path $PSScriptRoot '..\gui\assets'
New-Item -ItemType Directory -Path $assets -Force | Out-Null

function New-TunnelLatchImage([int]$size) {
    $image = [Bitmap]::new($size, $size)
    $g = [Graphics]::FromImage($image)
    $g.SmoothingMode = [SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [PixelOffsetMode]::Half
    $g.ScaleTransform($size / 256.0, $size / 256.0)
    $tile = [GraphicsPath]::new()
    $tile.AddArc(0, 0, 116, 116, 180, 90)
    $tile.AddArc(140, 0, 116, 116, 270, 90)
    $tile.AddArc(140, 140, 116, 116, 0, 90)
    $tile.AddArc(0, 140, 116, 116, 90, 90)
    $tile.CloseFigure()
    $blue = [LinearGradientBrush]::new([Point]::new(30,0), [Point]::new(218,256),
        [Color]::FromArgb(87,112,255), [Color]::FromArgb(38,41,165))
    $g.FillPath($blue, $tile)

    # Tunnel mouth. The two feet point towards the vanishing point.
    $arch = [GraphicsPath]::new()
    $arch.AddArc(40, 36, 176, 176, 180, 180)
    $arch.AddLine(216, 124, 216, 202)
    $arch.AddLine(216, 202, 181, 180)
    $arch.AddArc(75, 71, 106, 106, 0, -180)
    $arch.AddLine(75, 124, 75, 180)
    $arch.AddLine(75, 180, 40, 202)
    $arch.CloseFigure()
    $g.FillPath([Brushes]::White, $arch)

    # Keyhole and road share one silhouette.
    $mint = [SolidBrush]::new([Color]::FromArgb(99,255,219))
    $key = [GraphicsPath]::new()
    $key.AddArc(101, 99, 54, 54, 112, 316)
    $key.AddLine(138, 151, 167, 212)
    $key.AddLine(167, 212, 89, 212)
    $key.CloseFigure()
    $g.FillPath($mint, $key)
    if ($size -ge 32) {
        $g.FillPolygon($blue, [Point[]]@([Point]::new(126,177), [Point]::new(130,177),
            [Point]::new(134,213), [Point]::new(122,213)))
    }
    foreach ($item in $tile,$blue,$arch,$mint,$key,$g) { $item.Dispose() }
    $memory = [IO.MemoryStream]::new()
    $image.Save($memory, [Imaging.ImageFormat]::Png)
    $image.Dispose()
    $memory.Dispose()
    return ,$memory.ToArray()
}

$sizes = 16,20,24,32,40,48,64,128,256
$writer = [IO.BinaryWriter]::new([IO.File]::Create((Join-Path $assets 'TunnelLatch.ico')))
try {
    $writer.Write([uint16]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    $images = foreach ($size in $sizes) {
        $png = New-TunnelLatchImage $size
        if ($size -eq 256) { [IO.File]::WriteAllBytes((Join-Path $assets 'logo.png'), $png) }
        if ($size -eq 64) { [IO.File]::WriteAllBytes((Join-Path $assets 'logo-64.png'), $png) }
        $writer.Write([byte]($size % 256))
        $writer.Write([byte]($size % 256))
        $writer.Write([uint16]0)
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([uint32]$png.Length)
        $writer.Write([uint32]$offset)
        $offset += $png.Length
        ,$png
    }
    foreach ($png in $images) { $writer.Write([byte[]]$png) }
} finally { $writer.Dispose() }
