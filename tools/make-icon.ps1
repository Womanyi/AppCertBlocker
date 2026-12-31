# 生成 AppCertBlocker 应用图标（纯 System.Drawing 自绘，无外部素材）
# 用法: pwsh -File tools/make-icon.ps1
Add-Type -AssemblyName System.Drawing

$outDir = Join-Path $PSScriptRoot '..\src\AppCertBlocker\Resources'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$icoPath = Join-Path $outDir 'app.ico'
$pngPath = Join-Path $outDir 'app.png'

function New-IconBitmap([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $pad = [float]($size * 0.06)
    $w = [float]($size - 2 * $pad)
    $radius = [float]($size * 0.22)
    $rect = New-Object System.Drawing.RectangleF $pad, $pad, $w, $w

    # 圆角底板 + 渐变
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $radius * 2
    $path.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $path.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $path.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $p1 = New-Object System.Drawing.PointF 0, 0
    $p2 = New-Object System.Drawing.PointF $size, $size
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $p1, $p2, ([System.Drawing.Color]::FromArgb(255, 138, 122, 255)), ([System.Drawing.Color]::FromArgb(255, 84, 62, 214))
    $g.FillPath($brush, $path)

    # 星点装饰
    $starBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(70, 255, 255, 255))
    $s1 = [float]($size * 0.17)
    $g.FillEllipse($starBrush, [float]($size * 0.72), [float]($size * 0.17), $s1, $s1)
    $s2 = [float]($size * 0.07)
    $g.FillEllipse($starBrush, [float]($size * 0.63), [float]($size * 0.30), $s2, $s2)
    $g.FillEllipse($starBrush, [float]($size * 0.80), [float]($size * 0.34), $s2, $s2)

    # 盾牌（白色描边 + 半透明填充）
    $cx = [float]($size * 0.5)
    $top = [float]($size * 0.25)
    $bw = [float]($size * 0.42)
    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shield.AddLines(@(
        (New-Object System.Drawing.PointF $cx, $top),
        (New-Object System.Drawing.PointF ($cx + $bw / 2), ($top + $size * 0.055)),
        (New-Object System.Drawing.PointF ($cx + $bw / 2), ($top + $size * 0.26)),
        (New-Object System.Drawing.PointF ($cx + $bw * 0.32), ($top + $size * 0.42)),
        (New-Object System.Drawing.PointF $cx, ($top + $size * 0.50)),
        (New-Object System.Drawing.PointF ($cx - $bw * 0.32), ($top + $size * 0.42)),
        (New-Object System.Drawing.PointF ($cx - $bw / 2), ($top + $size * 0.26)),
        (New-Object System.Drawing.PointF ($cx - $bw / 2), ($top + $size * 0.055))
    ))
    $shield.CloseFigure()
    $fillBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(52, 255, 255, 255))
    $g.FillPath($fillBrush, $shield)
    $penW = [float][Math]::Max(1.0, $size * 0.045)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), $penW
    $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $g.DrawPath($pen, $shield)

    # 锁体
    $lockW = [float]($size * 0.20)
    $lockH = [float]($size * 0.16)
    $lockX = $cx - $lockW / 2
    $lockY = [float]($size * 0.47)
    $lockRect = New-Object System.Drawing.RectangleF $lockX, $lockY, $lockW, $lockH
    $lockPath = New-Object System.Drawing.Drawing2D.GraphicsPath
    $lr = [float]($size * 0.035)
    $lockPath.AddArc($lockRect.X, $lockRect.Y, $lr * 2, $lr * 2, 180, 90)
    $lockPath.AddArc($lockRect.Right - $lr * 2, $lockRect.Y, $lr * 2, $lr * 2, 270, 90)
    $lockPath.AddArc($lockRect.Right - $lr * 2, $lockRect.Bottom - $lr * 2, $lr * 2, $lr * 2, 0, 90)
    $lockPath.AddArc($lockRect.X, $lockRect.Bottom - $lr * 2, $lr * 2, $lr * 2, 90, 90)
    $lockPath.CloseFigure()
    $white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
    $g.FillPath($white, $lockPath)
    # 锁梁
    $shacklePen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), $penW
    $shacklePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $shacklePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $shW = $lockW * 0.62
    $shH = $lockH * 0.75
    $g.DrawArc($shacklePen, [float]($cx - $shW / 2), [float]($lockY - $shH), $shW, $shH, 180, 180)
    # 钥匙孔
    $keyBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 104, 84, 232))
    $kr = [float]($size * 0.026)
    $g.FillEllipse($keyBrush, [float]($cx - $kr), [float]($lockY + $lockH * 0.28), $kr * 2, $kr * 2)
    $g.FillRectangle($keyBrush, [float]($cx - $kr * 0.45), [float]($lockY + $lockH * 0.5), $kr * 0.9, [float]($lockH * 0.3))

    $g.Dispose()
    return $bmp
}

# 256 PNG（关于页/README 使用）
$big = New-IconBitmap 256
$big.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)
$big.Dispose()

# 多尺寸 ICO（PNG 压缩条目）
$sizes = @(16, 20, 24, 32, 40, 48, 64, 128, 256)
$blobs = @()
foreach ($s in $sizes) {
    $bmp = New-IconBitmap $s
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $blobs += ,@($s, $ms.ToArray())
    $ms.Dispose(); $bmp.Dispose()
}
$fs = [System.IO.File]::Create($icoPath)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$blobs.Count)
$offset = 6 + 16 * $blobs.Count
foreach ($b in $blobs) {
    $s = [int]$b[0]; $data = [byte[]]$b[1]
    $dim = if ($s -ge 256) { 0 } else { $s }
    $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([UInt16]1); $bw.Write([UInt16]32)
    $bw.Write([UInt32]$data.Length); $bw.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($b in $blobs) { $bw.Write([byte[]]$b[1]) }
$bw.Flush(); $bw.Close(); $fs.Close()
Write-Output "icon generated: $icoPath"
