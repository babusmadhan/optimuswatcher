$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$SrcPath = Resolve-Path "apps\desktop\electron\build\logo-concept-b.jpg"
$IcoOut = "apps\desktop\electron\build\icon.ico"
$ResRoot = "apps\android\app\src\main\res"

$SrcImg = [System.Drawing.Image]::FromFile($SrcPath)

function Resize-ToPngBytes([System.Drawing.Image]$Img, [int]$Size) {
  $Bmp = New-Object System.Drawing.Bitmap($Size, $Size)
  $G = [System.Drawing.Graphics]::FromImage($Bmp)
  $G.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $G.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
  $G.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $G.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
  $G.DrawImage($Img, 0, 0, $Size, $Size)
  $G.Dispose()

  $Ms = New-Object System.IO.MemoryStream
  $Bmp.Save($Ms, [System.Drawing.Imaging.ImageFormat]::Png)
  $Bmp.Dispose()
  $Bytes = $Ms.ToArray()
  $Ms.Dispose()
  return $Bytes
}

# 1. Generate multi-size PNG-encoded Windows .ico (16, 32, 48, 64, 128, 256)
$IcoSizes = @(16, 32, 48, 64, 128, 256)
$Frames = @()
foreach ($Sz in $IcoSizes) {
  $Frames += ,@{ Size = $Sz; Data = (Resize-ToPngBytes $SrcImg $Sz) }
}

$Fs = [System.IO.File]::Create((Join-Path (Get-Location) $IcoOut))
$Bw = New-Object System.IO.BinaryWriter($Fs)

# ICONDIR header
$Bw.Write([uint16]0)
$Bw.Write([uint16]1)
$Bw.Write([uint16]$Frames.Count)

$Offset = 6 + (16 * $Frames.Count)
foreach ($Frame in $Frames) {
  $Dim = if ($Frame.Size -ge 256) { [byte]0 } else { [byte]$Frame.Size }
  $Bw.Write($Dim)                         # bWidth
  $Bw.Write($Dim)                         # bHeight
  $Bw.Write([byte]0)                      # bColorCount
  $Bw.Write([byte]0)                      # bReserved
  $Bw.Write([uint16]1)                    # wPlanes
  $Bw.Write([uint16]32)                   # wBitCount
  $Bw.Write([uint32]$Frame.Data.Length)   # dwBytesInRes
  $Bw.Write([uint32]$Offset)              # dwImageOffset
  $Offset += $Frame.Data.Length
}

foreach ($Frame in $Frames) {
  $Bw.Write([byte[]]$Frame.Data)
}

$Bw.Close()
$Fs.Close()
Write-Host "Created multi-size ICO: $IcoOut ($((Get-Item $IcoOut).Length) bytes)"

# 2. Generate Android mipmap PNGs (48 - 192 px) + 512 px store icon
$AndroidTargets = @(
  @{ Dir = "$ResRoot\mipmap-mdpi";    Size = 48  },
  @{ Dir = "$ResRoot\mipmap-hdpi";    Size = 72  },
  @{ Dir = "$ResRoot\mipmap-xhdpi";   Size = 96  },
  @{ Dir = "$ResRoot\mipmap-xxhdpi";  Size = 144 },
  @{ Dir = "$ResRoot\mipmap-xxxhdpi"; Size = 192 }
)

foreach ($Target in $AndroidTargets) {
  New-Item -ItemType Directory -Force -Path $Target.Dir | Out-Null
  $OutFile = Join-Path $Target.Dir "ic_launcher.png"
  [System.IO.File]::WriteAllBytes((Join-Path (Get-Location) $OutFile), (Resize-ToPngBytes $SrcImg $Target.Size))
  Write-Host "Created Android icon: $OutFile ($($Target.Size)x$($Target.Size))"
}

$StoreIcon = "apps\android\app\src\main\playstore-icon.png"
[System.IO.File]::WriteAllBytes((Join-Path (Get-Location) $StoreIcon), (Resize-ToPngBytes $SrcImg 512))
Write-Host "Created Android store icon: $StoreIcon (512x512)"

$SrcImg.Dispose()

