# Draw the Windows icon natively at each shell size.
Add-Type -AssemblyName System.Drawing
$sizes=16,24,32,48,64,128,256
$pngs=foreach($s in $sizes) {
    $b=[Drawing.Bitmap]::new($s,$s)
    $g=[Drawing.Graphics]::FromImage($b)
    $g.SmoothingMode='AntiAlias'
    $g.ScaleTransform($s/64,$s/64)
    $p=[Drawing.Drawing2D.GraphicsPath]::new()
    $p.AddArc(1,1,27,27,180,90)
    $p.AddArc(36,1,27,27,270,90)
    $p.AddArc(36,36,27,27,0,90)
    $p.AddArc(1,36,27,27,90,90)
    $p.CloseFigure()
    $blue=[Drawing.Drawing2D.LinearGradientBrush]::new([Drawing.Point]::new(6,5),[Drawing.Point]::new(55,56),[Drawing.Color]::FromArgb(23,89,102),[Drawing.Color]::FromArgb(7,29,48))
    $g.FillPath($blue,$p)
    $p.Reset()
    $p.AddLines([Drawing.PointF[]]@([Drawing.PointF]::new(32,8),[Drawing.PointF]::new(52,16),[Drawing.PointF]::new(52,28)))
    $p.AddBezier(52,28,52,40,45,49,32,56)
    $p.AddBezier(32,56,19,49,12,40,12,28)
    $p.AddLine(12,28,12,16)
    $p.CloseFigure()
    $mint=[Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(96,235,199))
    $g.FillPath($mint,$p)
    $pen=[Drawing.Pen]::new($blue,5.5)
    $pen.StartCap=$pen.EndCap=$pen.LineJoin='Round'
    $g.DrawLines($pen,[Drawing.Point[]]@([Drawing.Point]::new(22,31),[Drawing.Point]::new(29,38),[Drawing.Point]::new(42,24)))
    $mem=[IO.MemoryStream]::new()
    $b.Save($mem,[Drawing.Imaging.ImageFormat]::Png)
    ,$mem.ToArray()
    $mem.Dispose(); $p.Dispose(); $g.Dispose();$b.Dispose();$blue.Dispose();$mint.Dispose();$pen.Dispose()
}
$out=[IO.BinaryWriter]::new([IO.File]::Create((Join-Path $PSScriptRoot '..\Desktop\shield.ico')))
$out.Write([uint16]0);$out.Write([uint16]1);$out.Write([uint16]$sizes.Count)
$offset=6+16*$sizes.Count
for($i=0;$i -lt $sizes.Count;$i++){
  $v=[byte]($sizes[$i]%256)
  $out.Write($v);$out.Write($v);$out.Write([uint16]0);$out.Write([uint16]1);$out.Write([uint16]32)
  $out.Write([int]$pngs[$i].Length);$out.Write([int]$offset);$offset+=$pngs[$i].Length
}
foreach($bytes in $pngs){$out.Write([byte[]]$bytes)}
$out.Dispose()
