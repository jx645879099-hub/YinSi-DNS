# Windows x64, .NET 8 SDK. Build locally without provisioning or changing DNS.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Push-Location -LiteralPath $root
try {
    $out = Join-Path $root 'artifacts\win-x64'
    dotnet publish .\Desktop\YinSi.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o $out
    if ($LASTEXITCODE) { throw 'Publish failed' }
    Get-FileHash -LiteralPath (Join-Path $out 'YinSi-DNS.exe') -Algorithm SHA256
} finally {
    Pop-Location
}
