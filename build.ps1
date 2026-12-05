# Сборка всех частей в одну папку .\out (самодостаточно: .NET на целевом ПК не нужен).
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'out'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
foreach ($p in 'IpGuard.Service', 'IpGuard.Launcher', 'IpGuard.Config') {
    dotnet publish "$PSScriptRoot\src\$p" -c Release -r win-x64 --self-contained true -o $out
    if ($LASTEXITCODE -ne 0) { throw "publish $p failed" }
}
Copy-Item "$PSScriptRoot\install\*.ps1" $out
Write-Host "Готово: $out"
