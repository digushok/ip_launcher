# Сборка на Windows (нужен .NET 8 SDK). Результат: out\IpGuard-Setup.exe и out\IpGuard-win-x64.zip
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (Test-Path out) { Remove-Item out -Recurse -Force }
New-Item -ItemType Directory out\app | Out-Null
foreach ($p in 'IpGuard.Service', 'IpGuard.Launcher', 'IpGuard.Config') {
    dotnet publish "src\$p" -c Release -r win-x64 --self-contained true -o out\app
    if ($LASTEXITCODE -ne 0) { throw "publish $p failed" }
}
Copy-Item install\*.ps1 out\app
Remove-Item out\app\*.pdb -ErrorAction SilentlyContinue
Compress-Archive -Path out\app\* -DestinationPath out\payload.zip
dotnet publish src\IpGuard.Setup -c Release -r win-x64 "-p:PayloadZip=$PWD\out\payload.zip" -o out\setup
if ($LASTEXITCODE -ne 0) { throw "publish setup failed" }
Copy-Item out\setup\IpGuard-Setup.exe out\
Move-Item out\payload.zip out\IpGuard-win-x64.zip
Remove-Item out\setup -Recurse -Force
Write-Host "Готово: out\IpGuard-Setup.exe, out\IpGuard-win-x64.zip"
