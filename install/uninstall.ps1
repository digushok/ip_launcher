# Полное удаление IpGuard: служба, перехват запуска, сетевые фильтры, файлы.
#Requires -RunAsAdministrator
param([switch]$KeepSettings)
$ErrorActionPreference = 'Continue'
$dst = Join-Path $env:ProgramFiles 'IpGuard'
$svc = 'IpGuard'

Stop-Service $svc -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
# Снять IFEO и постоянные фильтры WFP — иначе выбранные приложения останутся без сети.
& "$dst\IpGuard.Service.exe" --cleanup
sc.exe delete $svc | Out-Null

Remove-Item (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\IpGuard.lnk') -ErrorAction SilentlyContinue
if (-not $KeepSettings) { Remove-Item (Join-Path $env:ProgramData 'IpGuard') -Recurse -Force -ErrorAction SilentlyContinue }
Set-Location $env:TEMP
Remove-Item $dst -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'Удалено.'
