# Установка IpGuard. Запускать из папки сборки (out) от имени администратора.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$src = $PSScriptRoot
$dst = Join-Path $env:ProgramFiles 'IpGuard'
$svc = 'IpGuard'

if (Get-Service $svc -ErrorAction SilentlyContinue) {
    Stop-Service $svc -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

New-Item -ItemType Directory -Force -Path $dst | Out-Null
Copy-Item "$src\*" $dst -Recurse -Force

# Папка программы: менять может только SYSTEM и администраторы, читать/запускать — все
# (перехватчик запускается от имени пользователя).
icacls $dst /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null

& "$dst\IpGuard.Service.exe" --init

if (-not (Get-Service $svc -ErrorAction SilentlyContinue)) {
    sc.exe create $svc binPath= "`"$dst\IpGuard.Service.exe`"" start= auto obj= LocalSystem DisplayName= 'IpGuard' | Out-Null
}
sc.exe description $svc 'Контроль сети выбранных приложений' | Out-Null
# Автоперезапуск при любом сбое.
sc.exe failure $svc reset= 0 actions= restart/1000/restart/1000/restart/1000 | Out-Null
sc.exe failureflag $svc 1 | Out-Null
# Служба должна стартовать после движка фильтрации.
sc.exe config $svc depend= BFE | Out-Null
Start-Service $svc

# Ярлык на окно настроек в меню Пуск (только для администраторов — окно требует повышения прав).
$lnk = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\IpGuard.lnk'
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut($lnk); $s.TargetPath = "$dst\IpGuard.Config.exe"; $s.Save()

Write-Host "Установлено. Настройки: $dst\IpGuard.Config.exe"
