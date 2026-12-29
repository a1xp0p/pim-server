#Requires -Version 5.1
#Requires -RunAsAdministrator
# Первичная установка. Для обновления уже установленного сервера замените только pim-server.exe.
[CmdletBinding()]
param(
    [string]$Ip,
    [ValidateRange(1,65535)][int]$Port,
    [string]$Directory
)
$ErrorActionPreference = 'Stop'
$serviceName = 'PIMServer'
$root = Join-Path $env:ProgramFiles 'PIM Server'
$state = Join-Path $root 'state'
$worker = Join-Path $root 'pim-server.exe'
$manager = Join-Path $root 'pim-control.exe'
$source = Join-Path $PSScriptRoot 'pim-server.exe'
if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Поместите скрипт рядом с pim-server.exe.' }
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { throw 'Служба уже установлена. Для обновления замените только pim-server.exe.' }
if (Test-Path -LiteralPath $root) { throw "Каталог $root занят. Установщик не заменяет существующие файлы." }
$previous = Join-Path $env:LOCALAPPDATA 'PIM Server\settings.json'
if (Test-Path -LiteralPath $previous) {
    $old = Get-Content -LiteralPath $previous -Raw -Encoding UTF8 | ConvertFrom-Json
}
if (!$Ip) { $Ip = if ($old.ip) { $old.ip } else { '127.0.0.1' } }
if (!$Port) { $Port = if ($old.port) { $old.port } else { 8940 } }
if ($Port -lt 1 -or $Port -gt 65535 -or $Port -eq 48884) { throw 'Недопустимый порт сервера. 48884 зарезервирован для панели.' }
$ipAddress = [ipaddress]::Parse($Ip)
if (!$Directory) { $Directory = $old.directory }
if (!$Directory) {
    $legacy = Join-Path $PSScriptRoot 'pim-server-data'
    if (Test-Path -LiteralPath $legacy -PathType Container) { $Directory = $legacy }
}
# Не выдаём службе разрешение на весь диск, папку программ или сетевую шару.
if ($Directory) {
    if ($Directory -notmatch '^[A-Za-z]:[\\/]') { throw 'Укажите абсолютный путь к локальному каталогу данных.' }
    $folder = Get-Item -LiteralPath $Directory
    if (!$folder.PSIsContainer -or !$folder.Parent -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Используйте отдельную локальную папку данных без перенаправления.'
    }
    $Directory = $folder.FullName
    if (!(Test-Path -LiteralPath (Join-Path $Directory 'store.json') -PathType Leaf) -and (Get-ChildItem -LiteralPath $Directory -Force | Select-Object -First 1)) {
        throw 'Выберите папку с store.json или пустой каталог.'
    }
    if (Test-Path -LiteralPath (Join-Path $Directory 'server.lock')) {
        $probe = [IO.File]::Open((Join-Path $Directory 'server.lock'), 'Open', 'ReadWrite', 'None')
        $probe.Dispose()
    }
}
foreach ($number in @($Port,48884)) {
    $probe = [Net.Sockets.TcpListener]::new($ipAddress,[int]$number)
    try { $probe.ExclusiveAddressUse = $true; $probe.Start() } finally { $probe.Stop() }
}
function Set-PimDirectoryAccess([string]$Path, [string[]]$Rules) {
    & "$env:SystemRoot\System32\icacls.exe" $Path @Rules | Out-Null
    if ($LASTEXITCODE) { throw "Не удалось настроить права для $Path." }
}
New-Item -ItemType Directory -Path $root | Out-Null
Copy-Item -LiteralPath $source -Destination $manager
Copy-Item -LiteralPath $source -Destination $worker
New-Item -ItemType Directory -Path $state | Out-Null
# До записи ключа закрываем чтение для остальных локальных пользователей.
Set-PimDirectoryAccess $state @('/inheritance:r','/grant:r','*S-1-5-18:(OI)(CI)F','*S-1-5-32-544:(OI)(CI)F')
if (!$Directory) {
    $Directory = Join-Path $state 'data'
    New-Item -ItemType Directory -Path $Directory | Out-Null
}
$settings = @{ ip = $ipAddress.ToString(); port = [int]$Port; directory = $Directory }
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $state 'settings.json'),($settings | ConvertTo-Json),$utf8)
[IO.File]::WriteAllText((Join-Path $state 'admin.key'),[guid]::NewGuid().ToString(),$utf8)
# Путь к исполняемому файлу службы фиксирован и не зависит от настроек HTTP.
$spec = @{
    Name=$serviceName; DisplayName='PIM Server'; PathName=('"'+$manager+'" service')
    ServiceType=[byte]16; ErrorControl=[byte]1; StartMode='Automatic'
    DesktopInteract=$false; StartName='NT AUTHORITY\LocalService'
}
$result = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments $spec
if ($result.ReturnValue) { throw "Не удалось создать службу Windows. Код $($result.ReturnValue)." }
& "$env:SystemRoot\System32\sc.exe" sidtype $serviceName unrestricted | Out-Null
if ($LASTEXITCODE) { throw 'Не удалось включить SID службы.' }
Set-PimDirectoryAccess $state @('/grant','NT SERVICE\PIMServer:(OI)(CI)M')
if ($Directory -ne (Join-Path $state 'data')) {
    Set-PimDirectoryAccess $Directory @('/grant','NT SERVICE\PIMServer:(OI)(CI)M')
}
Start-Service -Name $serviceName
Write-Output "Служба PIMServer установлена. Адрес панели http://$([Net.IPEndPoint]::new($ipAddress,48884))/"
Write-Output "Ключ администратора хранится в $state\admin.key"
Write-Output "Данные сервера в $Directory"
Write-Output "При обновлении замените $worker"
