#Requires -Version 5.1
# Восстановление штатного задания официальных сборок PIM Server.
# Не запускает обновление, не останавливает службу и не читает ключ панели.
[CmdletBinding(SupportsShouldProcess=$true)]
param([switch]$ValidateOnly)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess) { throw 'Откройте 64-разрядный PowerShell.' }
$name = 'PIM Server Update'
$serviceSid = 'S-1-5-80-3573851019-1529170799-3366933107-3039299163-1257037879'
$access = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;$serviceSid)"
$runnerDir = Join-Path ([Environment]::GetFolderPath('CommonProgramFiles')) $name
$version = '1.1.12'
$state = 'C:\Program Files\PIM Server\state'
if (!$ValidateOnly) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (!([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Откройте PowerShell от имени администратора на сервере.'
    }
    $service = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\PIMServer'
    if ($service.ImagePath -notmatch '^"([A-Z]:\\[^"]+\\pim-control\.exe)" service$') { throw 'Неизвестный путь службы PIMServer.' }
    $control = $Matches[1]
    $state = Join-Path (Split-Path -LiteralPath $control) 'state'
    if (!(Test-Path -LiteralPath $state -PathType Container)) { throw 'Не найдена папка state.' }
    if ($service.ServiceSidType -ne 1) { throw 'Проверьте SID службы PIMServer в установщике.' }
    $versions = @{
        '3FCA49ECDE1C262C46B9FBD4238E87454FFE2741C5ACD8884545E1C5342E2984' = '1.1.12'
        'A3850E7AE5C3925F590C645EA24C17FBDC62DB1F45DCEBF934B1861A70A13FBB' = '1.1.13'
    }
    $hash = (Get-FileHash -LiteralPath $control -Algorithm SHA256).Hash
    $version = $versions[$hash]
    if (!$version) { throw 'Неизвестная сборка pim-control.exe. Задание не создано.' }
}
$runner = Join-Path $runnerDir "runner-$version.exe"
if (!$ValidateOnly) {
    foreach ($path in $runnerDir,$runner) {
        if (!(Test-Path -LiteralPath $path)) { throw "Нет $path. Повторите установку из официального EXE." }
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Ссылки на помощник не допускаются.' }
    }
    if ((Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash -ne $hash) { throw 'Помощник не соответствует сборке службы.' }
}
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
$task = $scheduler.NewTask(0)
$task.RegistrationInfo.Description = 'Установка подписанного обновления по запросу панели PIM Server'
$task.Principal.UserId = 'S-1-5-18'
$task.Principal.LogonType = 5
$task.Settings.AllowDemandStart = $true
$task.Settings.DisallowStartIfOnBatteries = $false
$task.Settings.StopIfGoingOnBatteries = $false
$task.Settings.ExecutionTimeLimit = 'PT15M'
$task.Settings.MultipleInstances = 2
$action = $task.Actions.Create(0)
$action.Path = $runner
$action.WorkingDirectory = $runnerDir
$action.Arguments = 'apply-update "' + $state + '"'
# 1 = только проверка, 2 = создание без замены уже существующего задания.
$null = $folder.RegisterTaskDefinition($name,$task,1,'S-1-5-18',$null,5,$access)
if ($ValidateOnly) { Write-Output 'Определение проверено. Изменений нет.'; return }
if (!$PSCmdlet.ShouldProcess($name,'Создать отсутствующее задание PIM Server')) { return }
$null = $folder.RegisterTaskDefinition($name,$task,2,'S-1-5-18',$null,5,$access)
$saved = $folder.GetTask($name)
$actual = $saved.Definition.Actions.Item(1)
if (!$saved.Enabled -or $actual.Path -ne $runner -or $actual.Arguments -ne $action.Arguments -or !$saved.GetSecurityDescriptor(4).Contains($serviceSid)) {
    throw 'Проверьте параметры созданного задания и его права в Планировщике.'
}
Write-Output "Задание PIM Server Update для $version создано. Обновление не запускалось."
