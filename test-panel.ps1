#Requires -Version 7.0
# Сквозной тест без регистрации службы и изменения пользовательских настроек.
$ErrorActionPreference='Stop'
$root=Join-Path $PSScriptRoot ('target/panel-'+[guid]::NewGuid())
$state=Join-Path $root 'state'
$dir=Join-Path $root 'test data'
New-Item -ItemType Directory -Path $state,$dir | Out-Null
$source=Join-Path $PSScriptRoot 'target/release/pim-server.exe'
$manager=Join-Path $root 'pim-control.exe'
$worker=Join-Path $root 'pim-server.exe'
Copy-Item -LiteralPath $source -Destination $manager
Copy-Item -LiteralPath $source -Destination $worker
$probe=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,0)
$probe.Start()
$port=$probe.LocalEndpoint.Port
$probe.Stop()
$settings=@{ip='127.0.0.1';port=$port;directory=$dir}
$settings | ConvertTo-Json | Set-Content (Join-Path $state 'settings.json') -Encoding utf8NoBOM
$headers=@{'X-Pim-Admin'=[guid]::NewGuid().ToString()}
$headers['X-Pim-Admin'] | Set-Content (Join-Path $state 'admin.key') -Encoding utf8NoBOM
$address='http://127.0.0.1:48884'
function Invoke-PanelCheck($Body,[int]$Expected=200) {
    $r=Invoke-WebRequest -Uri "$address/admin" -NoProxy -Method Post -Headers $headers -ContentType 'application/json' -Body ($Body|ConvertTo-Json) -SkipHttpErrorCheck -TimeoutSec 20
    if ($r.StatusCode -ne $Expected) {throw "Ошибка панели $($Body.op) HTTP $($r.StatusCode)"}
    if ($Expected -eq 200) {return ($r.Content | ConvertFrom-Json)}
}
function Invoke-ClientCheck($Body,[int]$Expected=200) {
    $r=Invoke-WebRequest -Uri "http://127.0.0.1:$port/v1" -NoProxy -Method Post -ContentType 'application/json' -Body ($Body|ConvertTo-Json) -SkipHttpErrorCheck -TimeoutSec 5
    if ($r.StatusCode -ne $Expected) {throw "Ошибка API $($Body.op) HTTP $($r.StatusCode)"}
    if ($Expected -eq 200) {return ($r.Content | ConvertFrom-Json)}
}
$process=Start-Process -FilePath $manager -WorkingDirectory $root -ArgumentList 'panel state\settings.json' -WindowStyle Hidden -PassThru
try {
    for ($i=0;$i -lt 100;$i++) {
        if ($process.HasExited) {throw 'Панель не запустилась. Проверьте порт 48884.'}
        try {$status=Invoke-PanelCheck @{op='status'}; break} catch {Start-Sleep -Milliseconds 100}
    }
    if (!$status.running -or $status.panel -ne '127.0.0.1:48884') {throw 'Адрес панели или состояние сервера'}
    $page=(Invoke-WebRequest $address -NoProxy).Content
    if (!$page.Contains('Перезапустить') -or $page.Contains($headers['X-Pim-Admin'])) {throw 'Страница управления'}
    $unauthorized=Invoke-WebRequest "$address/admin" -NoProxy -Method Post -ContentType 'application/json' -Body '{"op":"stop"}' -SkipHttpErrorCheck
    if ($unauthorized.StatusCode -ne 403) {throw 'Проверка ключа'}
    $null=Invoke-PanelCheck @{op='create';user='demo';password='test-1'}
    Invoke-PanelCheck @{op='create';user='demo';password='test-2'} 409
    $first=Invoke-ClientCheck @{op='login';user='demo';password='test-1'}
    $null=Invoke-PanelCheck @{op='password';user='demo';password='test-2'}
    Invoke-ClientCheck @{op='sync';after=0;token=$first.token} 401
    Invoke-ClientCheck @{op='login';user='demo';password='test-1'} 401
    $second=Invoke-ClientCheck @{op='login';user='demo';password='test-2'}
    $null=Invoke-PanelCheck @{op='block';user='demo';blocked=$true}
    Invoke-ClientCheck @{op='sync';after=0;token=$second.token} 401
    Invoke-ClientCheck @{op='login';user='demo';password='test-2'} 401
    $status=Invoke-PanelCheck @{op='restart'}
    if (!$status.running -or $status.blocked -notcontains 'demo') {throw 'Блокировка после перезапуска'}
    Invoke-ClientCheck @{op='login';user='demo';password='test-2'} 401
    $null=Invoke-PanelCheck @{op='block';user='demo';blocked=$false}
    $status=Invoke-PanelCheck @{op='stop'}
    if ($status.running) {throw 'Остановка'}
    $probe=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,$port)
    $probe.Start()
    $probe.Stop()
    # Реальная замена рабочего EXE под открытой панелью.
    Copy-Item -LiteralPath $source -Destination $worker -Force
    if (!(Invoke-PanelCheck @{op='start'}).running) {throw 'Повторный запуск'}
    $null=Invoke-ClientCheck @{op='login';user='demo';password='test-2'}
    Invoke-PanelCheck @{op='configure';ip='127.0.0.1';port=48884;directory=$dir} 400
    # Чужая папка не должна получить права или заменить рабочий путь.
    $before=(Get-FileHash (Join-Path $state 'settings.json')).Hash
    Invoke-PanelCheck @{op='configure';ip='127.0.0.1';port=$port;directory=$root} 400
    if ((Get-FileHash (Join-Path $state 'settings.json')).Hash -ne $before) {throw 'Настройки изменились при отказе'}
    $null=Invoke-PanelCheck @{op='stop'}
    $copy=Join-Path $root 'Новые данные'
    Copy-Item -LiteralPath $dir -Destination $copy -Recurse
    $null=Invoke-PanelCheck @{op='configure';ip='127.0.0.2';port=$port;directory=$copy}
    $status=Invoke-PanelCheck @{op='restart'}
    $address='http://127.0.0.2:48884'
    if ($status.panel -ne '127.0.0.2:48884' -or !(Invoke-PanelCheck @{op='status'}).running) {throw 'Смена IP'}
    if ($status.startup.current.directory -ne $copy -or !(Test-Path (Join-Path $copy 'store.json'))) {throw 'Смена папки данных'}
    Write-Output "Проверка PIM Server $($status.version) успешно пройдена. Панель, доступ, смена IP, перезапуск, обновление EXE."
} finally {
    if (!$process.HasExited) {
        try {$null=Invoke-PanelCheck @{op='stop'}} finally {$process.Kill();$process.WaitForExit()}
    }
}
