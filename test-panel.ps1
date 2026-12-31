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
    $r=Invoke-WebRequest -Uri "$address/admin" -NoProxy -Method Post -Headers $headers -ContentType 'application/json' -Body ($Body|ConvertTo-Json -Depth 6) -SkipHttpErrorCheck -TimeoutSec 20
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
    # Смена адреса не перезапускает рабочий процесс и не требует выпуска сертификата.
    Invoke-PanelCheck @{op='webrtc';address='127.0.0.1'} 400
    $rtc=Invoke-PanelCheck @{op='webrtc';address='203.0.113.8:40000'}
    if (!$rtc.running -or $rtc.webrtc -ne '203.0.113.8:40000') {throw 'Настройка WebRTC'}
    $unauthorized=Invoke-WebRequest "$address/admin" -NoProxy -Method Post -ContentType 'application/json' -Body '{"op":"stop"}' -SkipHttpErrorCheck
    if ($unauthorized.StatusCode -ne 403) {throw 'Проверка ключа'}
    foreach ($op in 'checkupdate','update') {
        $denied=Invoke-WebRequest "$address/admin" -NoProxy -Method Post -ContentType 'application/json' -Body (@{op=$op;version='1.1.12'}|ConvertTo-Json) -SkipHttpErrorCheck
        if($denied.StatusCode -ne 403){throw 'Проверка доступа к обновлениям'}
    }
    # Отдельный процесс панели теста не имеет прав службы и не должен запускать установку.
    Invoke-PanelCheck @{op='update';version='1.1.12'} 502
    if($env:PIM_CHECK_LIVE_RELEASE -eq '1'){
        $check=Invoke-PanelCheck @{op='checkupdate'}
        if($check.current -ne $status.controlVersion -or $check.installed){throw 'Проверка выпуска GitHub'}
        Write-Output "Проверка GitHub через API панели $($check.current) пройдена"
    }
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
    if ($status.webrtc -ne '203.0.113.8:40000') {throw 'WebRTC после перезапуска'}
    if ((Invoke-PanelCheck @{op='webrtc';address=''}).webrtc) {throw 'Сброс WebRTC'}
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
    $address='http://127.0.0.1:48884'
    if ($status.panel -ne '127.0.0.1:48884' -or !(Invoke-PanelCheck @{op='status'}).running) {throw 'Смена IP'}
    if ($status.startup.current.directory -ne $copy -or !(Test-Path (Join-Path $copy 'store.json'))) {throw 'Смена папки данных'}
    # Проверяем перенос с вложением, сохранение прежней копии и отказ без перезаписи.
    $drives=Invoke-PanelCheck @{op='browse';directory=''}
    if ($drives.items.path -notcontains [IO.Path]::GetPathRoot($dir)) {throw 'Диск сервера'}
    $browse=Invoke-PanelCheck @{op='browse';directory=$root}
    if ($browse.items.path -notcontains $copy -or $browse.items.path -contains $worker) {throw 'Список папок'}
    Invoke-PanelCheck @{op='browse';directory='\\example.invalid\data'} 400
    $dest=Join-Path $root 'Перенос в новую папку'
    $file="chat-files\$([guid]::NewGuid())"
    New-Item -ItemType Directory -Path "$copy/chat-files" | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $copy $file),[byte[]](0,127,255,1,2))
    $sum=(Get-FileHash (Join-Path $copy $file)).Hash
    $db=(Get-FileHash "$copy/store.json").Hash
    Invoke-PanelCheck @{op='move';source=$copy;directory=$dir} 409
    Invoke-PanelCheck @{op='move';source=$copy;directory="$copy\nested"} 409
    if (!(Invoke-PanelCheck @{op='status'}).running -or (Test-Path "$copy\nested")) {throw 'Защита исходной базы'}
    # Посторонние данные распознаются после остановки. Рабочий процесс должен восстановиться.
    Set-Content "$copy/unexpected.txt" 'fixture'
    Invoke-PanelCheck @{op='move';source=$copy;directory=$dest} 400
    if (!(Invoke-PanelCheck @{op='status'}).running -or (Get-ChildItem $dest -Force)) {throw 'Откат переноса'}
    Move-Item -LiteralPath "$copy/unexpected.txt" -Destination $root
    $status=Invoke-PanelCheck @{op='move';source=$copy;directory=$dest;keep=$true}
    if (!$status.running -or $status.startup.current.directory -ne $dest -or $status.users -notcontains 'demo') {throw 'Рабочая база не переключилась'}
    if (!(Test-Path "$copy/store.json") -or (Get-FileHash "$dest/store.json").Hash -ne $db) {throw 'Копия базы'}
    $final=Join-Path $root 'Папка после переноса'
    $status=Invoke-PanelCheck @{op='move';source=$dest;directory=$final}
    if (!$status.running -or (Get-ChildItem $dest -Force) -or (Get-FileHash (Join-Path $final $file)).Hash -ne $sum) {throw 'Проверка вложения'}
    if ((Get-Content "$state/settings.json" -Raw | ConvertFrom-Json).directory -ne $final) {throw 'Путь не сохранён'}
    if (!(Invoke-PanelCheck @{op='restart'}).running){throw 'Перезапуск после переноса'}
    # При ошибке запуска не теряем исходный путь и не удаляем ни одну копию.
    $null=Invoke-PanelCheck @{op='stop'}
    $invalid=Join-Path $root 'Неверная база'
    $failed=Join-Path $root 'Проверка отката'
    Copy-Item -LiteralPath $final -Destination $invalid -Recurse
    Set-Content -LiteralPath "$invalid/store.json" -Value '{' -Encoding utf8NoBOM
    $null=Invoke-PanelCheck @{op='configure';ip='127.0.0.2';port=$port;directory=$invalid}
    $null=Invoke-PanelCheck @{op='restart'}
    Invoke-PanelCheck @{op='move';source=$invalid;directory=$failed} 409
    if ((Get-Content "$state/settings.json" -Raw|ConvertFrom-Json).directory -ne $invalid -or !(Test-Path "$failed/store.json") -or !(Test-Path "$invalid/store.json")){throw 'Откат ошибки запуска'}
    $null=Invoke-PanelCheck @{op='configure';ip='127.0.0.2';port=$port;directory=$final}
    if (!(Invoke-PanelCheck @{op='restart'}).running){throw 'Запуск рабочей копии'}
    # Выпуск тестового корня не затрагивает системное хранилище сертификатов.
    $probe=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,0)
    $probe.Start()
    $securePort=$probe.LocalEndpoint.Port
    $probe.Stop()
    $inputTls=@{action='issue';port=$securePort;names='127.0.0.2';http=$false;admin=$false}
    $tls=Invoke-PanelCheck @{op='tls';input=$inputTls}
    $profile=Invoke-PanelCheck @{op='tls';input=@{action='profile'}}
    if (!$profile.profile.ca -or !$profile.pixels -or $profile.profile.port -ne $securePort -or $tls.hash.Length -ne 64) {throw 'Ошибка экспорта HTTPS'}
    $status=Invoke-PanelCheck @{op='restart'}
    if (!$status.running -or $status.address -ne "https://127.0.0.2:$securePort") {throw 'Запуск HTTPS'}
    Write-Output 'Выбор папки, перенос, откат, вложения и повторный запуск проверены.'
    Write-Output "Проверка PIM Server $($status.version) успешно пройдена. Панель, доступ, смена IP, перезапуск, обновление EXE."
} finally {
    if (!$process.HasExited) {
        try {$null=Invoke-PanelCheck @{op='stop'}} finally {$process.Kill();$process.WaitForExit()}
    }
}
