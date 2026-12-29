# Запускать в PowerShell 7 после сборки обоих проектов в режиме release.
param([string]$DesktopRoot = (Split-Path $PSScriptRoot))
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $DesktopRoot).Path
$dir = Join-Path $root ("target/chat-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
$users = @{}
foreach ($name in 'one','two') {
    $salt = [guid]::NewGuid()
    $hash = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2('test', [Convert]::FromHexString($salt.ToString('N')), 600000, 'SHA256', 32)
    $users[$name] = @{ salt = $salt.ToString(); hash = [int[]]$hash; read = @{} }
}
@{users = $users; groups = @{}; messages = @()} | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $dir store.json) -Encoding utf8NoBOM
$log = Join-Path $dir server.log
$server = Start-Process (Join-Path $PSScriptRoot target/release/pim-server.exe) -ArgumentList 'serve 127.0.0.1:0 .' -WorkingDirectory $dir -WindowStyle Hidden -RedirectStandardOutput $log -PassThru
$previous = $env:PIM_TEST_PORT
$oldPhase = $env:PIM_TEST_PHASE
$env:PIM_TEST_PHASE = ''
try {
    for ($i=0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 100
        if ((Get-Content $log -Raw) -match '127\.0\.0\.1:(\d+)') { break }
    }
    if ($i -eq 50) {throw 'Сервер не запустился'}
    $env:PIM_TEST_PORT = $Matches[1]
    $client = Start-Process (Join-Path $root target/release/pim.exe) -ArgumentList '--self-test' -PassThru -WindowStyle Hidden
    if (!$client.WaitForExit(90000)) { $client.Kill(); throw 'Тайм-аут PIM' }
    $messages = (Get-Content (Join-Path $dir store.json) -Raw | ConvertFrom-Json).messages
    $messages | Select-Object seq,from,to,text
    if ($client.ExitCode -ne 0 -or $messages.Count -ne 3 -or $messages[2].from -ne 'two' -or !$messages[1].task.id -or $messages[1].task.id -ne $messages[2].task.id) {throw 'Проверка чата не пройдена'}
    # Следующий процесс должен получить сохранённую запись из Windows,
    # пережить отсутствие сервера и подключиться без ручного входа.
    $env:PIM_TEST_PHASE = 'save'
    $client = Start-Process (Join-Path $root target/release/pim.exe) -ArgumentList '--self-test' -PassThru -WindowStyle Hidden
    if (!$client.WaitForExit(90000)) { $client.Kill(); throw 'Тайм-аут сохранения' }
    if ($client.ExitCode -ne 0) {throw 'Ошибка запоминания'}
    $server.Kill()
    $server.WaitForExit()
    $env:PIM_TEST_PHASE = 'resume'
    $client = Start-Process (Join-Path $root target/release/pim.exe) -ArgumentList '--self-test' -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 14
    $server = Start-Process (Join-Path $PSScriptRoot target/release/pim-server.exe) -ArgumentList "serve 127.0.0.1:$env:PIM_TEST_PORT ." -WorkingDirectory $dir -WindowStyle Hidden -PassThru
    # При перезапуске клиент теряет сеанс. Ответ второго пользователя
    # должен появиться в уже открытом диалоге без ручного входа.
    $path = Join-Path $dir store.json
    for ($i=0; $i -lt 180; $i++) {
        if ($client.HasExited) {throw 'Клиент завершился до переподключения'}
        if ((Get-Content $path -Raw | ConvertFrom-Json).messages[-1].text -eq 'ready') {break}
        Start-Sleep -Milliseconds 200
    }
    if ($i -eq 180) {throw 'Не получено контрольное сообщение'}
    Start-Sleep -Milliseconds 800
    $server.Kill()
    $server.WaitForExit()
    $server = Start-Process (Join-Path $PSScriptRoot target/release/pim-server.exe) -ArgumentList "serve 127.0.0.1:$env:PIM_TEST_PORT ." -WorkingDirectory $dir -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 1
    $uri = "http://127.0.0.1:$env:PIM_TEST_PORT/v1"
    $auth = Invoke-RestMethod $uri -Method Post -ContentType application/json -Body (@{op='login';user='two';password='test'} | ConvertTo-Json)
    $null = Invoke-RestMethod $uri -Method Post -ContentType application/json -Body (@{op='send';token=$auth.token;id=[guid]::NewGuid();to='one';text='restarted'} | ConvertTo-Json)
    if (!$client.WaitForExit(90000)) { $client.Kill(); throw 'Тайм-аут автовхода' }
    if ($client.ExitCode -ne 0) {throw 'Ошибка автовхода'}
    Write-Output 'Автовход после простоя и удаление данных проверены'
} finally {
    $env:PIM_TEST_PHASE = $oldPhase
    $env:PIM_TEST_PORT = $previous
    if (!$server.HasExited) { $server.Kill() }
}
