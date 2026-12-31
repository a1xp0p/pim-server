#Requires -Version 7.0
# Только для подготовки выпуска на машине сборки. На сервер не устанавливается.
# Подпись PIM проверяется отдельно от Authenticode, закрытый ключ остаётся в CNG.
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Cargo.toml') -Raw
$version = [regex]::Match($manifest,'(?m)^version = "(\d+\.\d+\.\d+)"').Groups[1].Value
if (!$version) { throw 'Не удалось прочитать версию Cargo.' }
$name = "pim-server-$version-windows-x64-setup.exe"
$folder = Join-Path $PSScriptRoot 'target/package'
$path = Join-Path $folder $name
$info = Get-Item -LiteralPath $path
if ($info.VersionInfo.ProductVersion.Trim() -ne $version -or $info.VersionInfo.ProductName.Trim() -ne 'PIM Server') {
    throw 'Версия или имя программы не совпадают с выпуском.'
}
$hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
$bytes = [Text.Encoding]::UTF8.GetBytes("PIM Server windows-x64 $version $($info.Length) $hash")
$key = [Security.Cryptography.CngKey]::Open('PIM.Desktop.Release.v1')
try {
    $signer = [Security.Cryptography.ECDsaCng]::new($key)
    try {
        $signature = $signer.SignData($bytes,[Security.Cryptography.HashAlgorithmName]::SHA256)
        if ($signature.Length -ne 64) { throw 'Проверьте ключ подписи.' }
        [IO.File]::WriteAllBytes("$path.sig",$signature)
    } finally { $signer.Dispose() }
} finally { $key.Dispose() }
# Проверяем именно встроенным открытым ключом, отличаем пакеты Desktop от Server.
Push-Location $PSScriptRoot
$previous = $env:PIM_SERVER_TEST_PACKAGE
try {
    $env:PIM_SERVER_TEST_PACKAGE = $path
    cargo test --offline --locked --quiet updates::tests::package_signature -- --ignored --exact
    if ($LASTEXITCODE) { throw 'Подпись не прошла проверку. Публикация запрещена.' }
} finally {
    $env:PIM_SERVER_TEST_PACKAGE = $previous
    Pop-Location
}
$sigHash = (Get-FileHash -LiteralPath "$path.sig" -Algorithm SHA256).Hash.ToLowerInvariant()
@("$hash  $name","$sigHash  $name.sig") | Set-Content -LiteralPath (Join-Path $folder 'SHA256SUMS.txt') -Encoding ascii
