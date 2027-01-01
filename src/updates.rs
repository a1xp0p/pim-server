//! Обновление установленной службы по явной команде из авторизованной панели.
//! Не принимаем от клиента адрес загрузки, аргументы установки или путь к EXE.
use super::*;
use ring::{digest, signature};
use std::{
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, &'static str>;
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const API: &str = "https://api.github.com/repos/a1xp0p/pim-server/releases/latest";
const ROOT: &str = "https://github.com/a1xp0p/pim-server/releases/download";
const LIMIT: usize = 64 * 1024 * 1024;
const NETWORK: &str =
    "Не удалось получить данные с GitHub. Проверьте подключение сервера и повторите проверку.";
const INVALID: &str = "Проверка обновления не пройдена. Установка отменена.";
const PACKAGE: &str =
    "Нет подписанного установщика Windows x64. Дождитесь публикации полного выпуска.";
const WRITE: &str =
    "Не удалось подготовить обновление. Проверьте права на каталог state и место на диске.";
const TASK: &str = "Не удалось запустить задание PIM Server Update. Проверьте Планировщик заданий Windows и установку службы.";
pub(super) const FILE: &str = "server-update.bin";
// Только открытый ключ выпуска PIM (P-256). Подпись привязана к серверу,
// платформе, версии, размеру и SHA-256. Подпись Desktop здесь не подходит.
const KEY: [u8; 65] = [
    4, 234, 94, 220, 42, 50, 156, 66, 115, 247, 126, 186, 250, 208, 110, 112, 92, 42, 176, 62, 42,
    41, 251, 103, 97, 147, 252, 29, 50, 103, 202, 98, 169, 159, 52, 116, 190, 42, 64, 166, 173, 55,
    162, 188, 145, 71, 129, 234, 59, 83, 20, 112, 73, 230, 95, 45, 223, 232, 163, 224, 124, 7, 2,
    178, 175,
];

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    size: usize,
    digest: Option<String>,
}
struct Update {
    version: String,
    name: String,
    size: usize,
    digest: String,
}

fn version(v: &str) -> Option<[u32; 3]> {
    let mut parts = v.split('.');
    let mut out = [0; 3];
    for n in &mut out {
        let p = parts.next()?;
        *n = p.parse().ok()?;
        if p != n.to_string() {
            return None;
        }
    }
    parts.next().is_none().then_some(out)
}

fn select(r: Release, current: &str) -> Result<Option<Update>> {
    if r.draft || r.prerelease {
        return Ok(None);
    }
    let v = r.tag_name.strip_prefix('v').ok_or(INVALID)?;
    if version(v).ok_or(INVALID)? <= version(current).ok_or(INVALID)? {
        return Ok(None);
    }
    let name = format!("pim-server-{v}-windows-x64-setup.exe");
    let asset = r
        .assets
        .iter()
        .find(|a| a.name == name && (1..=LIMIT).contains(&a.size))
        .ok_or(PACKAGE)?;
    if !r
        .assets
        .iter()
        .any(|a| a.name == format!("{name}.sig") && a.size == 64)
    {
        return Err(PACKAGE);
    }
    let digest = asset
        .digest
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(INVALID)?;
    Ok(Some(Update {
        version: v.into(),
        name,
        size: asset.size,
        digest: digest.into(),
    }))
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("PIM-Server/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .connect_timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() < 5
                && a.url().scheme() == "https"
                && matches!(
                    a.url().host_str(),
                    Some(
                        "github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                    )
                )
            {
                a.follow()
            } else {
                a.stop()
            }
        }))
        .build()
        .map_err(|_| NETWORK)
}
async fn get(c: &reqwest::Client, url: &str, limit: usize, seconds: u64) -> Result<Vec<u8>> {
    let mut res = c
        .get(url)
        .timeout(Duration::from_secs(seconds))
        .send()
        .await
        .map_err(|_| NETWORK)?;
    if res.status().as_u16() == 429 || res.status().as_u16() == 403 {
        return Err("GitHub ограничил запросы. Повторите проверку позже.");
    }
    if !res.status().is_success() {
        return Err(NETWORK);
    }
    let mut data = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| NETWORK)? {
        if chunk.len() > limit - data.len() {
            return Err(INVALID);
        }
        data.extend_from_slice(&chunk)
    }
    Ok(data)
}
async fn latest(c: &reqwest::Client) -> Result<Option<Update>> {
    let bytes = get(c, API, 1024 * 1024, 22).await?;
    select(
        serde_json::from_slice(&bytes).map_err(|_| NETWORK)?,
        CURRENT,
    )
}
pub(super) async fn check() -> Result<Value> {
    let update = latest(&client()?).await?;
    let installed = service::registered();
    // Проверяем с правами самой службы, не запуская установщик и не скачивая пакет.
    let task_error = if installed && update.is_some() {
        tokio::task::spawn_blocking(|| update_task(false))
            .await
            .map_err(|_| TASK)?
            .err()
    } else {
        None
    };
    Ok(
        json!({"current":CURRENT,"version":update.as_ref().map(|u|&u.version),"installed":installed,"taskError":task_error}),
    )
}

// Сохраняем код Планировщика, не выдавая клиенту пути или параметры задания.
fn task_error(code: u32) -> String {
    let reason = match code {
        0x80070002 | 0x80070003 => {
            "Не найдено задание PIM Server Update или его файл. Повторите установку через мастер на сервере."
        }
        0x80070005 => {
            "Службе PIMServer отказано в доступе к заданию PIM Server Update. Проверьте права чтения и запуска."
        }
        0x80041326 => {
            "Задание PIM Server Update отключено. Включите его в Планировщике заданий Windows."
        }
        0x80041315 | 0x80041322 | 0x800706ba | 0x80070422 => {
            "Планировщик заданий Windows недоступен. Проверьте службу Schedule."
        }
        _ => TASK,
    };
    format!("{reason} (0x{code:08X})")
}

// COM возвращает точную ошибку Windows. Имя фиксировано, аргументы из панели не принимаем.
fn update_task(start: bool) -> std::result::Result<(), String> {
    use windows::Win32::System::{Com::*, TaskScheduler::*, Variant::VARIANT};
    use windows::core::BSTR;
    let explain = |e: windows::core::Error| task_error(e.code().0 as u32);
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // Инициализация и освобождение на одном потоке без await.
            unsafe { CoUninitialize() };
        }
    }
    // Ссылки COM уничтожаются до Apartment. Пустые VARIANT означают локальную службу.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED)
            .ok()
            .map_err(explain)?;
        let _apartment = Apartment;
        let scheduler: ITaskService =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(explain)?;
        let empty = VARIANT::default();
        scheduler
            .Connect(&empty, &empty, &empty, &empty)
            .map_err(explain)?;
        let folder = scheduler.GetFolder(&BSTR::from(r"\")).map_err(explain)?;
        let task = folder
            .GetTask(&BSTR::from("PIM Server Update"))
            .map_err(explain)?;
        match task.State().map_err(explain)? {
            TASK_STATE_DISABLED => return Err(task_error(0x80041326)),
            TASK_STATE_RUNNING | TASK_STATE_QUEUED => {
                return Err("Задание обновления уже выполняется.".into());
            }
            TASK_STATE_READY => (),
            _ => return Err(task_error(0x8004130a)),
        }
        if start {
            task.Run(&empty).map_err(explain)?;
        }
    }
    Ok(())
}

fn sha(data: &[u8]) -> String {
    digest::digest(&digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn verify(v: &str, bytes: &[u8], sig: &[u8], current: &str, key: &[u8]) -> Result<()> {
    if version(v).ok_or(INVALID)? <= version(current).ok_or(INVALID)?
        || !bytes.starts_with(b"MZ")
        || bytes.len() > LIMIT
    {
        return Err(INVALID);
    }
    let message = format!("PIM Server windows-x64 {v} {} {}", bytes.len(), sha(bytes));
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, key)
        .verify(message.as_bytes(), sig)
        .map_err(|_| INVALID)
}

// Сеть не удерживает блокировку контроллера. Перед установкой сверяем
// выпуск повторно, чтобы не установить другую версию после нажатия кнопки.
pub(super) async fn download(expected: &str) -> Result<Vec<u8>> {
    if !service::registered() {
        return Err("Установка доступна для службы Windows.");
    }
    let c = client()?;
    let u = latest(&c)
        .await?
        .filter(|u| u.version == expected)
        .ok_or("Список выпусков изменился. Повторите проверку.")?;
    let url = format!("{ROOT}/v{}/{}", u.version, u.name);
    let sig = get(&c, &format!("{url}.sig"), 64, 25).await?;
    let data = get(&c, &url, u.size, 180).await?;
    if data.len() != u.size || sha(&data) != u.digest {
        return Err(INVALID);
    }
    verify(&u.version, &data, &sig, CURRENT, &KEY)?;
    let mut bundle = format!("{}\n", u.version).into_bytes();
    bundle.extend_from_slice(&sig);
    bundle.extend_from_slice(&data);
    Ok(bundle)
}

static STARTED: Mutex<Option<Instant>> = Mutex::new(None);
pub(super) fn installing() -> bool {
    STARTED
        .lock()
        .is_ok_and(|t| t.is_some_and(|when| when.elapsed() < Duration::from_secs(180)))
}
pub(super) fn schedule(root: &Path, bytes: &[u8]) -> std::result::Result<Value, String> {
    let mut started = STARTED.lock().map_err(|_| TASK)?;
    if started.is_some_and(|when| when.elapsed() < Duration::from_secs(180)) {
        return Err("Установка уже выполняется.".into());
    }
    let mut file = tempfile::NamedTempFile::new_in(root).map_err(|_| WRITE)?;
    file.write_all(bytes).map_err(|_| WRITE)?;
    file.as_file().sync_all().map_err(|_| WRITE)?;
    let path = root.join(FILE);
    file.persist(&path).map_err(|_| WRITE)?;
    if let Err(message) = update_task(true) {
        let _ = fs::remove_file(path);
        return Err(message);
    }
    *started = Some(Instant::now());
    Ok(json!({"started":true}))
}

// Задание без триггеров. Запускается отдельно от службы и переживает её
// перезапуск. Недоверенный пакет повторно проверяется после чтения в память.
// Запускаем только собственную копию из закрытой для записи папки программ.
pub(super) fn apply(state: &Path) -> io::Result<()> {
    let invalid = || io::Error::other(INVALID);
    access::win::local(state).map_err(|_| invalid())?;
    let mut bytes = Vec::new();
    File::options()
        .read(true)
        .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(state.join(FILE))?
        .take((LIMIT + 128) as u64)
        .read_to_end(&mut bytes)?;
    let data = unpack(&bytes, CURRENT)?;
    run_installer(data)
}

fn unpack<'a>(bytes: &'a [u8], current: &str) -> io::Result<&'a [u8]> {
    let invalid = || io::Error::other(INVALID);
    let n = bytes
        .iter()
        .position(|&b| b == b'\n')
        .filter(|&n| n <= 32 && bytes.len() > n + 65)
        .ok_or_else(invalid)?;
    let v = std::str::from_utf8(&bytes[..n]).map_err(|_| invalid())?;
    let (sig, data) = bytes[n + 1..].split_at(64);
    verify(v, data, sig, current, &KEY).map_err(|_| invalid())?;
    Ok(data)
}

fn run_installer(data: &[u8]) -> io::Result<()> {
    let invalid = || io::Error::other(INVALID);
    let runner = std::env::current_exe()?;
    let work = tempfile::tempdir_in(runner.parent().ok_or_else(invalid)?)?;
    let exe = work.path().join("setup.exe");
    let mut f = File::create_new(&exe)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    let status = Command::new(exe)
        .current_dir(work.path())
        .args([
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/SP-",
            "/PIMUPDATE=1",
        ])
        .status()?;
    if !status.success() {
        return Err(io::Error::other("Не удалось установить обновление"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;

    #[test]
    fn scheduler_errors_distinguish_missing_task_from_denied_access() {
        assert!(task_error(0x80070002).contains("Не найдено"));
        assert!(task_error(0x80070005).contains("отказано"));
        assert!(task_error(0x80041326).contains("отключено"));
        assert!(task_error(0x80041315).contains("Schedule"));
        assert!(task_error(0x80004005).contains("0x80004005"));
    }

    #[test]
    #[ignore = "На машине проверки должно отсутствовать задание PIM Server Update"]
    fn missing_update_task_on_clean_windows() {
        // Только чтение, запуск даже существующего задания исключён.
        let error = update_task(false).unwrap_err();
        assert!(error.contains("Не найдено"), "{error}");
    }

    fn release() -> Release {
        let name = "pim-server-1.1.11-windows-x64-setup.exe";
        Release {
            tag_name: "v1.1.11".into(),
            draft: false,
            prerelease: false,
            assets: vec![
                Asset {
                    name: name.into(),
                    digest: Some(format!("sha256:{}", "a".repeat(64))),
                    size: 123,
                },
                Asset {
                    name: format!("{name}.sig"),
                    digest: None,
                    size: 64,
                },
            ],
        }
    }
    #[test]
    fn only_new_stable_releases() {
        assert_eq!(
            select(release(), "1.1.9").unwrap().unwrap().version,
            "1.1.11"
        );
        assert!(select(release(), "1.1.11").unwrap().is_none());
        assert!(select(release(), "1.2.0").unwrap().is_none());
        let mut r = release();
        r.draft = true;
        assert!(select(r, "1.1.9").unwrap().is_none());
        let mut r = release();
        r.prerelease = true;
        assert!(select(r, "1.1.9").unwrap().is_none());
        for v in [
            "1.1.009",
            "1.1.12-rc",
            "1.1.12/../../",
            "1.1.11.0",
            "-1.0.0",
        ] {
            assert!(version(v).is_none())
        }
    }
    #[test]
    fn incomplete_update_is_rejected() {
        let mut r = release();
        r.assets.pop();
        assert_eq!(select(r, "1.1.9").err(), Some(PACKAGE));
        let mut r = release();
        r.assets[0].digest = None;
        assert_eq!(select(r, "1.1.9").err(), Some(INVALID));
        let mut r = release();
        r.assets[0].size = LIMIT + 1;
        assert!(select(r, "1.1.9").is_err());
    }
    #[test]
    fn verify_version_and_content() {
        let rng = ring::rand::SystemRandom::new();
        let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let pk = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let pair = signature::EcdsaKeyPair::from_pkcs8(alg, pk.as_ref(), &rng).unwrap();
        let key = pair.public_key().as_ref();
        let bytes = b"MZtest";
        let sig = pair
            .sign(
                &rng,
                format!("PIM Server windows-x64 1.1.11 6 {}", sha(bytes)).as_bytes(),
            )
            .unwrap();
        let sig = sig.as_ref();
        verify("1.1.11", bytes, sig, "1.1.10", key).unwrap();
        assert!(verify("1.1.11", b"MZtext", sig, "1.1.10", key).is_err());
        assert!(verify("1.1.12", bytes, sig, "1.1.10", key).is_err());
        assert!(verify("1.1.11", bytes, sig, "1.1.11", key).is_err());
        assert!(verify("1.1.11", bytes, sig, "1.1.10", &KEY).is_err());
    }

    // Внешний запрос выполняем только при явной проверке сборки.
    #[tokio::test]
    #[ignore]
    async fn github_live() {
        let c = client().unwrap();
        let r: Release =
            serde_json::from_slice(&get(&c, API, 1024 * 1024, 22).await.unwrap()).unwrap();
        println!("GitHub {}", r.tag_name);
        let _ = select(r, CURRENT).unwrap();
    }
    #[test]
    #[ignore]
    fn package_signature() {
        let file = std::env::var("PIM_SERVER_TEST_PACKAGE").unwrap();
        let data = fs::read(&file).unwrap();
        let sig = fs::read(format!("{file}.sig")).unwrap();
        let mut bundle = format!("{CURRENT}\n").into_bytes();
        bundle.extend_from_slice(&sig);
        bundle.extend_from_slice(&data);
        assert_eq!(unpack(&bundle, "0.0.0").unwrap(), data);
        assert!(unpack(&bundle, CURRENT).is_err());
        *bundle.last_mut().unwrap() ^= 1;
        assert!(unpack(&bundle, "0.0.0").is_err());
    }
}
