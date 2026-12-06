use anyhow::{Context, Result, bail};
use firewall_protocol::{NftSourceStatus, sha256_hex};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const MAX_SOURCE_BYTES: usize = 1_000_000;
const MAX_ACTIVE_BYTES: usize = 1_000_000;
static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct NftSourceConfig {
    pub path: PathBuf,
    pub state_dir: PathBuf,
    pub apply_unit: String,
    pub timer_unit: String,
    pub external_timer_unit: String,
    pub external_service_unit: String,
    pub confirmed_file: PathBuf,
    pub nft: PathBuf,
    pub confirm_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SourceState {
    confirmed_revision: Option<String>,
    pending: Option<SourcePending>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcePending {
    revision: String,
    previous: String,
    deadline_unix: u64,
    #[serde(default = "source_auto_rollback_default")]
    auto_rollback: bool,
}

fn source_auto_rollback_default() -> bool {
    true
}

#[derive(Clone)]
pub struct NftSourceManager {
    config: NftSourceConfig,
}

impl NftSourceManager {
    pub fn new(config: NftSourceConfig) -> Result<Self> {
        if !config.path.is_absolute() || !config.nft.is_absolute() {
            bail!("путь к nft-исходнику и nft должен быть абсолютным");
        }
        if !(60..=900).contains(&config.confirm_seconds) {
            bail!("срок подтверждения nft-исходника должен быть 60..900 секунд");
        }
        std::fs::create_dir_all(&config.state_dir)?;
        std::fs::set_permissions(&config.state_dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self { config })
    }

    pub async fn status(&self) -> NftSourceStatus {
        let mut result = NftSourceStatus {
            path: self.config.path.display().to_string(),
            ..NftSourceStatus::default()
        };
        match std::fs::read_to_string(&self.config.path) {
            Ok(contents) if contents.len() <= MAX_SOURCE_BYTES => {
                result.revision = Some(sha256_hex(contents.as_bytes()));
                result.contents = contents;
            }
            Ok(_) => result.error = Some("исходный файл больше допустимого предела".into()),
            Err(error) => result.error = Some(format!("прочитать исходный файл: {error}")),
        }
        match self.nft_output(["-a", "list", "table", "ip", "snb"]).await {
            Ok(active) if active.len() <= MAX_ACTIVE_BYTES => {
                result.active_revision = Some(sha256_hex(active.as_bytes()));
                result.active = active;
            }
            Ok(_) => {
                result
                    .error
                    .get_or_insert_with(|| "активная таблица больше допустимого предела".into());
            }
            Err(error) => {
                result
                    .error
                    .get_or_insert_with(|| format!("прочитать активную таблицу ip snb: {error:#}"));
            }
        };
        match self.read_state(&result.contents) {
            Ok(mut state) => {
                if state.confirmed_revision.is_none()
                    && state.pending.is_none()
                    && result.error.is_none()
                    && let (Some(revision), Some(_active_revision)) =
                        (result.revision.clone(), result.active_revision.as_ref())
                {
                    match SourceLock::acquire(&self.config.state_dir) {
                        Ok(_lock) => match self.read_state(&result.contents) {
                            Ok(latest) if latest.confirmed_revision.is_some() => state = latest,
                            Ok(_) => match self.external_rollback_active().await {
                                Ok(false) => {
                                    self.write_confirmed(&result.contents).and_then(|()| {
                                        state.confirmed_revision = Some(revision);
                                        self.write_state(&state)
                                    }).unwrap_or_else(|error| {
                                        result.error = Some(format!("сохранить baseline nft-исходника: {error:#}"));
                                    });
                                }
                                Ok(true) => result.error = Some("активен внешний таймер отката; сначала завершите его подтверждение".into()),
                                Err(error) => result.error = Some(format!("проверить внешний таймер отката: {error:#}")),
                            },
                            Err(error) => result.error = Some(format!("состояние подтверждения: {error:#}")),
                        },
                        Err(error) => result.error = Some(format!("блокировка инициализации nft-исходника: {error:#}")),
                    }
                }
                result.pending_revision = state
                    .pending
                    .as_ref()
                    .map(|pending| pending.revision.clone());
                result.pending_deadline_unix = state
                    .pending
                    .as_ref()
                    .filter(|pending| pending.auto_rollback)
                    .map(|pending| pending.deadline_unix);
                if state.pending.is_none()
                    && result.revision.as_deref() != state.confirmed_revision.as_deref()
                {
                    result.error.get_or_insert_with(|| {
                        "исходный файл отличается от последней подтверждённой версии".into()
                    });
                }
            }
            Err(error) => {
                result
                    .error
                    .get_or_insert_with(|| format!("состояние подтверждения: {error:#}"));
            }
        }
        result
    }

    pub async fn preview(&self, expected_revision: &str, contents: &str) -> Result<String> {
        let current = self.read_current()?;
        if sha256_hex(current.as_bytes()) != expected_revision {
            bail!("исходный файл изменился; обновите страницу");
        }
        let state = self.read_state(&current)?;
        if state.pending.is_some() {
            bail!("есть незавершённая операция изменения nft-исходника");
        }
        if state.confirmed_revision.as_deref() != Some(sha256_hex(current.as_bytes()).as_str()) {
            bail!("сначала откройте страницу и дождитесь сверки активной таблицы");
        }
        self.validate(contents).await?;
        Ok(format!(
            "проверка nft прошла; кандидат {}",
            sha256_hex(contents.as_bytes())
        ))
    }

    pub async fn apply(
        &self,
        expected_revision: &str,
        preview_revision: &str,
        contents: &str,
        auto_rollback: bool,
    ) -> Result<String> {
        let _lock = SourceLock::acquire(&self.config.state_dir)?;
        let current = self.read_current()?;
        let current_revision = sha256_hex(current.as_bytes());
        let revision = sha256_hex(contents.as_bytes());
        if current_revision != expected_revision {
            bail!("исходный файл изменился; обновите страницу");
        }
        if revision != preview_revision {
            bail!("текст изменился после проверки; выполните проверку ещё раз");
        }
        let mut state = self.read_state(&current)?;
        if state.pending.is_some() {
            bail!("уже ожидается подтверждение предыдущего изменения");
        }
        if state.confirmed_revision.as_deref() != Some(current_revision.as_str()) {
            bail!(
                "файл отличается от последней подтверждённой версии; сначала сверяйте его вручную"
            );
        }
        self.validate(contents).await?;
        self.save_confirmed_if_missing(&current)?;
        let pending = SourcePending {
            revision: revision.clone(),
            previous: current.clone(),
            deadline_unix: if auto_rollback {
                now_unix() + self.config.confirm_seconds
            } else {
                0
            },
            auto_rollback,
        };
        state.pending = Some(pending);
        self.systemctl("stop", &self.config.timer_unit)
            .await
            .context("остановить прежний таймер отката; файл не менялся")?;
        if auto_rollback {
            if let Err(error) = self.systemctl("start", &self.config.timer_unit).await {
                return Err(error).context("не удалось запустить таймер отката; файл не менялся");
            }
        }
        if let Err(error) = self.write_state(&state) {
            let _ = self.systemctl("stop", &self.config.timer_unit).await;
            return Err(error).context("не удалось сохранить план отката; файл не менялся");
        }
        if let Err(error) = self.replace_source(contents).await {
            let rollback = self.rollback_state(&mut state).await;
            return match rollback {
                Ok(()) => Err(error).context("заменить исходный файл; выполнен откат"),
                Err(rollback_error) => Err(error).context(format!(
                    "заменить исходный файл; также не удался откат: {rollback_error:#}"
                )),
            };
        }
        if let Err(error) = self.apply_and_verify().await {
            let rollback = self.rollback_state(&mut state).await;
            return match rollback {
                Ok(()) => Err(error).context("загрузка нового источника не прошла; выполнен откат"),
                Err(rollback_error) => Err(error).context(format!(
                    "загрузка нового источника не прошла; также не удался откат: {rollback_error:#}"
                )),
            };
        }
        if auto_rollback {
            Ok(format!(
                "изменение загружено; проверьте доступ и подтвердите в течение {} секунд (ревизия {})",
                self.config.confirm_seconds, revision
            ))
        } else {
            Ok(format!(
                "изменение загружено без автоматического отката; проверьте доступ и подтвердите вручную (ревизия {})",
                revision
            ))
        }
    }

    pub async fn confirm(&self, revision: &str) -> Result<String> {
        let _lock = SourceLock::acquire(&self.config.state_dir)?;
        let current = self.read_current()?;
        let mut state = self.read_state(&current)?;
        let pending = state
            .pending
            .as_ref()
            .context("нет ожидающего изменения nft-исходника")?;
        if pending.revision != revision || sha256_hex(current.as_bytes()) != revision {
            bail!("текущий файл не совпадает с ожидающей ревизией");
        }
        if self
            .unit_is_active(&self.config.external_service_unit)
            .await?
        {
            bail!("внешний сервис отката уже выполняется; подтверждение остановлено");
        }
        self.read_live_table().await?;
        self.write_confirmed(&current)?;
        state.confirmed_revision = Some(revision.to_owned());
        state.pending = None;
        self.write_state(&state)?;
        self.systemctl("stop", &self.config.timer_unit).await?;
        let _ = self
            .systemctl("stop", &self.config.external_timer_unit)
            .await;
        Ok("исходный файл подтверждён; снимок для восстановления обновлён".into())
    }

    pub async fn rollback(&self, revision: &str) -> Result<String> {
        let _lock = SourceLock::acquire(&self.config.state_dir)?;
        let current = self.read_current()?;
        let mut state = self.read_state(&current)?;
        if state
            .pending
            .as_ref()
            .is_none_or(|pending| pending.revision != revision)
        {
            bail!("ожидающая ревизия не совпадает");
        }
        self.rollback_state(&mut state).await?;
        Ok("файл и активная таблица возвращены к предыдущему подтверждённому состоянию".into())
    }

    pub async fn expire(&self) -> Result<String> {
        let _lock = SourceLock::acquire_wait(&self.config.state_dir)?;
        let current = self.read_current()?;
        let mut state = self.read_state(&current)?;
        let Some(pending) = state.pending.as_ref() else {
            return Ok("ожидающих nft-изменений нет".into());
        };
        if !pending.auto_rollback {
            return Ok("для ожидающего nft-изменения автоматический откат отключён".into());
        }
        if now_unix() < pending.deadline_unix {
            return Ok("срок подтверждения ещё не истёк".into());
        }
        self.rollback_state(&mut state).await?;
        Ok("истёк срок подтверждения; nft-исходник восстановлен".into())
    }

    pub async fn recover(&self) -> Result<String> {
        let _lock = SourceLock::acquire(&self.config.state_dir)?;
        if !self.config.state_dir.join("state.json").exists() {
            return Ok("исходник ещё не инициализирован; активные правила не менялись".into());
        }
        let current = self.read_current()?;
        let mut state = self.read_state(&current)?;
        if state.pending.is_some() {
            self.rollback_state(&mut state).await?;
            return Ok("после рестарта восстановлен подтверждённый nft-исходник".into());
        }
        Ok("незавершённых изменений nft-исходника нет".into())
    }

    async fn validate(&self, contents: &str) -> Result<()> {
        if contents.is_empty() || contents.len() > MAX_SOURCE_BYTES {
            bail!("исходник пуст или превышает {} байт", MAX_SOURCE_BYTES);
        }
        if contents.contains('\0') {
            bail!("исходник содержит NUL");
        }
        let mut table_declarations = 0usize;
        for line in contents.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields = line.split_whitespace().take(4).collect::<Vec<_>>();
            match fields.as_slice() {
                ["add", "table", "ip", "snb"] => table_declarations += 1,
                ["add", "chain", "ip", "snb"] | ["add", "rule", "ip", "snb"] => {}
                _ => bail!("разрешены только add table/chain/rule для ip snb"),
            }
        }
        if table_declarations != 1 {
            bail!("исходник должен создавать ровно одну таблицу ip snb");
        }
        let staging = format!("snb_edit_check_{}", std::process::id());
        let staged = contents.replace("ip snb", &format!("ip {staging}"));
        self.nft_stdin(["-c", "-f", "-"], &staged).await
    }

    async fn apply_and_verify(&self) -> Result<()> {
        self.systemctl("restart", &self.config.apply_unit).await?;
        self.read_live_table().await?;
        Ok(())
    }

    async fn read_live_table(&self) -> Result<String> {
        self.nft_output(["-a", "list", "table", "ip", "snb"])
            .await
            .context("активная таблица ip snb не найдена")
    }

    async fn rollback_state(&self, state: &mut SourceState) -> Result<()> {
        let pending = state.pending.take().context("нет файла для отката")?;
        let confirmed = pending.previous;
        self.replace_source(&confirmed).await?;
        self.apply_and_verify().await?;
        state.confirmed_revision = Some(sha256_hex(confirmed.as_bytes()));
        self.write_state(state)?;
        let _ = self.systemctl("stop", &self.config.timer_unit).await;
        let _ = self
            .systemctl("stop", &self.config.external_timer_unit)
            .await;
        Ok(())
    }

    async fn replace_source(&self, contents: &str) -> Result<()> {
        atomic_replace(&self.config.path, contents.as_bytes())
    }

    fn read_current(&self) -> Result<String> {
        let contents = std::fs::read_to_string(&self.config.path)
            .with_context(|| format!("прочитать {}", self.config.path.display()))?;
        if contents.len() > MAX_SOURCE_BYTES {
            bail!("исходный файл превышает {} байт", MAX_SOURCE_BYTES);
        }
        Ok(contents)
    }

    fn read_state(&self, current: &str) -> Result<SourceState> {
        let path = self.config.state_dir.join("state.json");
        if path.exists() {
            let text = std::fs::read_to_string(&path)?;
            let state: SourceState = serde_json::from_str(&text)?;
            return Ok(state);
        }
        let _ = current;
        Ok(SourceState::default())
    }

    fn write_state(&self, state: &SourceState) -> Result<()> {
        let body = serde_json::to_vec(state)?;
        atomic_write(&self.config.state_dir, "state.json", &body)
    }

    fn save_confirmed_if_missing(&self, current: &str) -> Result<()> {
        if self.read_confirmed()?.is_none() {
            self.write_confirmed(current)?;
        }
        Ok(())
    }

    fn read_confirmed(&self) -> Result<Option<String>> {
        match std::fs::read_to_string(&self.config.confirmed_file) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context("прочитать подтверждённую копию nft-исходника"),
        }
    }

    fn write_confirmed(&self, contents: &str) -> Result<()> {
        let parent = self
            .config
            .confirmed_file
            .parent()
            .context("у подтверждённой копии нет каталога")?;
        std::fs::create_dir_all(parent)?;
        if let Some(previous) = self.read_confirmed()?
            && previous != contents
        {
            let archive_dir = self.config.state_dir.join("confirmed-history");
            std::fs::create_dir_all(&archive_dir)?;
            std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o700))?;
            let archive = archive_dir.join(format!(
                "{}-{}.nft",
                now_unix(),
                sha256_hex(previous.as_bytes())
            ));
            if !archive.exists() {
                atomic_replace(&archive, previous.as_bytes())?;
            }
        }
        atomic_replace(&self.config.confirmed_file, contents.as_bytes())
    }

    async fn nft_output<const N: usize>(&self, args: [&str; N]) -> Result<String> {
        let output = tokio::time::timeout(
            Duration::from_secs(20),
            Command::new(&self.config.nft).args(args).output(),
        )
        .await
        .context("nft не ответил вовремя")?
        .context("запустить nft")?;
        if output.stdout.len() > MAX_ACTIVE_BYTES || output.stderr.len() > MAX_ACTIVE_BYTES {
            bail!("вывод nft превышает предел");
        }
        if !output.status.success() {
            bail!(
                "nft завершился с кодом {}: {}",
                output.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn nft_stdin<const N: usize>(&self, args: [&str; N], input: &str) -> Result<()> {
        let mut child = Command::new(&self.config.nft)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("запустить проверку nft")?;
        let mut stdin = child.stdin.take().context("stdin nft недоступен")?;
        stdin.write_all(input.as_bytes()).await?;
        drop(stdin);
        let output = tokio::time::timeout(Duration::from_secs(90), child.wait_with_output())
            .await
            .context("проверка nft не ответила вовремя")?
            .context("дождаться проверки nft")?;
        if !output.status.success() {
            bail!(
                "nft -c отклонил исходник: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    async fn systemctl(&self, action: &str, unit: &str) -> Result<()> {
        let timeout = if action == "restart" {
            Duration::from_secs(300)
        } else {
            Duration::from_secs(20)
        };
        let output = tokio::time::timeout(
            timeout,
            Command::new("systemctl").args([action, unit]).output(),
        )
        .await
        .context("systemctl не ответил вовремя")?
        .context("запустить systemctl")?;
        if !output.status.success() {
            bail!(
                "systemctl {action} {unit}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    async fn unit_is_active(&self, unit: &str) -> Result<bool> {
        let output = tokio::time::timeout(
            Duration::from_secs(20),
            Command::new("systemctl")
                .args(["is-active", "--quiet", unit])
                .output(),
        )
        .await
        .context("systemctl не ответил при проверке rollback timer")?
        .context("запустить проверку rollback timer")?;
        if output.status.success() {
            return Ok(true);
        }
        if matches!(output.status.code(), Some(3 | 4)) {
            return Ok(false);
        }
        bail!(
            "systemctl is-active {unit}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
    }

    async fn external_rollback_active(&self) -> Result<bool> {
        if self
            .unit_is_active(&self.config.external_timer_unit)
            .await?
        {
            return Ok(true);
        }
        self.unit_is_active(&self.config.external_service_unit)
            .await
    }
}

struct SourceLock(File);

impl SourceLock {
    fn acquire(dir: &Path) -> Result<Self> {
        let path = dir.join("writer.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("nft-исходник уже изменяется");
        }
        Ok(Self(file))
    }

    fn acquire_wait(dir: &Path) -> Result<Self> {
        let path = dir.join("writer.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error()).context("заблокировать nft-исходник");
        }
        Ok(Self(file))
    }
}

impl Drop for SourceLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn atomic_replace(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("у целевого файла нет родительского каталога")?;
    let name = path
        .file_name()
        .context("у целевого файла нет имени")?
        .to_string_lossy();
    let temp = parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mode = std::fs::metadata(path)
        .map(|meta| meta.permissions().mode() & 0o777)
        .unwrap_or(0o600);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&temp)
        .with_context(|| format!("создать временный файл {}", temp.display()))?;
    let result = (|| -> Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&temp, path).with_context(|| format!("заменить {}", path.display()))?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let path = dir.join(name);
    let temp = dir.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    std::fs::rename(temp, path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .unwrap_or_default()
}
