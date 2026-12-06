#![cfg_attr(feature = "legacy-kernel", allow(dead_code, unused_imports))]

mod advice;
#[cfg(all(not(feature = "legacy-kernel"), feature = "tls"))]
mod console;
mod endpoint;
mod framing;
mod pki;
mod resources;
mod session;
mod stats;
mod transport;

use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use ipnet::IpNet;
use serde::Deserialize;
use tokio::net::{TcpSocket, TcpStream};
#[cfg(test)]
use tokio::time::timeout;
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(name = "socat-rust", version, about = "Стабильный TCP-релей для Linux")]
struct Cli {
    // Конфигурация общая для всех relay. Параметр --relay выбирает ровно
    // один профиль: это позволяет безопасно назначить ему отдельный UID.
    #[arg(short, long, default_value = "/etc/socat-rust/relays.toml")]
    config: PathBuf,
    #[arg(short, long)]
    relay: Option<String>,
    /// Запустить relay в фоне и удерживать эксклюзивную блокировку профиля.
    #[arg(long, alias = "background")]
    daemon: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[cfg(unix)]
struct DaemonGuard {
    // Дескриптор должен оставаться открытым всё время работы relay. При его
    // закрытии flock() освобождается, и второй экземпляр сможет запуститься.
    _lock: File,
}

#[cfg(unix)]
fn daemonize(relay: &RelayConfig, enabled: bool) -> Result<Option<DaemonGuard>> {
    let lock_path = relay
        .pid_file
        .clone()
        .unwrap_or_else(|| Path::new("/var/run/socat-rust").join(format!("{}.lock", relay.name)));
    if let Some(parent) = lock_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("создать каталог блокировок {}", parent.display()))?;
    }
    // flock() надёжнее ручной проверки PID-файла: после падения процесса
    // ядро само освобождает блокировку, и устаревший PID не мешает запуску.
    let mut lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("открыть блокировку daemon {}", lock_path.display()))?;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&lock);
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            bail!(
                "relay {} уже запущен (захватить блокировку {})",
                relay.name,
                lock_path.display()
            );
        }
        return Err(error).with_context(|| format!("захватить блокировку {}", lock_path.display()));
    }

    // В foreground lock также удерживается, но fork/setsid и перенаправление
    // stdio не выполняются: диагностические ошибки должны быть видны в терминале.
    if !enabled {
        lock.set_len(0).context("очистить данные блокировки")?;
        writeln!(lock, "{}", std::process::id()).context("записать PID")?;
        return Ok(Some(DaemonGuard { _lock: lock }));
    }

    // Fork выполняется до создания Tokio и открытия сокетов. Родительский
    // процесс завершается, а дочерний сохраняет lock и продолжает настройку
    // UID и bind. Это исключает второй экземпляр одного профиля.
    match unsafe { libc::fork() } {
        -1 => return Err(std::io::Error::last_os_error()).context("создать фоновый процесс fork"),
        0 => {}
        _parent_pid => std::process::exit(0),
    }
    if unsafe { libc::setsid() } < 0 {
        return Err(std::io::Error::last_os_error()).context("создать сессию daemon");
    }
    if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("сменить каталог daemon");
    }
    unsafe { libc::umask(0o027) };

    let null = std::fs::File::open("/dev/null").context("открыть /dev/null для daemon")?;
    let null_fd = std::os::fd::AsRawFd::as_raw_fd(&null);
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        if unsafe { libc::dup2(null_fd, target) } < 0 {
            return Err(std::io::Error::last_os_error()).context("перенаправить stdio daemon");
        }
    }

    lock.set_len(0)
        .context("очистить данные блокировки daemon")?;
    writeln!(lock, "{}", std::process::id()).context("записать PID daemon")?;
    Ok(Some(DaemonGuard { _lock: lock }))
}

#[cfg(not(unix))]
fn daemonize(relay: &RelayConfig, enabled: bool) -> Result<Option<()>> {
    if enabled {
        bail!(
            "relay {}: режим daemon поддерживается только в Unix",
            relay.name
        );
    }
    Ok(None)
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Проверить все профили relay без открытия сетевых сокетов.
    ConfigCheck,
    /// Генерация PEM-ключей, CSR и самоподписанных сертификатов без запуска relay.
    Pki {
        #[command(subcommand)]
        command: pki::Command,
    },
    /// Подключиться к PTY-профилю как к локальной консоли.
    Console {
        /// Адрес relay в виде host:port.
        address: String,
        /// Корневой сертификат CA.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Клиентский сертификат mTLS.
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Ключ клиентского сертификата.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Имя из сертификата сервера (по умолчанию — хост из адреса).
        #[arg(long)]
        server_name: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct Config {
    relay: Vec<RelayConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayConfig {
    name: String,
    #[serde(default)]
    resources: resources::Config,
    #[serde(default)]
    runtime_workers: usize,
    #[serde(default)]
    advice: advice::Config,
    #[serde(default)]
    inbound_tls: Option<transport::InboundTls>,
    #[serde(default)]
    outbound_tls: Option<transport::OutboundTls>,
    listen: String,
    /// tcp (по умолчанию), exec или pty. При отсутствии выводится из
    /// наличия upstream/process.
    #[serde(default)]
    endpoint: Option<endpoint::Kind>,
    #[serde(default)]
    upstream: Option<String>,
    #[serde(default)]
    process: Option<endpoint::Process>,
    #[serde(default)]
    allow: Vec<IpNet>,
    #[serde(default = "default_backlog")]
    backlog: u32,
    #[serde(default = "default_max_connections")]
    max_connections: usize,
    #[serde(default = "default_eof_grace_seconds")]
    eof_grace_seconds: u64,
    #[serde(default)]
    client_keepalive: KeepaliveConfig,
    #[serde(default)]
    upstream_keepalive: KeepaliveConfig,
    #[serde(default)]
    connect_timeout_seconds: u64,
    #[serde(default = "default_upstream_retry_window_seconds")]
    upstream_retry_window_seconds: u64,
    #[serde(default)]
    verbose_payload_logging: bool,
    #[serde(default)]
    log_file: Option<PathBuf>,
    /// PID-файл и lock-файл для Monit/старых init-скриптов.
    /// Если поле не задано, используется /var/run/socat-rust/<имя>.lock.
    #[serde(default)]
    pid_file: Option<PathBuf>,
    /// UID банкомата/relay. Firewall на целевой системе проверяет UID
    /// исходящего upstream-соединения, поэтому каждый relay запускается
    /// отдельным процессом со своим UID.
    #[serde(default)]
    uid: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct KeepaliveConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    idle_seconds: u64,
    #[serde(default)]
    interval_seconds: u64,
    #[serde(default)]
    count: u32,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            idle_seconds: 60,
            interval_seconds: 15,
            count: 8,
        }
    }
}

fn default_backlog() -> u32 {
    1
}

fn default_max_connections() -> usize {
    1
}

fn default_eof_grace_seconds() -> u64 {
    1
}

fn default_upstream_retry_window_seconds() -> u64 {
    300
}

impl RelayConfig {
    /// Разрешает endpoint и проверяет противоречия. Отсутствие поля
    /// выводится из конфигурации: upstream — tcp, process — exec.
    fn kind(&self) -> Result<endpoint::Kind> {
        use endpoint::Kind;
        match (self.endpoint, self.upstream.as_ref(), self.process.as_ref()) {
            (Some(Kind::Tcp), Some(_), None) => Ok(Kind::Tcp),
            (Some(Kind::Tcp), None, None) => {
                bail!("{}: endpoint = tcp требует upstream", self.name)
            }
            (Some(Kind::Tcp), _, Some(_)) => {
                bail!("{}: endpoint = tcp несовместим с process", self.name)
            }
            (Some(kind @ (Kind::Exec | Kind::Pty)), None, Some(_)) => Ok(kind),
            (Some(kind @ (Kind::Exec | Kind::Pty)), Some(_), _) => bail!(
                "{}: для endpoint = {} задайте process без upstream",
                self.name,
                kind.as_str()
            ),
            (Some(kind @ (Kind::Exec | Kind::Pty)), None, None) => bail!(
                "{}: endpoint = {} требует process",
                self.name,
                kind.as_str()
            ),
            (None, Some(_), None) => Ok(Kind::Tcp),
            (None, Some(_), Some(_)) => bail!(
                "{}: upstream и process заданы одновременно; выберите endpoint",
                self.name
            ),
            (None, None, Some(_)) => Ok(Kind::Exec),
            (None, None, None) => bail!("{}: нужен upstream или process", self.name),
        }
    }

    fn upstream(&self) -> Result<&str> {
        self.upstream
            .as_deref()
            .with_context(|| format!("{}: upstream не задан", self.name))
    }

    fn target(&self) -> Result<String> {
        Ok(match self.kind()? {
            endpoint::Kind::Tcp => format!("upstream {}", self.upstream()?),
            kind => format!(
                "{} {}",
                kind.as_str(),
                self.process
                    .as_ref()
                    .map(|process| process.command.display().to_string())
                    .unwrap_or_default()
            ),
        })
    }

    fn validate(&self) -> Result<()> {
        #[cfg(not(feature = "legacy-kernel"))]
        {
            self.resources.validate()?;
            if self.runtime_workers > 64 {
                bail!(
                    "{}: runtime_workers должен быть в диапазоне 0..=64",
                    self.name
                );
            }
        }
        if self.upstream_retry_window_seconds > 86_400 {
            bail!(
                "{}: upstream_retry_window_seconds должен быть 0..=86400 (0 — без ограничения)",
                self.name
            );
        }
        self.advice.validate()?;
        self.advice
            .validate_initial_timeout(if self.connect_timeout_seconds == 0 {
                10
            } else {
                self.connect_timeout_seconds
            })?;
        if let Some(tls) = &self.inbound_tls {
            tls.validate()?;
        }
        if let Some(tls) = &self.outbound_tls {
            tls.validate()?;
        }
        if (self.inbound_tls.is_some() || self.outbound_tls.is_some())
            && self.verbose_payload_logging
        {
            bail!("TLS profiles cannot enable plaintext payload logging");
        }
        if self.name.trim().is_empty() || self.name.contains('/') || self.name.contains(' ') {
            bail!(
                "имя relay должно быть непустым и безопасным для пути: {:?}",
                self.name
            );
        }
        let listen = self
            .listen
            .parse::<std::net::SocketAddr>()
            .with_context(|| format!("неверный адрес listen для {}", self.name))?;
        if !listen.ip().is_ipv4() {
            bail!(
                "{}: в v0.1 поддерживаются только IPv4-адреса listen",
                self.name
            );
        }
        let kind = self.kind()?;
        if let Some(upstream) = &self.upstream {
            upstream
                .parse::<std::net::SocketAddr>()
                .with_context(|| format!("неверный адрес upstream для {}", self.name))?;
        }
        if let Some(process) = &self.process {
            process.validate(kind)?;
        }
        if kind != endpoint::Kind::Tcp {
            // Читаем поле и в сборках без TLS, чтобы не было dead_code.
            let _ = self
                .inbound_tls
                .as_ref()
                .and_then(|tls| tls.client_ca.as_ref());
            #[cfg(feature = "legacy-kernel")]
            bail!(
                "{}: endpoint = {} не поддерживается legacy-сборкой",
                self.name,
                kind.as_str()
            );
            #[cfg(all(not(feature = "legacy-kernel"), not(feature = "tls")))]
            bail!(
                "{}: endpoint = {} требует сборку с feature tls",
                self.name,
                kind.as_str()
            );
            #[cfg(all(not(feature = "legacy-kernel"), feature = "tls"))]
            {
                let tls = self.inbound_tls.as_ref().with_context(|| {
                    format!(
                        "{}: endpoint = {} требует inbound_tls",
                        self.name,
                        kind.as_str()
                    )
                })?;
                if tls.client_ca.is_none() {
                    bail!(
                        "{}: endpoint = {} требует mTLS (inbound_tls.client_ca)",
                        self.name,
                        kind.as_str()
                    );
                }
            }
        }
        if self.backlog == 0 || self.backlog > 65535 {
            bail!("{}: backlog должен быть от 1 до 65535", self.name);
        }
        if self.max_connections == 0 {
            bail!("{}: max_connections должен быть положительным", self.name);
        }
        if self.uid == Some(0) {
            bail!(
                "{}: uid должен быть положительным ненулевым числом",
                self.name
            );
        }
        for keepalive in [&self.client_keepalive, &self.upstream_keepalive] {
            if keepalive.enabled
                && (keepalive.idle_seconds == 0
                    || keepalive.interval_seconds == 0
                    || keepalive.count == 0)
            {
                bail!(
                    "{}: включённые параметры keepalive должны быть положительными",
                    self.name
                );
            }
        }
        Ok(())
    }
}

fn load_config(path: &Path) -> Result<Config> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("прочитать {}", path.display()))?;
    let config: Config = toml::from_str(&raw)
        .with_context(|| format!("разобрать конфигурацию {}", path.display()))?;
    if config.relay.is_empty() {
        bail!("{} не содержит профилей relay", path.display());
    }
    let mut names = std::collections::HashSet::new();
    for relay in &config.relay {
        relay.validate()?;
        #[cfg(feature = "tls")]
        transport::Runtime::build(relay.inbound_tls.as_ref(), relay.outbound_tls.as_ref())?;
        if !names.insert(relay.name.clone()) {
            bail!("дублирующееся имя relay: {}", relay.name);
        }
    }
    Ok(config)
}

/// Применяет UID профиля до открытия любых relay-сокетов.
///
/// Важно: это выполняется до создания Tokio runtime. На Linux учётные данные
/// должны быть унаследованы всеми рабочими потоками и upstream-соединениями.
/// Нельзя сначала поднять общий runtime от root, а затем менять UID внутри
/// async-кода: это может привести к разным учётным данным у потоков.
///
/// Если процесс уже запущен под нужным UID, смена не выполняется. Если он
/// запущен от root, дополнительно сбрасываются группы, затем устанавливаются
/// GID и UID профиля. После этого вернуть root привилегии невозможно.
#[cfg(unix)]
fn apply_configured_uid(relay: &RelayConfig) -> Result<()> {
    let Some(uid) = relay.uid else {
        return Ok(());
    };
    let current = unsafe { libc::geteuid() } as u32;
    if current == uid {
        return Ok(());
    }
    if current != 0 {
        bail!(
            "relay {} требует uid {}, но процесс запущен с uid {}; запустите от root или нужного UID",
            relay.name,
            uid,
            current
        );
    }

    let gid = uid as libc::gid_t;
    let uid = uid as libc::uid_t;
    let clear_groups = unsafe { libc::setgroups(0, std::ptr::null()) };
    if clear_groups != 0 {
        return Err(std::io::Error::last_os_error())
            .context("очистить дополнительные группы перед сменой UID");
    }
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("установить GID {gid} для relay {}", relay.name));
    }
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("установить UID {uid} для relay {}", relay.name));
    }
    let effective = unsafe { libc::geteuid() } as u32;
    if effective != uid as u32 {
        bail!(
            "relay {}: проверка смены UID не пройдена (эффективный UID {effective})",
            relay.name
        );
    }
    Ok(())
}

/// Подготавливает файл журнала до сброса UID процесса.
///
/// Для каталогов вроде /var/log relay уже не может создать файл после
/// setuid(). Поэтому root создаёт файл заранее, назначает владельцем UID
/// relay и устанавливает права 0640. Бинарник не вызывает sudo сам: sudo
/// должен быть применён к команде запуска.
#[cfg(unix)]
fn prepare_log_file(relay: &RelayConfig) -> Result<()> {
    let Some(path) = &relay.log_file else {
        return Ok(());
    };
    let Some(uid) = relay.uid else {
        return Ok(());
    };
    let euid = unsafe { libc::geteuid() } as u32;
    if euid != 0 && euid != uid {
        bail!(
            "relay {}: файл журнала {} требует запуска через sudo для подготовки прав",
            relay.name,
            path.display()
        );
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("создать каталог журнала {}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("создать или открыть файл журнала {}", path.display()))?;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
    if euid == 0 && unsafe { libc::fchown(fd, uid, !0 as libc::gid_t) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("назначить владельца UID {uid} для {}", path.display()));
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o640))
        .with_context(|| format!("назначить права 0640 для {}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn prepare_log_file(_relay: &RelayConfig) -> Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn apply_configured_uid(relay: &RelayConfig) -> Result<()> {
    if relay.uid.is_some() {
        bail!(
            "relay {}: смена UID поддерживается только в Unix",
            relay.name
        );
    }
    Ok(())
}

fn init_logging(
    relay: &RelayConfig,
) -> Result<Option<tracing_appender::non_blocking::WorkerGuard>> {
    // Если RUST_LOG не задан, оставляем информационный уровень. Payload
    // пишется только при verbose_payload_logging=true, поскольку может
    // содержать приватные данные и быстро увеличивать файл журнала.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if let Some(path) = &relay.log_file {
        let parent = path.parent().unwrap_or_else(|| Path::new("/"));
        std::fs::create_dir_all(parent)
            .with_context(|| format!("создать каталог журнала {}", parent.display()))?;
        #[cfg(not(feature = "legacy-kernel"))]
        let filename = path
            .file_name()
            .context("log_file должен содержать имя файла")?
            .to_string_lossy()
            .into_owned();

        // Старое ядро CentOS 5 (2.6.18-старый прокси-сервер) не поддерживает
        // FUTEX_WAIT_BITSET и
        // возвращает ENOSYS. Фоновый non-blocking worker tracing-appender
        // на таком ядре начинает busy-loop. Для legacy-сборки используем
        // синхронную запись напрямую в файл и не создаём worker-поток.
        #[cfg(feature = "legacy-kernel")]
        {
            let writer = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("открыть файл журнала {}", path.display()))?;
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .with_ansi(false)
                .with_writer(writer)
                .try_init()
                .map_err(|error| anyhow!("инициализировать файловый журнал: {error}"))?;
            Ok(None)
        }

        #[cfg(not(feature = "legacy-kernel"))]
        {
            let appender = tracing_appender::rolling::never(parent, filename);
            let (writer, guard) = tracing_appender::non_blocking(appender);
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .with_ansi(false)
                .with_writer(writer)
                .try_init()
                .map_err(|error| anyhow!("инициализировать файловый журнал: {error}"))?;
            Ok(Some(guard))
        }
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(false)
            .try_init()
            .map_err(|error| anyhow!("инициализировать журнал journald/stdout: {error}"))?;
        Ok(None)
    }
}

fn main() {
    if let Err(error) = entrypoint(Cli::parse()) {
        eprintln!("Ошибка: {error:#}");
        std::process::exit(1);
    }
}

fn entrypoint(cli: Cli) -> Result<()> {
    if let Some(Command::Pki { command }) = &cli.command {
        if cli.daemon || cli.relay.is_some() {
            bail!("pki cannot be combined with --daemon or --relay");
        }
        return pki::run(command);
    }
    #[cfg(not(feature = "legacy-kernel"))]
    if let Some(Command::Console {
        address,
        ca,
        cert,
        key,
        server_name,
    }) = &cli.command
    {
        return console_main(
            &cli.config,
            cli.relay.as_deref(),
            address,
            ca,
            cert,
            key,
            server_name,
        );
    }
    #[cfg(feature = "legacy-kernel")]
    {
        legacy_main(cli)
    }
    #[cfg(not(feature = "legacy-kernel"))]
    {
        async_main(cli)
    }
}

#[cfg(all(not(feature = "legacy-kernel"), feature = "tls"))]
#[allow(clippy::too_many_arguments)]
fn console_main(
    config_path: &Path,
    relay: Option<&str>,
    address: &str,
    ca: &Option<PathBuf>,
    cert: &Option<PathBuf>,
    key: &Option<PathBuf>,
    server_name: &Option<String>,
) -> Result<()> {
    let supplied = [ca.is_some(), cert.is_some(), key.is_some()];
    if supplied.iter().any(|value| *value) && !supplied.iter().all(|value| *value) {
        bail!("задайте --ca, --cert и --key вместе либо не задавайте ни один");
    }
    let (ca, cert, key) = match (ca, cert, key) {
        (Some(ca), Some(cert), Some(key)) => (ca.clone(), cert.clone(), key.clone()),
        _ => {
            let name = relay.context("--relay обязателен, если не заданы --ca/--cert/--key")?;
            let config = load_config(config_path)?;
            let profile = config
                .relay
                .into_iter()
                .find(|item| item.name == name)
                .with_context(|| format!("профиль relay не найден: {name}"))?;
            let tls = profile
                .inbound_tls
                .context("у профиля нет inbound_tls с клиентским сертификатом")?;
            (
                tls.client_ca.context("в inbound_tls нет client_ca")?,
                tls.certificate,
                tls.private_key,
            )
        }
    };
    let server_name = server_name.clone().unwrap_or_else(|| {
        address
            .rsplit_once(':')
            .map(|(host, _)| host.to_string())
            .unwrap_or_else(|| address.to_string())
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("создать Tokio runtime консоли")?;
    let code = runtime.block_on(console::run(console::Options {
        address: address.to_string(),
        ca,
        certificate: cert,
        private_key: key,
        server_name,
    }))?;
    std::process::exit(code);
}

#[cfg(all(not(feature = "legacy-kernel"), not(feature = "tls")))]
#[allow(clippy::too_many_arguments)]
fn console_main(
    _config_path: &Path,
    _relay: Option<&str>,
    _address: &str,
    _ca: &Option<PathBuf>,
    _cert: &Option<PathBuf>,
    _key: &Option<PathBuf>,
    _server_name: &Option<String>,
) -> Result<()> {
    bail!("команда console требует сборку с feature tls")
}

#[cfg(not(feature = "legacy-kernel"))]
fn async_main(cli: Cli) -> Result<()> {
    let config = load_config(&cli.config)?;
    if matches!(cli.command, Some(Command::ConfigCheck)) {
        for relay in &config.relay {
            let target = match relay.kind()? {
                endpoint::Kind::Tcp => format!("upstream={}", relay.upstream()?),
                kind => format!(
                    "endpoint={} command={}",
                    kind.as_str(),
                    relay
                        .process
                        .as_ref()
                        .map(|process| process.command.display().to_string())
                        .unwrap_or_default()
                ),
            };
            println!(
                "ПРОВЕРЕНО: {} listen={} {} runtime_workers={}",
                relay.name,
                relay.listen,
                target,
                resources::runtime_workers(relay.runtime_workers)
            );
        }
        return Ok(());
    }
    let relay_name = cli
        .relay
        .as_deref()
        .context("--relay is required when starting a relay")?;
    let relay = config
        .relay
        .into_iter()
        .find(|item| item.name == relay_name)
        .with_context(|| format!("профиль relay не найден: {relay_name}"))?;
    prepare_log_file(&relay)?;
    #[cfg(not(feature = "legacy-kernel"))]
    stats::ensure_directory(&stats::default_directory())
        .context("подготовить каталог статистики")?;
    let _daemon_guard = daemonize(&relay, cli.daemon)?;
    // Один процесс = один relay = один UID. Это обязательная схема для
    // firewall-правил, которые различают трафик банкоматов по UID процесса.
    apply_configured_uid(&relay)?;
    let _log_guard = init_logging(&relay)?;
    let worker_threads = resources::runtime_workers(relay.runtime_workers);
    info!(relay = %relay.name, worker_threads, "настройка Tokio runtime");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()
        .context("создать Tokio runtime")?;
    let result = runtime.block_on(run_relay(relay));
    if let Err(error) = &result {
        error!(error = %error, "ошибка работы relay");
    }
    result
}

#[cfg(feature = "legacy-kernel")]
fn legacy_main(cli: Cli) -> Result<()> {
    if matches!(cli.command, Some(Command::Console { .. })) {
        bail!("команда console не поддерживается legacy-сборкой");
    }
    let config = load_config(&cli.config)?;
    if matches!(cli.command, Some(Command::ConfigCheck)) {
        for relay in &config.relay {
            println!(
                "ПРОВЕРЕНО: {} listen={} upstream={}",
                relay.name,
                relay.listen,
                relay.upstream()?
            );
        }
        return Ok(());
    }
    let name = cli
        .relay
        .as_deref()
        .context("--relay is required when starting a relay")?;
    let relay = config
        .relay
        .into_iter()
        .find(|item| item.name == name)
        .with_context(|| format!("профиль relay не найден: {name}"))?;
    prepare_log_file(&relay)?;
    #[cfg(not(feature = "legacy-kernel"))]
    stats::ensure_directory(&stats::default_directory())
        .context("подготовить каталог статистики")?;
    let _daemon_guard = daemonize(&relay, cli.daemon)?;
    // Legacy-бинарь для CentOS 5 также запускается отдельным процессом на
    // каждый профиль. Стартуем от root, после чего безвозвратно переходим
    // на UID из конфигурации до bind/connect. Для запуска в фоне используйте
    // --daemon; под supervisord/systemd этот флаг не нужен.
    apply_configured_uid(&relay)?;
    let _log_guard = init_logging(&relay)?;
    let result = legacy_run_relay(relay);
    if let Err(error) = &result {
        error!(error = %error, "ошибка работы relay");
    }
    result
}

#[cfg(feature = "legacy-kernel")]
fn legacy_run_relay(relay: RelayConfig) -> Result<()> {
    // Legacy-режим специально использует std::thread и блокирующие TCP API.
    // Это исключает зависимость от возможностей старого ядра CentOS 5 и
    // оставляет поведение близким к классическому socat.
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listen: std::net::SocketAddr = relay.listen.parse()?;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket
        .bind(&listen.into())
        .with_context(|| format!("занять адрес listen {}", relay.listen))?;
    socket
        .listen(relay.backlog as i32)
        .with_context(|| format!("запустить прослушивание {}", relay.listen))?;
    let listener: TcpListener = socket.into();
    // Явно включаем blocking-режим. Если listener окажется non-blocking,
    // std::net::TcpListener::incoming() будет получать EAGAIN и крутиться
    // без ожидания, занимая почти 100% CPU в простое.
    listener
        .set_nonblocking(false)
        .context("включить blocking-режим listener")?;
    let active = std::sync::Arc::new(AtomicUsize::new(0));
    info!(relay = %relay.name, listen = %relay.listen, upstream = relay.upstream()?, "legacy relay слушает входящий порт");
    for incoming in listener.incoming() {
        let client = incoming.context("принять клиентское соединение")?;
        let peer = client.peer_addr().context("получить адрес клиента")?;
        if active.load(Ordering::Acquire) >= relay.max_connections {
            warn!(relay = %relay.name, peer = %peer, "клиент отклонён: достигнут лимит соединений");
            continue;
        }
        if !relay.allow.is_empty()
            && !relay
                .allow
                .iter()
                .any(|network| network.contains(&peer.ip()))
        {
            warn!(relay = %relay.name, peer = %peer, "клиент отклонён правилом ACL");
            continue;
        }
        active.fetch_add(1, Ordering::AcqRel);
        let profile = relay.clone();
        let active = std::sync::Arc::clone(&active);
        std::thread::spawn(move || {
            if let Err(error) = legacy_handle_connection(profile, client, peer) {
                warn!(peer = %peer, error = %error, "соединение legacy relay завершилось с ошибкой");
            }
            active.fetch_sub(1, Ordering::AcqRel);
        });
    }
    Ok(())
}

#[cfg(feature = "legacy-kernel")]
fn legacy_handle_connection(
    relay: RelayConfig,
    client: std::net::TcpStream,
    peer: std::net::SocketAddr,
) -> Result<()> {
    legacy_configure_keepalive(&client, &relay.client_keepalive)?;
    let upstream = legacy_connect_forever(&relay)?;
    legacy_configure_keepalive(&upstream, &relay.upstream_keepalive)?;
    let client_reader = client.try_clone()?;
    let upstream_reader = upstream.try_clone()?;
    let verbose = relay.verbose_payload_logging;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let left_stop = std::sync::Arc::clone(&stop);
    let right_stop = std::sync::Arc::clone(&stop);
    let grace = std::time::Duration::from_secs(relay.eof_grace_seconds.max(1));
    let left = std::thread::spawn(move || {
        legacy_copy(
            client_reader,
            upstream,
            verbose,
            "клиент -> upstream",
            left_stop,
            grace,
        )
    });
    let right = std::thread::spawn(move || {
        legacy_copy(
            upstream_reader,
            client,
            verbose,
            "upstream -> клиент",
            right_stop,
            grace,
        )
    });
    left.join()
        .map_err(|_| anyhow::anyhow!("поток клиентского направления аварийно завершился"))??;
    right
        .join()
        .map_err(|_| anyhow::anyhow!("поток upstream-направления аварийно завершился"))??;
    info!(relay = %relay.name, peer = %peer, "соединение legacy relay закрыто");
    Ok(())
}

#[cfg(feature = "legacy-kernel")]
fn legacy_connect_forever(relay: &RelayConfig) -> Result<std::net::TcpStream> {
    let upstream = relay.upstream()?;
    let address: std::net::SocketAddr = upstream.parse()?;
    let timeout = std::time::Duration::from_secs(if relay.connect_timeout_seconds == 0 {
        10
    } else {
        relay.connect_timeout_seconds
    });
    let mut delay = std::time::Duration::from_secs(1);
    let started_at = std::time::Instant::now();
    loop {
        let remaining = endpoint::tcp::retry_time_remaining(
            relay.upstream_retry_window_seconds,
            started_at.elapsed(),
        );
        if remaining.is_some_and(|remaining| remaining.is_zero()) {
            bail!(
                "relay {}: upstream {} недоступен дольше {} секунд; завершаем клиентскую сессию и освобождаем ресурсы",
                relay.name,
                upstream,
                relay.upstream_retry_window_seconds
            );
        }
        let attempt_timeout = remaining.map(|left| left.min(timeout)).unwrap_or(timeout);
        match std::net::TcpStream::connect_timeout(&address, attempt_timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                warn!(relay = %relay.name, upstream, %error, "ошибка подключения к upstream; повторная попытка")
            }
        }
        let sleep_for = endpoint::tcp::retry_time_remaining(
            relay.upstream_retry_window_seconds,
            started_at.elapsed(),
        )
        .map(|left| left.min(delay))
        .unwrap_or(delay);
        std::thread::sleep(sleep_for);
        delay = (delay * 2).min(std::time::Duration::from_secs(30));
    }
}

#[cfg(feature = "legacy-kernel")]
fn legacy_configure_keepalive(
    stream: &std::net::TcpStream,
    config: &KeepaliveConfig,
) -> Result<()> {
    if !config.enabled {
        return Ok(());
    }
    let socket = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(config.idle_seconds))
        .with_interval(std::time::Duration::from_secs(config.interval_seconds))
        .with_retries(config.count);
    socket
        .set_tcp_keepalive(&keepalive)
        .context("настроить TCP keepalive")?;
    Ok(())
}

#[cfg(feature = "legacy-kernel")]
fn legacy_copy(
    mut reader: std::net::TcpStream,
    mut writer: std::net::TcpStream,
    verbose: bool,
    direction: &'static str,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    eof_grace: std::time::Duration,
) -> Result<u64> {
    use std::io::{Read, Write};
    use std::sync::atomic::Ordering;
    // Короткий тайм-аут чтения нужен, чтобы после EOF второго направления
    // корректно выдержать eof_grace и закрыть половину TCP-соединения.
    reader.set_read_timeout(Some(std::time::Duration::from_millis(100)))?;
    let mut buffer = [0_u8; 16 * 1024];
    let mut total = 0_u64;
    let mut stop_deadline = None;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(count) => count,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                if stop.load(Ordering::Acquire)
                    && stop_deadline
                        .get_or_insert(std::time::Instant::now())
                        .elapsed()
                        >= eof_grace
                {
                    let _ = writer.shutdown(std::net::Shutdown::Write);
                    return Ok(total);
                }
                continue;
            }
            Err(error) => {
                stop.store(true, Ordering::Release);
                return Err(error.into());
            }
        };
        if count == 0 {
            stop.store(true, Ordering::Release);
            let _ = writer.shutdown(std::net::Shutdown::Write);
            return Ok(total);
        }
        if stop.load(Ordering::Acquire)
            && stop_deadline
                .get_or_insert(std::time::Instant::now())
                .elapsed()
                >= eof_grace
        {
            let _ = writer.shutdown(std::net::Shutdown::Write);
            return Ok(total);
        }
        if let Err(error) = writer.write_all(&buffer[..count]) {
            stop.store(true, Ordering::Release);
            return Err(error.into());
        }
        total += count as u64;
        if verbose {
            info!(direction, bytes = count, payload = %String::from_utf8_lossy(&buffer[..count]), "данные relay");
        }
    }
}

struct ActiveConnection(Arc<stats::Stats>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.on_release();
    }
}

fn refresh_resource_budget(
    relay: &RelayConfig,
    active_connections: usize,
    previous: resources::Snapshot,
    cpu: &mut resources::CpuPressureController,
) -> resources::Snapshot {
    let mut current =
        resources::snapshot(relay.max_connections, active_connections, &relay.resources);
    let cpu_pressure = resources::cpu_pressure_percent();
    current.effective_connections = cpu.apply(
        current.effective_connections,
        cpu_pressure,
        relay.resources.cpu_pressure_high_percent,
    );
    if current.effective_connections != previous.effective_connections {
        info!(relay = %relay.name,
            max_connections = relay.max_connections,
            effective_connections = current.effective_connections,
            fd_connections = current.fd_connections,
            memory_connections = ?current.memory_connections,
            cpu_pressure_percent = ?cpu_pressure,
            "обновлён лимит соединений по ресурсам узла");
    }
    current
}

async fn run_relay(relay: RelayConfig) -> Result<()> {
    let tls_runtime = Arc::new(transport::Runtime::build(
        relay.inbound_tls.as_ref(),
        relay.outbound_tls.as_ref(),
    )?);
    let listen_addr: std::net::SocketAddr =
        relay.listen.parse().context("разобрать адрес listen")?;
    let socket = if listen_addr.ip().is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket
        .bind(listen_addr)
        .with_context(|| format!("занять адрес listen {}", relay.listen))?;
    let listener = socket
        .listen(relay.backlog)
        .with_context(|| format!("запустить прослушивание {}", relay.listen))?;
    let active = Arc::new(stats::Stats::new(
        &relay.name,
        &relay.listen,
        &relay.target()?,
        relay.max_connections,
    ));
    let stats_directory = stats::default_directory();
    if let Err(error) = stats::ensure_directory(&stats_directory) {
        warn!(%error, "локальная статистика отключена");
    } else {
        let path = stats::socket_path(&stats_directory, &relay.name);
        tokio::spawn(stats::serve(Arc::clone(&active), path));
    }
    let mut cpu_controller = resources::CpuPressureController::default();
    let mut resource_budget = resources::snapshot(relay.max_connections, 0, &relay.resources);
    let initial_cpu_pressure = resources::cpu_pressure_percent();
    resource_budget.effective_connections = cpu_controller.apply(
        resource_budget.effective_connections,
        initial_cpu_pressure,
        relay.resources.cpu_pressure_high_percent,
    );
    info!(relay = %relay.name, listen = %relay.listen, target = %relay.target()?,
        max_connections = relay.max_connections,
        effective_connections = resource_budget.effective_connections,
        fd_connections = resource_budget.fd_connections,
        memory_connections = ?resource_budget.memory_connections,
        cpu_pressure_percent = ?initial_cpu_pressure,
        backlog = relay.backlog, "relay слушает входящий порт");
    let mut resource_refresh = tokio::time::interval(Duration::from_secs(1));
    resource_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    resource_refresh.tick().await;

    let configured_timeout = if relay.connect_timeout_seconds == 0 {
        10
    } else {
        relay.connect_timeout_seconds
    };
    let monitor = Arc::new(advice::Monitor::with_timeout(
        relay.advice.clone(),
        configured_timeout,
    ));
    let mut reporting = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(relay.advice.period_seconds),
        Duration::from_secs(relay.advice.period_seconds),
    );
    reporting.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let advice_enabled = relay.advice.mode != advice::Mode::Off;
    let mut shutdown = Box::pin(shutdown_signal());
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        if resource_budget.effective_connections == 0
            || active.active() >= resource_budget.effective_connections
        {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = reporting.tick(), if advice_enabled => {
                    monitor.report(&relay.name, configured_timeout);
                    continue;
                }
                _ = resource_refresh.tick() => {
                    resource_budget = refresh_resource_budget(&relay, active.active(), resource_budget, &mut cpu_controller);
                    continue;
                }
            }
        }
        let (client, peer) = tokio::select! {
            _ = &mut shutdown => break,
            _ = reporting.tick(), if advice_enabled => {
                monitor.report(&relay.name, configured_timeout);
                continue;
            }
            _ = resource_refresh.tick() => {
                resource_budget = refresh_resource_budget(&relay, active.active(), resource_budget, &mut cpu_controller);
                continue;
            }
            accepted = listener.accept() => accepted.context("принять клиентское соединение")?,
        };
        let peer_ip = peer.ip();
        if !relay.allow.is_empty() && !relay.allow.iter().any(|network| network.contains(&peer_ip))
        {
            warn!(relay = %relay.name, peer = %peer, "клиент отклонён правилом ACL");
            drop(client);
            continue;
        }
        if active.active() >= resource_budget.effective_connections {
            warn!(relay = %relay.name, peer = %peer, "клиент отклонён: достигнут текущий ресурсный лимит");
            drop(client);
            continue;
        }
        active.on_accept();
        let active_guard = ActiveConnection(Arc::clone(&active));
        let profile = relay.clone();
        let tls_runtime = tls_runtime.clone();
        let monitor = monitor.clone();
        let stats = Arc::clone(&active);
        connections.spawn(async move {
            let _active_guard = active_guard;
            let result =
                handle_connection(profile, client, peer, monitor.clone(), tls_runtime, stats).await;
            monitor.session(result.is_ok());
            if let Err(error) = result {
                warn!(peer = %peer, error = %error, "соединение relay завершилось с ошибкой");
            }
        });
    }
    // Сначала убить группы процессов, затем отменить задачи: иначе
    // освобождение сессий успеет убрать группы из реестра.
    session::stop_all_groups().await;
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    info!(relay = %relay.name, "приёмник relay остановлен");
    Ok(())
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let ctrl_c = tokio::signal::ctrl_c();
    let mut terminate = signal(SignalKind::terminate()).expect("установить обработчик SIGTERM");
    tokio::select! {
        _ = ctrl_c => info!("получен Ctrl-C; завершение работы"),
        _ = terminate.recv() => info!("получен SIGTERM; завершение работы"),
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("получен Ctrl-C; завершение работы");
}

async fn handle_connection(
    relay: RelayConfig,
    client: TcpStream,
    peer: std::net::SocketAddr,
    monitor: Arc<advice::Monitor>,
    tls_runtime: Arc<transport::Runtime>,
    stats: Arc<stats::Stats>,
) -> Result<()> {
    endpoint::tcp::configure_keepalive(&client, &relay.client_keepalive)?;
    info!(relay = %relay.name, peer = %peer, "клиент подключён");
    // TLS и mTLS завершаются до запуска процесса и подключения к upstream.
    let client = match tls_runtime.accept(client).await {
        Ok(client) => client,
        Err(error) => {
            stats.on_result(false, Some(&format!("TLS: {error}")));
            return Err(error);
        }
    };
    let session = match endpoint::open(&relay, &monitor, &tls_runtime).await {
        Ok(session) => {
            stats.on_result(true, None);
            session
        }
        Err(error) => {
            stats.on_result(false, Some(&format!("назначение: {error}")));
            return Err(error);
        }
    };
    session.run(client, &relay, peer).await?;
    info!(relay = %relay.name, peer = %peer, "соединение relay закрыто");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use tokio::net::TcpListener;

    #[test]
    fn validates_profile_and_acl() {
        let raw = r#"
            [[relay]]
            name = "bnk2450034"
            listen = "10.34.0.1:8034"
            upstream = "172.22.22.34:8000"
            allow = ["10.19.63.0/24"]
            max_connections = 1
            backlog = 1
        "#;
        let config: Config = toml::from_str(raw).unwrap();
        config.relay[0].validate().unwrap();
        let network: IpNet = "10.19.63.0/24".parse().unwrap();
        let allowed: IpAddr = "10.19.63.10".parse().unwrap();
        let denied: IpAddr = "10.19.64.10".parse().unwrap();
        assert!(network.contains(&allowed));
        assert!(!network.contains(&denied));
    }

    #[test]
    fn retry_window_validation_allows_zero_and_caps_at_one_day() {
        let mut config: Config = toml::from_str(
            r#"[[relay]]
name = "validation"
listen = "127.0.0.1:12345"
upstream = "127.0.0.1:12346""#,
        )
        .unwrap();
        config.relay[0].upstream_retry_window_seconds = 0;
        assert!(config.relay[0].validate().is_ok());
        config.relay[0].upstream_retry_window_seconds = 86_400;
        assert!(config.relay[0].validate().is_ok());
        config.relay[0].upstream_retry_window_seconds = 86_401;
        assert!(config.relay[0].validate().is_err());
    }

    #[test]
    fn retry_window_can_be_unbounded_and_never_sleeps_past_deadline() {
        assert_eq!(
            endpoint::tcp::retry_time_remaining(0, Duration::from_secs(999)),
            None
        );
        assert_eq!(
            endpoint::tcp::retry_time_remaining(30, Duration::from_secs(12)),
            Some(Duration::from_secs(18))
        );
        assert_eq!(
            endpoint::tcp::retry_time_remaining(30, Duration::from_secs(31)),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn rejects_zero_connection_limit() {
        let raw = r#"
            [[relay]]
            name = "bad"
            listen = "10.34.0.1:8034"
            upstream = "172.22.22.34:8000"
            max_connections = 0
        "#;
        let config: Config = toml::from_str(raw).unwrap();
        assert!(config.relay[0].validate().is_err());
    }

    #[tokio::test]
    async fn client_eof_closes_upstream_after_configured_grace() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let client_app = TcpStream::connect(client_addr).await.unwrap();
        let (client_relay, _) = client_listener.accept().await.unwrap();

        let raw = format!(
            r#"
                [[relay]]
                name = "eof-test"
                listen = "127.0.0.1:0"
                upstream = "{upstream_addr}"
                eof_grace_seconds = 1
                client_keepalive = {{ enabled = false }}
                upstream_keepalive = {{ enabled = false }}
            "#
        );
        let relay = toml::from_str::<Config>(&raw).unwrap().relay.remove(0);
        let tls_runtime = Arc::new(transport::Runtime::build(None, None).unwrap());
        let task = tokio::spawn(handle_connection(
            relay,
            client_relay,
            "127.0.0.1:12345".parse().unwrap(),
            Arc::new(advice::Monitor::new(advice::Config::default())),
            tls_runtime,
            Arc::new(stats::Stats::new("eof-test", "127.0.0.1:0", "upstream", 1)),
        ));
        let (mut upstream_peer, _) = timeout(Duration::from_secs(2), upstream_listener.accept())
            .await
            .expect("relay did not connect to upstream")
            .unwrap();

        // The client sends FIN. The relay half-closes upstream immediately,
        // then should release the still-open upstream read half after grace.
        drop(client_app);
        let mut byte = [0_u8; 1];
        timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut upstream_peer, &mut byte),
        )
        .await
        .expect("upstream did not receive client EOF")
        .unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .expect("relay remained alive beyond EOF grace")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn endpoint_is_inferred_and_conflicts_are_rejected() {
        let tcp: Config = toml::from_str(
            r#"[[relay]]
name = "tcp"
listen = "127.0.0.1:1"
upstream = "127.0.0.1:2""#,
        )
        .unwrap();
        assert_eq!(tcp.relay[0].kind().unwrap(), endpoint::Kind::Tcp);

        let exec: Config = toml::from_str(
            r#"[[relay]]
name = "exec"
listen = "127.0.0.1:1"
[relay.process]
command = "/bin/cat""#,
        )
        .unwrap();
        assert_eq!(exec.relay[0].kind().unwrap(), endpoint::Kind::Exec);

        for raw in [
            r#"[[relay]]
name = "both"
listen = "127.0.0.1:1"
upstream = "127.0.0.1:2"
[relay.process]
command = "/bin/cat""#,
            r#"[[relay]]
name = "neither"
listen = "127.0.0.1:1""#,
            r#"[[relay]]
name = "tcp-process"
listen = "127.0.0.1:1"
endpoint = "tcp"
[relay.process]
command = "/bin/cat""#,
            r#"[[relay]]
name = "exec-upstream"
listen = "127.0.0.1:1"
endpoint = "exec"
upstream = "127.0.0.1:2""#,
            r#"[[relay]]
name = "pty-no-process"
listen = "127.0.0.1:1"
endpoint = "pty""#,
        ] {
            let config: Config = toml::from_str(raw).unwrap();
            assert!(config.relay[0].kind().is_err(), "{raw}");
        }
    }

    #[test]
    fn process_contract_rejects_relative_command_and_exec_terminal() {
        let relative: Config = toml::from_str(
            r#"[[relay]]
name = "relative"
listen = "127.0.0.1:1"
[relay.process]
command = "cat""#,
        )
        .unwrap();
        assert!(
            relative.relay[0]
                .process
                .as_ref()
                .unwrap()
                .validate(endpoint::Kind::Exec)
                .is_err()
        );

        let terminal: Config = toml::from_str(
            r#"[[relay]]
name = "terminal"
listen = "127.0.0.1:1"
[relay.process]
command = "/bin/cat"
[relay.process.terminal]
rows = 40"#,
        )
        .unwrap();
        let process = terminal.relay[0].process.as_ref().unwrap();
        assert!(process.validate(endpoint::Kind::Exec).is_err());
        assert!(process.validate(endpoint::Kind::Pty).is_ok());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn exec_requires_client_certificate() {
        let without_ca: Config = toml::from_str(
            r#"[[relay]]
name = "console"
listen = "127.0.0.1:1"
[relay.inbound_tls]
certificate = "server.pem"
private_key = "server.key"
[relay.process]
command = "/bin/cat""#,
        )
        .unwrap();
        assert!(without_ca.relay[0].validate().is_err());

        let with_ca: Config = toml::from_str(
            r#"[[relay]]
name = "console"
listen = "127.0.0.1:1"
[relay.inbound_tls]
certificate = "server.pem"
private_key = "server.key"
client_ca = "ca.pem"
[relay.process]
command = "/bin/cat""#,
        )
        .unwrap();
        assert!(with_ca.relay[0].validate().is_ok());
    }
}
