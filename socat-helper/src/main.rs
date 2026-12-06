mod firewall;
mod nft_source;

use anyhow::{Context, Result, bail};
use clap::Parser;
use firewall_protocol::{FirewallCommand, MAX_WIRE_BYTES, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use tokio::time::{Duration, timeout};

#[derive(Parser, Debug)]
#[command(about = "Узкий помощник systemd для веб-панели socat-rust")]
struct Args {
    /// Управляющий Unix-сокет.
    #[arg(long, default_value = "/run/socat-helper/control.sock")]
    socket: PathBuf,
    /// Конфигурация профилей (только для проверки имён).
    #[arg(long, default_value = "/etc/socat-rust/relays.toml")]
    config: PathBuf,
    /// Журнал действий.
    #[arg(long, default_value = "/var/lib/web-socat/history.jsonl")]
    history: PathBuf,
    /// Префикс имён юнитов.
    #[arg(long, default_value = "socat-rust-")]
    unit_prefix: String,
    /// Таймаут одной операции systemctl, мс.
    #[arg(long, default_value_t = 30_000)]
    timeout_ms: u64,
    /// Бинарь socat-rust для предварительной проверки.
    #[arg(long, default_value = "/usr/local/sbin/socat-rust")]
    socat: PathBuf,
    /// Каталог резервных копий конфигурации.
    #[arg(long, default_value = "/var/lib/web-socat/backups")]
    backups: PathBuf,
    /// Каталог версионированной политики firewall.
    #[arg(long, default_value = "/var/lib/socat-helper/firewall")]
    firewall_state: PathBuf,
    /// Проверенный абсолютный путь к nft.
    #[arg(long, default_value = "/usr/sbin/nft")]
    nft: PathBuf,
    /// Постоянный источник правил рабочей таблицы SNB.
    #[arg(long, default_value = "/etc/nftables/snb.nft")]
    nft_source: PathBuf,
    /// Состояние подтверждения источника правил.
    #[arg(long, default_value = "/var/lib/socat-helper/nft-source")]
    nft_source_state: PathBuf,
    /// Юнит, который загружает /etc/nftables/snb.nft.
    #[arg(long, default_value = "snb-nft.service")]
    nft_source_apply_unit: String,
    /// Таймер временных изменений исходника.
    #[arg(long, default_value = "socat-nft-source-rollback.timer")]
    nft_source_timer: String,
    /// Юнит таймера автоматического отката.
    #[arg(long, default_value = "socat-firewall-rollback.timer")]
    firewall_timer: String,
    /// Период подтверждения firewall, секунд.
    #[arg(long, default_value_t = 120)]
    firewall_confirm_seconds: i64,
    /// Приоритет фильтра snb после известного KESL filter hook.
    #[arg(long, default_value_t = 20)]
    firewall_priority: i32,
    /// Разрешить hook FORWARD на подтверждённом IP-маршрутизаторе.
    #[arg(long)]
    firewall_forward_enabled: bool,
    /// Разрешить IPv6 FORWARD только при включённой маршрутизации IPv6.
    #[arg(long)]
    firewall_forward_ipv6_enabled: bool,
    /// Напечатать версию протокола и завершиться.
    #[arg(long)]
    protocol_version: bool,
    /// Служебная операция таймера или восстановления.
    #[arg(long, value_enum)]
    firewall_cli: Option<FirewallCli>,
    /// Разрешить восстановление firewall при запуске службы.
    #[arg(long)]
    firewall_recover_on_start: bool,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum FirewallCli {
    Recover,
    Expire,
    NftSourceExpire,
}

#[derive(Debug, Deserialize)]
struct Request {
    action: String,
    #[serde(default)]
    relay: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    revision: String,
    #[serde(default)]
    settings: Option<Settings>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    lines: Option<usize>,
    #[serde(default)]
    protocol: u16,
    #[serde(default)]
    firewall: Option<FirewallCommand>,
}

#[derive(Debug, Clone, Deserialize)]
struct Settings {
    listen: String,
    upstream: String,
    #[serde(default)]
    allow: Vec<String>,
    max_connections: usize,
    backlog: u32,
    eof_grace_seconds: u64,
    connect_timeout_seconds: u64,
    #[serde(default)]
    verbose_payload_logging: bool,
    #[serde(default)]
    inbound_tls: Option<InboundTls>,
    #[serde(default)]
    outbound_tls: Option<OutboundTls>,
}

#[derive(Debug, Clone, Deserialize)]
struct InboundTls {
    certificate: String,
    private_key: String,
    #[serde(default)]
    client_ca: Option<String>,
    #[serde(default = "default_handshake")]
    handshake_timeout_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct OutboundTls {
    ca_file: String,
    server_name: String,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default = "default_handshake")]
    handshake_timeout_seconds: u64,
}

fn default_handshake() -> u64 {
    10
}

fn check_file(value: &str, field: &str) -> Result<()> {
    let path = std::path::Path::new(value.trim());
    if !path.is_absolute() {
        bail!("{field}: нужен абсолютный путь");
    }
    if !path.is_file() {
        bail!("{field}: файл не найден: {}", path.display());
    }
    Ok(())
}

impl Settings {
    fn validate(&self) -> Result<()> {
        let listen: std::net::SocketAddr = self
            .listen
            .trim()
            .parse()
            .with_context(|| format!("адрес прослушивания: {}", self.listen))?;
        if !listen.ip().is_ipv4() {
            bail!("адрес прослушивания должен быть IPv4");
        }
        let upstream: std::net::SocketAddr = self
            .upstream
            .trim()
            .parse()
            .with_context(|| format!("адрес назначения: {}", self.upstream))?;
        if !upstream.ip().is_ipv4() {
            bail!("адрес назначения должен быть IPv4");
        }
        for net in &self.allow {
            net.trim()
                .parse::<ipnet::IpNet>()
                .with_context(|| format!("сеть allow: {net}"))?;
        }
        if !(1..=100_000).contains(&self.max_connections) {
            bail!("max_connections вне диапазона 1..100000");
        }
        if !(1..=65_535).contains(&self.backlog) {
            bail!("backlog вне диапазона 1..65535");
        }
        if self.eof_grace_seconds > 3600 {
            bail!("eof_grace_seconds больше 3600");
        }
        if self.connect_timeout_seconds > 3600 {
            bail!("connect_timeout_seconds больше 3600");
        }
        if let Some(tls) = &self.inbound_tls {
            check_file(&tls.certificate, "сертификат входящего TLS")?;
            check_file(&tls.private_key, "ключ входящего TLS")?;
            if let Some(ca) = &tls.client_ca {
                check_file(ca, "CA клиентских сертификатов")?;
            }
            if !(1..=3600).contains(&tls.handshake_timeout_seconds) {
                bail!("handshake_timeout_seconds входящего TLS вне диапазона 1..3600");
            }
        }
        if let Some(tls) = &self.outbound_tls {
            check_file(&tls.ca_file, "CA исходящего TLS")?;
            if tls.server_name.trim().is_empty() {
                bail!("server_name исходящего TLS пуст");
            }
            match (&tls.certificate, &tls.private_key) {
                (Some(cert), Some(key)) => {
                    check_file(cert, "клиентский сертификат")?;
                    check_file(key, "ключ клиентского сертификата")?;
                }
                (None, None) => {}
                _ => bail!("клиентский сертификат и ключ задаются вместе"),
            }
            if !(1..=3600).contains(&tls.handshake_timeout_seconds) {
                bail!("handshake_timeout_seconds исходящего TLS вне диапазона 1..3600");
            }
        }
        if (self.inbound_tls.is_some() || self.outbound_tls.is_some())
            && self.verbose_payload_logging
        {
            bail!("для TLS подробный журнал трафика недоступен");
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    message: String,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    firewall: Option<firewall_protocol::FirewallResult>,
}

#[derive(Debug, Serialize)]
struct HistoryEntry<'a> {
    time: String,
    user: &'a str,
    relay: &'a str,
    action: &'a str,
    ok: bool,
    message: &'a str,
}

#[derive(Deserialize)]
struct ConfigFile {
    #[serde(default)]
    relay: Vec<RelayName>,
}

#[derive(Deserialize)]
struct RelayName {
    name: String,
    #[serde(default)]
    log_file: Option<String>,
}

struct Helper {
    args: Args,
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    history: Mutex<()>,
    firewall: firewall::FirewallManager,
}

impl Helper {
    fn new(args: Args) -> Result<Self> {
        let firewall = firewall::FirewallManager::new(firewall::FirewallConfig {
            state_dir: args.firewall_state.clone(),
            nft: args.nft.clone(),
            nft_source: nft_source::NftSourceConfig {
                path: args.nft_source.clone(),
                state_dir: args.nft_source_state.clone(),
                apply_unit: args.nft_source_apply_unit.clone(),
                timer_unit: args.nft_source_timer.clone(),
                external_timer_unit: "snb-nft-rollback.timer".into(),
                external_service_unit: "snb-nft-rollback.service".into(),
                confirmed_file: PathBuf::from(
                    "/var/backups/snb-nft-migration-20261205/snb.nft.known-good.txt",
                ),
                nft: args.nft.clone(),
                confirm_seconds: 300,
            },
            timer_unit: args.firewall_timer.clone(),
            confirm_seconds: args.firewall_confirm_seconds,
            priority: args.firewall_priority,
            forward_enabled: args.firewall_forward_enabled,
            forward_ipv6_enabled: args.firewall_forward_ipv6_enabled,
        })?;
        Ok(Self {
            args,
            locks: Mutex::new(HashMap::new()),
            history: Mutex::new(()),
            firewall,
        })
    }

    fn relays(&self) -> Result<Vec<RelayName>> {
        let text = std::fs::read_to_string(&self.args.config)
            .with_context(|| format!("прочитать {}", self.args.config.display()))?;
        let config: ConfigFile = toml::from_str(&text)
            .with_context(|| format!("разобрать {}", self.args.config.display()))?;
        Ok(config.relay)
    }

    fn known_relays(&self) -> Result<Vec<String>> {
        Ok(self.relays()?.into_iter().map(|relay| relay.name).collect())
    }

    async fn relay_lock(&self, relay: &str) -> Arc<Mutex<()>> {
        let mut locks = self.locks.lock().await;
        locks.entry(relay.to_owned()).or_default().clone()
    }

    async fn handle(&self, request: Request) -> Response {
        if request.protocol != 0 {
            let response = if request.protocol != PROTOCOL_VERSION {
                firewall_protocol::FirewallResult {
                    ok: false,
                    message: format!(
                        "несовместимый протокол панели {}; helper ожидает {}",
                        request.protocol, PROTOCOL_VERSION
                    ),
                    status: self.firewall.status_public().await,
                }
            } else if request.action != "firewall" {
                firewall_protocol::FirewallResult {
                    ok: false,
                    message: format!("неизвестное действие протокола: {}", request.action),
                    status: self.firewall.status_public().await,
                }
            } else if request.user.trim().is_empty() {
                firewall_protocol::FirewallResult {
                    ok: false,
                    message: "автор операции не указан".into(),
                    status: self.firewall.status_public().await,
                }
            } else if let Some(command) = request.firewall {
                self.firewall
                    .handle(command, request.user.trim(), firewall::PeerIdentity::Panel)
                    .await
            } else {
                firewall_protocol::FirewallResult {
                    ok: false,
                    message: "нет команды firewall".into(),
                    status: self.firewall.status_public().await,
                }
            };
            return Response {
                ok: response.ok,
                message: response.message.clone(),
                state: String::new(),
                firewall: Some(response),
            };
        }
        let action = request.action.as_str();
        if !matches!(
            action,
            "start" | "stop" | "restart" | "save" | "port" | "log"
        ) {
            return Response {
                ok: false,
                message: format!("неизвестное действие: {action}"),
                state: String::new(),
                firewall: None,
            };
        }
        match self.known_relays() {
            Ok(names) if names.iter().any(|name| name == &request.relay) => {}
            Ok(_) => {
                return Response {
                    ok: false,
                    message: format!("неизвестный профиль: {}", request.relay),
                    state: String::new(),
                    firewall: None,
                };
            }
            Err(error) => {
                return Response {
                    ok: false,
                    message: format!("{error:#}"),
                    state: String::new(),
                    firewall: None,
                };
            }
        }

        if action == "log" {
            return self.log(&request).await;
        }

        let lock = self.relay_lock(&request.relay).await;
        let Ok(_guard) = lock.try_lock() else {
            return Response {
                ok: false,
                message: "операция с профилем уже выполняется".into(),
                state: self.state(&request.relay).await,
                firewall: None,
            };
        };

        if action == "save" {
            return self.save(&request).await;
        }
        if action == "port" {
            return self.port(&request).await;
        }
        let unit = format!("{}{}.service", self.args.unit_prefix, request.relay);
        let (ok, message) = match self.systemctl(action, &unit).await {
            Ok(()) => (true, format!("{action}: выполнено")),
            Err(error) => (false, format!("{error:#}")),
        };
        let state = self.state(&request.relay).await;
        self.record(&request, ok, &message).await;
        Response {
            ok,
            message,
            state,
            firewall: None,
        }
    }

    async fn save(&self, request: &Request) -> Response {
        let Some(settings) = &request.settings else {
            return Response {
                ok: false,
                message: "нет настроек".into(),
                state: String::new(),
                firewall: None,
            };
        };
        if let Err(error) = settings.validate() {
            return Response {
                ok: false,
                message: format!("{error:#}"),
                state: self.state(&request.relay).await,
                firewall: None,
            };
        }
        let text = match tokio::fs::read_to_string(&self.args.config).await {
            Ok(text) => text,
            Err(error) => {
                return Response {
                    ok: false,
                    message: format!("прочитать конфигурацию: {error}"),
                    state: String::new(),
                    firewall: None,
                };
            }
        };
        if request.revision != sha256_hex(text.as_bytes()) {
            return Response {
                ok: false,
                message: "конфигурация изменилась, обновите форму".into(),
                state: self.state(&request.relay).await,
                firewall: None,
            };
        }
        let backup = match self.backup(&request.relay).await {
            Ok(path) => path,
            Err(error) => {
                return Response {
                    ok: false,
                    message: format!("резервная копия: {error:#}"),
                    state: String::new(),
                    firewall: None,
                };
            }
        };
        let edited = match apply_settings(&text, &request.relay, settings) {
            Ok(edited) => edited,
            Err(error) => {
                return Response {
                    ok: false,
                    message: format!("{error:#}"),
                    state: String::new(),
                    firewall: None,
                };
            }
        };
        self.commit(request, backup, edited).await
    }

    async fn log(&self, request: &Request) -> Response {
        let path = match self.relays() {
            Ok(relays) => relays
                .into_iter()
                .find(|relay| relay.name == request.relay)
                .and_then(|relay| relay.log_file),
            Err(error) => {
                return Response {
                    ok: false,
                    message: format!("{error:#}"),
                    state: String::new(),
                    firewall: None,
                };
            }
        };
        let Some(path) = path else {
            return Response {
                ok: false,
                message: "у профиля нет файла журнала".into(),
                state: String::new(),
                firewall: None,
            };
        };
        let lines = request.lines.unwrap_or(200).clamp(1, 2000);
        match tail(Path::new(&path), lines).await {
            Ok(text) => Response {
                ok: true,
                message: format!("{path}\n{text}"),
                state: String::new(),
                firewall: None,
            },
            Err(error) => Response {
                ok: false,
                message: format!("{error:#}"),
                state: String::new(),
                firewall: None,
            },
        }
    }

    async fn port(&self, request: &Request) -> Response {
        let Some(port) = request.port else {
            return Response {
                ok: false,
                message: "нет порта".into(),
                state: String::new(),
                firewall: None,
            };
        };
        if port == 0 {
            return Response {
                ok: false,
                message: "порт должен быть 1..65535".into(),
                state: String::new(),
                firewall: None,
            };
        }
        let text = match tokio::fs::read_to_string(&self.args.config).await {
            Ok(text) => text,
            Err(error) => {
                return Response {
                    ok: false,
                    message: format!("прочитать конфигурацию: {error}"),
                    state: String::new(),
                    firewall: None,
                };
            }
        };
        if request.revision != sha256_hex(text.as_bytes()) {
            return Response {
                ok: false,
                message: "конфигурация изменилась, обновите страницу".into(),
                state: self.state(&request.relay).await,
                firewall: None,
            };
        }
        let edited = match set_port(&text, &request.relay, port) {
            Ok(edited) => edited,
            Err(error) => {
                return Response {
                    ok: false,
                    message: format!("{error:#}"),
                    state: self.state(&request.relay).await,
                    firewall: None,
                };
            }
        };
        let backup = match self.backup(&request.relay).await {
            Ok(path) => path,
            Err(error) => {
                return Response {
                    ok: false,
                    message: format!("резервная копия: {error:#}"),
                    state: String::new(),
                    firewall: None,
                };
            }
        };
        self.commit(request, backup, edited).await
    }

    async fn commit(&self, request: &Request, backup: PathBuf, edited: String) -> Response {
        if let Err(error) = self.write_config(&edited).await {
            return Response {
                ok: false,
                message: format!("запись конфигурации: {error:#}"),
                state: String::new(),
                firewall: None,
            };
        }
        if let Err(error) = self.config_check().await {
            let _ = self.restore(&backup).await;
            let message = format!("проверка не прошла, настройки возвращены: {error:#}");
            self.record(request, false, &message).await;
            return Response {
                ok: false,
                message,
                state: self.state(&request.relay).await,
                firewall: None,
            };
        }
        let unit = format!("{}{}.service", self.args.unit_prefix, request.relay);
        let was_active = self.state(&request.relay).await == "active";
        if was_active {
            let _ = self.systemctl("reset-failed", &unit).await;
            let restarted = self.systemctl("restart", &unit).await;
            let failure = match restarted {
                Err(error) => Some(format!("{error:#}")),
                Ok(()) if !self.stays_active(&request.relay).await => {
                    Some("процесс не остался активным".to_owned())
                }
                Ok(()) => None,
            };
            if let Some(failure) = failure {
                let _ = self.restore(&backup).await;
                let _ = self.systemctl("reset-failed", &unit).await;
                let _ = self.systemctl("restart", &unit).await;
                let recovered = self.stays_active(&request.relay).await;
                let tail = self.journal(&unit).await;
                let message = format!(
                    "запуск не удался, настройки возвращены{}: {failure}; журнал: {tail}",
                    if recovered {
                        ""
                    } else {
                        ", профиль не поднялся"
                    }
                );
                self.record(request, false, &message).await;
                return Response {
                    ok: false,
                    message,
                    state: self.state(&request.relay).await,
                    firewall: None,
                };
            }
        }
        let message = format!(
            "сохранено, резервная копия {}",
            backup
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        );
        self.record(request, true, &message).await;
        Response {
            ok: true,
            message,
            state: self.state(&request.relay).await,
            firewall: None,
        }
    }

    async fn backup(&self, relay: &str) -> Result<PathBuf> {
        tokio::fs::create_dir_all(&self.args.backups)
            .await
            .with_context(|| format!("создать {}", self.args.backups.display()))?;
        let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
        let path = self
            .args
            .backups
            .join(format!("relays-{stamp}-{relay}.toml"));
        tokio::fs::copy(&self.args.config, &path)
            .await
            .with_context(|| format!("скопировать в {}", path.display()))?;
        self.prune_backups().await;
        Ok(path)
    }

    async fn prune_backups(&self) {
        let Ok(mut dir) = tokio::fs::read_dir(&self.args.backups).await else {
            return;
        };
        let mut names = Vec::new();
        while let Ok(Some(entry)) = dir.next_entry().await {
            if let Ok(name) = entry.file_name().into_string()
                && name.starts_with("relays-")
                && name.ends_with(".toml")
            {
                names.push(name);
            }
        }
        names.sort();
        let excess = names.len().saturating_sub(50);
        for name in names.into_iter().take(excess) {
            let _ = tokio::fs::remove_file(self.args.backups.join(name)).await;
        }
    }

    async fn restore(&self, backup: &Path) -> Result<()> {
        tokio::fs::copy(backup, &self.args.config)
            .await
            .with_context(|| format!("восстановить из {}", backup.display()))?;
        Ok(())
    }

    async fn write_config(&self, text: &str) -> Result<()> {
        let temp = self
            .args
            .config
            .with_extension(format!("tmp-{}", std::process::id()));
        tokio::fs::write(&temp, text)
            .await
            .with_context(|| format!("записать {}", temp.display()))?;
        if let Ok(meta) = tokio::fs::metadata(&self.args.config).await {
            let _ = tokio::fs::set_permissions(&temp, meta.permissions()).await;
        }
        tokio::fs::rename(&temp, &self.args.config)
            .await
            .with_context(|| format!("заменить {}", self.args.config.display()))?;
        Ok(())
    }

    async fn config_check(&self) -> Result<()> {
        let output = timeout(
            Duration::from_millis(self.args.timeout_ms),
            tokio::process::Command::new(&self.args.socat)
                .arg("--config")
                .arg(&self.args.config)
                .arg("config-check")
                .output(),
        )
        .await
        .context("проверка конфигурации не ответила вовремя")?
        .context("запустить проверку конфигурации")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let text = format!("{}{}", stdout.trim(), stderr.trim());
            bail!(
                "{}",
                if text.is_empty() {
                    "проверка завершилась с ошибкой".to_owned()
                } else {
                    text
                }
            );
        }
        Ok(())
    }

    async fn stays_active(&self, relay: &str) -> bool {
        let mut healthy = 0;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if self.unit_result(relay).await != "success" {
                return false;
            }
            match self.state(relay).await.as_str() {
                "active" => {
                    healthy += 1;
                    if healthy >= 24 {
                        return true;
                    }
                }
                "activating" => healthy = 0,
                _ => return false,
            }
        }
        false
    }

    async fn unit_result(&self, relay: &str) -> String {
        let unit = format!("{}{}.service", self.args.unit_prefix, relay);
        let result = timeout(
            Duration::from_millis(self.args.timeout_ms),
            tokio::process::Command::new("systemctl")
                .args(["show", "-p", "Result", "--value", &unit])
                .output(),
        )
        .await;
        match result {
            Ok(Ok(output)) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            _ => "unknown".into(),
        }
    }

    async fn journal(&self, unit: &str) -> String {
        let result = timeout(
            Duration::from_millis(self.args.timeout_ms),
            tokio::process::Command::new("journalctl")
                .args(["-u", unit, "-n", "15", "--no-pager", "-o", "cat"])
                .output(),
        )
        .await;
        match result {
            Ok(Ok(output)) => {
                let text = String::from_utf8_lossy(&output.stdout);
                let text = text.trim();
                text.chars().take(1200).collect()
            }
            _ => "журнал недоступен".into(),
        }
    }

    async fn systemctl(&self, action: &str, unit: &str) -> Result<()> {
        let output = timeout(
            Duration::from_millis(self.args.timeout_ms),
            tokio::process::Command::new("systemctl")
                .arg(action)
                .arg(unit)
                .output(),
        )
        .await
        .context("systemctl не ответил вовремя")?
        .context("запустить systemctl")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = stderr.trim();
            bail!(
                "systemctl {action} завершился с кодом {}: {}",
                output.status.code().unwrap_or(-1),
                if stderr.is_empty() {
                    "без сообщения"
                } else {
                    stderr
                }
            );
        }
        Ok(())
    }

    async fn state(&self, relay: &str) -> String {
        let unit = format!("{}{}.service", self.args.unit_prefix, relay);
        let result = timeout(
            Duration::from_millis(self.args.timeout_ms),
            tokio::process::Command::new("systemctl")
                .arg("is-active")
                .arg(unit)
                .output(),
        )
        .await;
        match result {
            Ok(Ok(output)) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            _ => "unknown".into(),
        }
    }

    async fn record(&self, request: &Request, ok: bool, message: &str) {
        let entry = HistoryEntry {
            time: chrono::Utc::now().to_rfc3339(),
            user: &request.user,
            relay: &request.relay,
            action: &request.action,
            ok,
            message,
        };
        let Ok(line) = serde_json::to_string(&entry) else {
            return;
        };
        let _guard = self.history.lock().await;
        if let Some(parent) = self.args.history.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        if let Ok(mut file) = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.args.history)
            .await
        {
            let _ = file.write_all(format!("{line}\n").as_bytes()).await;
            let _ = file.flush().await;
        }
    }
}

async fn serve_connection(helper: Arc<Helper>, stream: UnixStream) {
    let peer = match stream.peer_cred() {
        Ok(cred) => cred,
        Err(error) => {
            eprintln!("peer credentials: {error}");
            return;
        }
    };
    let expected_uid = match panel_uid() {
        Ok(uid) => uid,
        Err(error) => {
            eprintln!("uid панели: {error:#}");
            return;
        }
    };
    if peer.uid() != expected_uid {
        let response = Response {
            ok: false,
            message: format!("доступ запрещён для UID {}", peer.uid()),
            state: String::new(),
            firewall: None,
        };
        let (_, mut write) = stream.into_split();
        let mut body = serde_json::to_vec(&response).unwrap_or_default();
        body.push(b'\n');
        let _ = write.write_all(&body).await;
        let _ = write.flush().await;
        return;
    }
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read).take((MAX_WIRE_BYTES + 1) as u64);
    let mut line = String::new();
    let response = match timeout(Duration::from_secs(5), reader.read_line(&mut line)).await {
        Ok(Ok(0)) | Err(_) => Response {
            ok: false,
            message: "пустой запрос".into(),
            state: String::new(),
            firewall: None,
        },
        Ok(Ok(_)) if line.len() > MAX_WIRE_BYTES => Response {
            ok: false,
            message: format!("запрос больше {} KiB", MAX_WIRE_BYTES / 1024),
            state: String::new(),
            firewall: None,
        },
        Ok(Ok(_)) => match serde_json::from_str::<Request>(line.trim()) {
            Ok(request) => helper.handle(request).await,
            Err(error) => Response {
                ok: false,
                message: format!("некорректный запрос: {error}"),
                state: String::new(),
                firewall: None,
            },
        },
        Ok(Err(error)) => Response {
            ok: false,
            message: format!("чтение запроса: {error}"),
            state: String::new(),
            firewall: None,
        },
    };
    let mut body = serde_json::to_vec(&response).unwrap_or_default();
    if body.len() > MAX_WIRE_BYTES {
        body = serde_json::to_vec(&Response {
            ok: false,
            message: format!("ответ helper больше {} KiB", MAX_WIRE_BYTES / 1024),
            state: String::new(),
            firewall: None,
        })
        .unwrap_or_default();
    }
    body.push(b'\n');
    let _ = write.write_all(&body).await;
    let _ = write.flush().await;
}

fn panel_uid() -> Result<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd").context("прочитать /etc/passwd")?;
    passwd
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            (fields.len() > 2 && fields[0] == "web-socat").then(|| fields[2].parse::<u32>().ok())
        })
        .flatten()
        .context("пользователь web-socat не найден")
}

async fn tail(path: &Path, lines: usize) -> Result<String> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("открыть {}", path.display()))?;
    let len = file
        .metadata()
        .await
        .with_context(|| format!("размер {}", path.display()))?
        .len();
    let window = (lines as u64 * 512).clamp(4096, 262_144).min(len);
    file.seek(std::io::SeekFrom::Start(len - window))
        .await
        .with_context(|| format!("позиция в {}", path.display()))?;
    let mut buffer = Vec::with_capacity(window as usize);
    file.read_to_end(&mut buffer)
        .await
        .with_context(|| format!("прочитать {}", path.display()))?;
    let text = String::from_utf8_lossy(&buffer);
    let mut selected: Vec<&str> = text.lines().collect();
    if window < len && selected.len() > 1 {
        selected.remove(0);
    }
    if selected.len() > lines {
        selected.drain(..selected.len() - lines);
    }
    Ok(selected.join("\n"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn set_port(text: &str, relay: &str, port: u16) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().context("разобрать конфигурацию")?;
    let relays = doc["relay"]
        .as_array_of_tables_mut()
        .context("в конфигурации нет массива relay")?;
    let mut listen = None;
    for table in relays.iter() {
        let name = table.get("name").and_then(|name| name.as_str());
        let current = table.get("listen").and_then(|listen| listen.as_str());
        if name != Some(relay) {
            if let Some(current) = current
                && current.rsplit(':').next() == Some(port.to_string().as_str())
            {
                bail!("порт {port} уже занят профилем {}", name.unwrap_or("?"));
            }
        } else {
            listen = current.map(str::to_owned);
        }
    }
    let listen = listen.with_context(|| format!("у профиля {relay} нет адреса прослушивания"))?;
    let (host, _) = listen
        .rsplit_once(':')
        .with_context(|| format!("не разобрать адрес {listen}"))?;
    if host.trim().is_empty() {
        bail!("пустой адрес прослушивания");
    }
    let table = relays
        .iter_mut()
        .find(|table| table.get("name").and_then(|name| name.as_str()) == Some(relay))
        .with_context(|| format!("профиль не найден: {relay}"))?;
    table["listen"] = toml_edit::value(format!("{host}:{port}"));
    Ok(doc.to_string())
}

fn apply_settings(text: &str, relay: &str, settings: &Settings) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().context("разобрать конфигурацию")?;
    let relays = doc["relay"]
        .as_array_of_tables_mut()
        .context("в конфигурации нет массива relay")?;
    let table = relays
        .iter_mut()
        .find(|table| table.get("name").and_then(|name| name.as_str()) == Some(relay))
        .with_context(|| format!("профиль не найден: {relay}"))?;
    table["listen"] = toml_edit::value(settings.listen.trim());
    table["upstream"] = toml_edit::value(settings.upstream.trim());
    let mut allow = toml_edit::Array::new();
    for net in &settings.allow {
        let net = net.trim();
        if !net.is_empty() {
            allow.push(net);
        }
    }
    table["allow"] = toml_edit::value(allow);
    table["max_connections"] = toml_edit::value(settings.max_connections as i64);
    table["backlog"] = toml_edit::value(settings.backlog as i64);
    table["eof_grace_seconds"] = toml_edit::value(settings.eof_grace_seconds as i64);
    table["connect_timeout_seconds"] = toml_edit::value(settings.connect_timeout_seconds as i64);
    table["verbose_payload_logging"] = toml_edit::value(settings.verbose_payload_logging);
    table.remove("inbound_tls");
    table.remove("outbound_tls");
    if let Some(tls) = &settings.inbound_tls {
        let mut item = toml_edit::Table::new();
        item["certificate"] = toml_edit::value(tls.certificate.trim());
        item["private_key"] = toml_edit::value(tls.private_key.trim());
        if let Some(ca) = &tls.client_ca {
            item["client_ca"] = toml_edit::value(ca.trim());
        }
        item["handshake_timeout_seconds"] = toml_edit::value(tls.handshake_timeout_seconds as i64);
        table.insert("inbound_tls", toml_edit::Item::Table(item));
    }
    if let Some(tls) = &settings.outbound_tls {
        let mut item = toml_edit::Table::new();
        item["ca_file"] = toml_edit::value(tls.ca_file.trim());
        item["server_name"] = toml_edit::value(tls.server_name.trim());
        if let (Some(cert), Some(key)) = (&tls.certificate, &tls.private_key) {
            item["certificate"] = toml_edit::value(cert.trim());
            item["private_key"] = toml_edit::value(key.trim());
        }
        item["handshake_timeout_seconds"] = toml_edit::value(tls.handshake_timeout_seconds as i64);
        table.insert("outbound_tls", toml_edit::Item::Table(item));
    }
    Ok(doc.to_string())
}

fn prepare_socket(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("создать {}", parent.display()))?;
    }
    if path.exists() {
        std::fs::remove_file(path).with_context(|| format!("удалить {}", path.display()))?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.protocol_version {
        println!("{PROTOCOL_VERSION}");
        return Ok(());
    }
    if let Some(command) = args.firewall_cli {
        let helper = Helper::new(args)?;
        let message = match command {
            FirewallCli::Recover => helper.firewall.recover_on_start().await?,
            FirewallCli::Expire => helper.firewall.expire_from_timer().await?,
            FirewallCli::NftSourceExpire => helper.firewall.expire_nft_source().await?,
        };
        println!("{message}");
        return Ok(());
    }
    let helper = Arc::new(Helper::new(args)?);
    if helper.args.firewall_recover_on_start {
        let message = helper.firewall.recover_on_start().await?;
        eprintln!("firewall: {message}");
    }
    prepare_socket(&helper.args.socket)?;
    let listener = UnixListener::bind(&helper.args.socket)
        .with_context(|| format!("слушать {}", helper.args.socket.display()))?;
    std::fs::set_permissions(&helper.args.socket, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("права на {}", helper.args.socket.display()))?;
    let socket_path = helper.args.socket.clone();
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let helper = helper.clone();
                    tokio::spawn(serve_connection(helper, stream));
                }
                Err(error) => eprintln!("accept: {error}"),
            },
            _ = &mut shutdown => break,
        }
    }
    let _ = std::fs::remove_file(&socket_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper() -> (Helper, PathBuf) {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let config = std::env::temp_dir().join(format!("sh-cfg-{}-{seq}", std::process::id()));
        std::fs::write(&config, "[[relay]]\nname = \"alpha\"\n").unwrap();
        let history = std::env::temp_dir().join(format!("sh-hist-{}-{seq}", std::process::id()));
        let args = Args {
            socket: PathBuf::from("/tmp/unused.sock"),
            config: config.clone(),
            history: history.clone(),
            unit_prefix: "test-".into(),
            timeout_ms: 1000,
            socat: PathBuf::from("/bin/false"),
            backups: std::env::temp_dir().join(format!("sh-bak-{}-{seq}", std::process::id())),
            firewall_state: std::env::temp_dir()
                .join(format!("sh-firewall-{}-{seq}", std::process::id())),
            nft: PathBuf::from("/usr/sbin/nft"),
            nft_source: std::env::temp_dir()
                .join(format!("sh-nft-source-{}-{seq}.nft", std::process::id())),
            nft_source_state: std::env::temp_dir()
                .join(format!("sh-nft-source-state-{}-{seq}", std::process::id())),
            nft_source_apply_unit: "test-snb-nft.service".into(),
            nft_source_timer: "test-nft-source.timer".into(),
            firewall_timer: "test-firewall.timer".into(),
            firewall_confirm_seconds: 120,
            firewall_priority: 20,
            firewall_forward_enabled: false,
            firewall_forward_ipv6_enabled: false,
            protocol_version: false,
            firewall_cli: None,
            firewall_recover_on_start: false,
        };
        (Helper::new(args).unwrap(), config)
    }

    #[tokio::test]
    async fn tail_returns_last_lines() {
        let path = std::env::temp_dir().join(format!("sh-tail-{}", std::process::id()));
        let body: String = (1..=500).map(|n| format!("line {n}\n")).collect();
        std::fs::write(&path, body).unwrap();
        let text = tail(&path, 3).await.unwrap();
        assert_eq!(text, "line 498\nline 499\nline 500");
        let all = tail(&path, 2000).await.unwrap();
        assert!(all.starts_with("line 1\n"));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn lists_known_relays() {
        let (helper, config) = helper();
        assert_eq!(helper.known_relays().unwrap(), vec!["alpha".to_owned()]);
        let _ = std::fs::remove_file(config);
    }

    #[tokio::test]
    async fn rejects_unknown_action() {
        let (helper, config) = helper();
        let response = helper
            .handle(Request {
                action: "reload".into(),
                relay: "alpha".into(),
                user: "u".into(),
                revision: String::new(),
                settings: None,
                port: None,
                lines: None,
                protocol: 0,
                firewall: None,
            })
            .await;
        assert!(!response.ok);
        assert!(response.message.contains("неизвестное действие"));
        let _ = std::fs::remove_file(config);
    }

    #[tokio::test]
    async fn rejects_unknown_relay() {
        let (helper, config) = helper();
        let response = helper
            .handle(Request {
                action: "start".into(),
                relay: "beta".into(),
                user: "u".into(),
                revision: String::new(),
                settings: None,
                port: None,
                lines: None,
                protocol: 0,
                firewall: None,
            })
            .await;
        assert!(!response.ok);
        assert!(response.message.contains("неизвестный профиль"));
        let _ = std::fs::remove_file(config);
    }

    fn settings() -> Settings {
        Settings {
            listen: "127.0.0.1:19000".into(),
            upstream: "127.0.0.1:19001".into(),
            allow: vec!["127.0.0.1/32".into()],
            max_connections: 5,
            backlog: 4,
            eof_grace_seconds: 2,
            connect_timeout_seconds: 3,
            verbose_payload_logging: true,
            inbound_tls: None,
            outbound_tls: None,
        }
    }

    #[test]
    fn set_port_keeps_host() {
        let text =
            "[[relay]]\nname = \"alpha\"\nlisten = \"0.0.0.0:8001\"\nupstream = \"127.0.0.1:2\"\n";
        let edited = set_port(text, "alpha", 9001).unwrap();
        assert!(edited.contains("listen = \"0.0.0.0:9001\""));
    }

    #[test]
    fn set_port_keeps_ipv6_brackets() {
        let text =
            "[[relay]]\nname = \"alpha\"\nlisten = \"[::1]:8001\"\nupstream = \"127.0.0.1:2\"\n";
        let edited = set_port(text, "alpha", 9001).unwrap();
        assert!(edited.contains("listen = \"[::1]:9001\""));
    }

    #[test]
    fn set_port_rejects_busy_port() {
        let text = "[[relay]]\nname = \"alpha\"\nlisten = \"127.0.0.1:8001\"\nupstream = \"127.0.0.1:2\"\n\n[[relay]]\nname = \"beta\"\nlisten = \"127.0.0.1:8002\"\nupstream = \"127.0.0.1:3\"\n";
        assert!(set_port(text, "alpha", 8002).is_err());
        assert!(set_port(text, "alpha", 8001).is_ok());
    }

    #[test]
    fn set_port_rejects_unknown_relay() {
        let text = "[[relay]]\nname = \"alpha\"\nlisten = \"127.0.0.1:8001\"\nupstream = \"127.0.0.1:2\"\n";
        assert!(set_port(text, "beta", 9001).is_err());
    }

    #[test]
    fn applies_only_target_relay() {
        let text = "# комментарий\n[[relay]]\nname = \"alpha\"\nlisten = \"127.0.0.1:1\"\nupstream = \"127.0.0.1:2\"\n\n[[relay]]\nname = \"beta\"\nlisten = \"127.0.0.1:3\"\nupstream = \"127.0.0.1:4\"\n";
        let edited = apply_settings(text, "alpha", &settings()).unwrap();
        assert!(edited.contains("# комментарий"));
        assert!(edited.contains("127.0.0.1:19000"));
        assert!(edited.contains("name = \"beta\""));
        assert!(edited.contains("127.0.0.1:3"));
        assert!(edited.contains("max_connections = 5"));
        assert!(edited.contains("verbose_payload_logging = true"));
    }

    #[test]
    fn apply_writes_and_removes_tls() {
        let dir = std::env::temp_dir().join(format!("sh-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("s.crt");
        let key = dir.join("s.key");
        std::fs::write(&cert, "c").unwrap();
        std::fs::write(&key, "k").unwrap();
        let text = "[[relay]]\nname = \"alpha\"\nlisten = \"127.0.0.1:1\"\nupstream = \"127.0.0.1:2\"\n\n[relay.inbound_tls]\ncertificate = \"/old\"\nprivate_key = \"/old\"\n";
        let mut with_tls = settings();
        with_tls.verbose_payload_logging = false;
        with_tls.inbound_tls = Some(InboundTls {
            certificate: cert.display().to_string(),
            private_key: key.display().to_string(),
            client_ca: None,
            handshake_timeout_seconds: 5,
        });
        let edited = apply_settings(text, "alpha", &with_tls).unwrap();
        assert!(edited.contains("[relay.inbound_tls]"));
        assert!(edited.contains(&cert.display().to_string()));
        assert!(!edited.contains("/old"));
        let plain = apply_settings(&edited, "alpha", &settings()).unwrap();
        assert!(!plain.contains("inbound_tls"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validates_tls_paths() {
        let mut bad = settings();
        bad.verbose_payload_logging = false;
        bad.inbound_tls = Some(InboundTls {
            certificate: "relative.crt".into(),
            private_key: "/nope/key".into(),
            client_ca: None,
            handshake_timeout_seconds: 5,
        });
        assert!(
            bad.validate()
                .unwrap_err()
                .to_string()
                .contains("абсолютный")
        );
        let mut bad = settings();
        bad.verbose_payload_logging = false;
        bad.outbound_tls = Some(OutboundTls {
            ca_file: "/nope/ca".into(),
            server_name: "up".into(),
            certificate: None,
            private_key: None,
            handshake_timeout_seconds: 5,
        });
        assert!(
            bad.validate()
                .unwrap_err()
                .to_string()
                .contains("не найден")
        );
        let mut bad = settings();
        bad.verbose_payload_logging = false;
        bad.inbound_tls = Some(InboundTls {
            certificate: "/nope/c".into(),
            private_key: "/nope/k".into(),
            client_ca: None,
            handshake_timeout_seconds: 5,
        });
        bad.outbound_tls = Some(OutboundTls {
            ca_file: "/nope/ca".into(),
            server_name: String::new(),
            certificate: None,
            private_key: None,
            handshake_timeout_seconds: 5,
        });
        assert!(bad.validate().is_err());
    }

    #[test]
    fn apply_rejects_unknown_relay() {
        let text =
            "[[relay]]\nname = \"alpha\"\nlisten = \"127.0.0.1:1\"\nupstream = \"127.0.0.1:2\"\n";
        assert!(apply_settings(text, "beta", &settings()).is_err());
    }

    #[test]
    fn validates_addresses_and_ranges() {
        assert!(settings().validate().is_ok());
        let mut bad = settings();
        bad.listen = "localhost:1".into();
        assert!(bad.validate().is_err());
        let mut bad = settings();
        bad.upstream = "::1:2".into();
        assert!(bad.validate().is_err());
        let mut bad = settings();
        bad.allow = vec!["10.0.0.0/33".into()];
        assert!(bad.validate().is_err());
        let mut bad = settings();
        bad.max_connections = 0;
        assert!(bad.validate().is_err());
        let mut bad = settings();
        bad.backlog = 0;
        assert!(bad.validate().is_err());
    }

    #[tokio::test]
    async fn save_rejects_stale_revision() {
        let (helper, config) = helper();
        let response = helper
            .handle(Request {
                action: "save".into(),
                relay: "alpha".into(),
                user: "u".into(),
                revision: "deadbeef".into(),
                settings: Some(settings()),
                port: None,
                lines: None,
                protocol: 0,
                firewall: None,
            })
            .await;
        assert!(!response.ok);
        assert!(response.message.contains("обновите форму"));
        let _ = std::fs::remove_file(config);
    }

    #[tokio::test]
    async fn save_without_settings_fails() {
        let (helper, config) = helper();
        let response = helper
            .handle(Request {
                action: "save".into(),
                relay: "alpha".into(),
                user: "u".into(),
                revision: String::new(),
                settings: None,
                port: None,
                lines: None,
                protocol: 0,
                firewall: None,
            })
            .await;
        assert!(!response.ok);
        assert!(response.message.contains("нет настроек"));
        let _ = std::fs::remove_file(config);
    }

    #[tokio::test]
    async fn rejects_missing_config() {
        let (mut helper, config) = helper();
        let _ = std::fs::remove_file(&config);
        let response = helper
            .handle(Request {
                action: "start".into(),
                relay: "alpha".into(),
                user: "u".into(),
                revision: String::new(),
                settings: None,
                port: None,
                lines: None,
                protocol: 0,
                firewall: None,
            })
            .await;
        assert!(!response.ok);
        assert!(response.message.contains("прочитать"));
        helper.args.config = PathBuf::from("/nonexistent/x.toml");
    }
}
