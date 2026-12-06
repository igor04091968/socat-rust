use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;

#[derive(Debug, Deserialize)]
pub struct RawRelay {
    pub name: String,
    pub listen: String,
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default = "default_backlog")]
    pub backlog: u32,
    #[serde(default = "default_eof_grace")]
    pub eof_grace_seconds: u64,
    #[serde(default)]
    pub connect_timeout_seconds: u64,
    #[serde(default)]
    pub verbose_payload_logging: bool,
    #[serde(default)]
    pub inbound_tls: Option<RawInboundTls>,
    #[serde(default)]
    pub outbound_tls: Option<RawOutboundTls>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct RawInboundTls {
    #[serde(default)]
    pub mode: Option<String>,
    pub certificate: String,
    pub private_key: String,
    #[serde(default)]
    pub client_ca: Option<String>,
    #[serde(default = "default_handshake")]
    pub handshake_timeout_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct RawOutboundTls {
    #[serde(default)]
    pub mode: Option<String>,
    pub ca_file: String,
    pub server_name: String,
    #[serde(default)]
    pub certificate: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default = "default_handshake")]
    pub handshake_timeout_seconds: u64,
}

fn default_handshake() -> u64 {
    10
}

fn default_backlog() -> u32 {
    1
}

fn default_eof_grace() -> u64 {
    1
}

#[derive(Debug, Deserialize)]
struct RawConfig {
    #[serde(default)]
    relay: Vec<RawRelay>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Running,
    Stopped,
    Failed,
    NoUnit,
    Unknown,
}

impl Service {
    pub fn label(self) -> &'static str {
        match self {
            Service::Running => "Работает",
            Service::Stopped => "Остановлена",
            Service::Failed => "Ошибка запуска",
            Service::NoUnit => "Нет юнита",
            Service::Unknown => "Нет связи с сервером",
        }
    }

    pub fn class(self) -> &'static str {
        match self {
            Service::Running => "ok",
            Service::Stopped => "idle",
            Service::Failed => "bad",
            Service::NoUnit => "muted",
            Service::Unknown => "warn",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Destination {
    Ok { ago: u64 },
    Failed { ago: u64, reason: String },
    NoData,
}

impl Destination {
    pub fn label(&self) -> String {
        match self {
            Destination::Ok { ago } => format!("Последнее соединение прошло {}", human_ago(*ago)),
            Destination::Failed { ago, reason } => {
                format!("Сбой {} назад: {reason}", human_ago(*ago))
            }
            Destination::NoData => "Данных ещё нет".to_owned(),
        }
    }

    pub fn class(&self) -> &'static str {
        match self {
            Destination::Ok { .. } => "ok",
            Destination::Failed { .. } => "bad",
            Destination::NoData => "muted",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RelayView {
    pub name: String,
    pub listen: String,
    pub target: String,
    pub service: Service,
    pub port_open: Option<bool>,
    pub active: Option<usize>,
    pub total: Option<u64>,
    pub destination: Destination,
    pub stale: bool,
    pub inbound_tls: Option<String>,
    pub outbound_tls: Option<String>,
    pub max_connections: Option<usize>,
    pub cert_note: Option<CertNote>,
}

#[derive(Debug, Clone)]
pub struct CertNote {
    pub bad: bool,
    pub text: String,
}

pub fn cert_note(path: &str) -> Option<CertNote> {
    if path.trim().is_empty() {
        return None;
    }
    let check = |seconds: &str| {
        std::process::Command::new("openssl")
            .args(["x509", "-noout", "-checkend", seconds, "-in", path])
            .output()
            .map(|output| output.status.success())
            .ok()
    };
    let date = std::process::Command::new("openssl")
        .args(["x509", "-noout", "-enddate", "-in", path])
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .unwrap_or_default();
    match check("0")? {
        false => Some(CertNote {
            bad: true,
            text: format!("сертификат истёк: {date}"),
        }),
        true => match check("2592000")? {
            false => Some(CertNote {
                bad: false,
                text: format!("сертификат истекает: {date}"),
            }),
            true => None,
        },
    }
}

#[derive(Debug, Deserialize)]
struct Snapshot {
    #[serde(default)]
    active_connections: Option<usize>,
    #[serde(default)]
    total_connections: Option<u64>,
    #[serde(default)]
    last_connect_ok: Option<bool>,
    #[serde(default)]
    last_connect_at: Option<u64>,
    #[serde(default)]
    last_error: Option<String>,
    #[serde(default)]
    updated_at: Option<u64>,
}

fn human_ago(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds} с")
    } else if seconds < 3600 {
        format!("{} мин", seconds / 60)
    } else if seconds < 86_400 {
        format!("{} ч", seconds / 3600)
    } else {
        format!("{} дн", seconds / 86_400)
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

fn tls_mode(mode: &Option<String>) -> Option<String> {
    mode.clone()
}

pub fn load_relays(path: &Path) -> Result<Vec<RawRelay>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("прочитать конфигурацию ретрансляторов {}", path.display()))?;
    let config: RawConfig = toml::from_str(&text)
        .with_context(|| format!("разобрать конфигурацию {}", path.display()))?;
    Ok(config.relay)
}

async fn systemd_states(names: &[String], timeout: Duration) -> Option<HashMap<String, Service>> {
    let mut command = Command::new("systemctl");
    command.arg("show").arg("--no-pager").args([
        "-p",
        "Id",
        "-p",
        "LoadState",
        "-p",
        "ActiveState",
        "-p",
        "SubState",
    ]);
    for name in names {
        command.arg(format!("socat-rust@{name}.service"));
        command.arg(format!("socat-rust-{name}.service"));
    }
    let output = tokio::time::timeout(timeout, command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut states = HashMap::new();
    for block in text.split("\n\n") {
        let mut id = None;
        let mut load = None;
        let mut active = None;
        let mut sub = None;
        for line in block.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "Id" => id = Some(value.to_owned()),
                "LoadState" => load = Some(value.to_owned()),
                "ActiveState" => active = Some(value.to_owned()),
                "SubState" => sub = Some(value.to_owned()),
                _ => {}
            }
        }
        let (Some(id), Some(load), Some(active), Some(sub)) = (id, load, active, sub) else {
            continue;
        };
        let state = if load == "not-found" {
            Service::NoUnit
        } else if active == "active" {
            Service::Running
        } else if active == "failed" || sub == "failed" {
            Service::Failed
        } else if active == "inactive" {
            Service::Stopped
        } else {
            Service::Unknown
        };
        let template = id.starts_with("socat-rust@");
        let name = id
            .strip_prefix("socat-rust@")
            .or_else(|| id.strip_prefix("socat-rust-"))
            .and_then(|rest| rest.strip_suffix(".service"))
            .map(str::to_owned);
        if let Some(name) = name {
            merge_state(&mut states, name, state, template);
        }
    }
    Some(states)
}

fn merge_state(
    states: &mut HashMap<String, Service>,
    name: String,
    state: Service,
    template: bool,
) {
    match states.entry(name) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(state);
        }
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            // Конкретный юнит важнее шаблонного, шаблон заполняет только пропуск.
            if !template || *entry.get() == Service::NoUnit {
                entry.insert(state);
            }
        }
    }
}

async fn port_open(listen: &str, timeout: Duration) -> Option<bool> {
    let address: SocketAddr = listen.parse().ok()?;
    let ip = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let target = SocketAddr::new(ip, address.port());
    let attempt = tokio::net::TcpStream::connect(target);
    match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok(_)) => Some(true),
        Ok(Err(_)) => Some(false),
        Err(_) => Some(false),
    }
}

async fn read_stats(directory: &Path, name: &str, timeout: Duration) -> Option<Snapshot> {
    let path = directory.join(format!("{name}.sock"));
    let attempt = async {
        let mut stream = tokio::net::UnixStream::connect(&path).await.ok()?;
        let mut buffer = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buffer)
            .await
            .ok()?;
        serde_json::from_slice(&buffer).ok()
    };
    tokio::time::timeout(timeout, attempt).await.ok()?
}

pub async fn collect(
    relays: Vec<RawRelay>,
    stats_dir: &Path,
    stale_seconds: u64,
    command_timeout: Duration,
    probe_timeout: Duration,
) -> Vec<RelayView> {
    let names: Vec<String> = relays.iter().map(|relay| relay.name.clone()).collect();
    let states = systemd_states(&names, command_timeout).await;
    let mut views = Vec::with_capacity(relays.len());
    for relay in relays {
        let service = states
            .as_ref()
            .and_then(|states| states.get(&relay.name).copied())
            .unwrap_or(Service::Unknown);
        // Снимок читается до проверки порта: сама проверка открывает
        // соединение и на короткое время увеличивает счётчик активных.
        let snapshot = if service == Service::Running {
            read_stats(stats_dir, &relay.name, probe_timeout).await
        } else {
            None
        };
        let port = if service == Service::Running {
            port_open(&relay.listen, probe_timeout).await
        } else {
            None
        };
        let updated = snapshot.as_ref().and_then(|snapshot| snapshot.updated_at);
        let stale = match updated {
            Some(updated) => now().saturating_sub(updated) > stale_seconds,
            None => service == Service::Running,
        };
        let destination = match snapshot {
            Some(ref snapshot) if !stale => match snapshot.last_connect_ok {
                Some(true) => Destination::Ok {
                    ago: now().saturating_sub(snapshot.last_connect_at.unwrap_or_else(now)),
                },
                Some(false) => Destination::Failed {
                    ago: now().saturating_sub(snapshot.last_connect_at.unwrap_or_else(now)),
                    reason: snapshot
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "причина не записана".to_owned()),
                },
                None => Destination::NoData,
            },
            _ => Destination::NoData,
        };
        views.push(RelayView {
            name: relay.name,
            listen: relay.listen,
            target: relay.upstream.unwrap_or_else(|| "process".to_owned()),
            service,
            port_open: port,
            active: snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.active_connections),
            total: snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.total_connections),
            destination,
            stale,
            inbound_tls: tls_mode(&relay.inbound_tls.as_ref().and_then(|tls| tls.mode.clone())),
            outbound_tls: tls_mode(&relay.outbound_tls.as_ref().and_then(|tls| tls.mode.clone())),
            max_connections: relay.max_connections,
            cert_note: relay
                .inbound_tls
                .as_ref()
                .and_then(|tls| cert_note(&tls.certificate))
                .or_else(|| {
                    relay
                        .outbound_tls
                        .as_ref()
                        .and_then(|tls| cert_note(&tls.ca_file))
                }),
        });
    }
    views.sort_by(|left, right| left.name.cmp(&right.name));
    views
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concrete_unit_wins_over_template() {
        let mut states = HashMap::new();
        merge_state(&mut states, "t0".into(), Service::Stopped, true);
        merge_state(&mut states, "t0".into(), Service::Running, false);
        assert_eq!(states["t0"], Service::Running);
        merge_state(&mut states, "t0".into(), Service::Stopped, true);
        assert_eq!(states["t0"], Service::Running);
    }

    #[test]
    fn template_fills_missing_unit() {
        let mut states = HashMap::new();
        merge_state(&mut states, "t0".into(), Service::NoUnit, false);
        merge_state(&mut states, "t0".into(), Service::Stopped, true);
        assert_eq!(states["t0"], Service::Stopped);
    }

    #[test]
    fn cert_note_reports_expiry() {
        let dir = std::env::temp_dir().join(format!("ws-cert-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _key = dir.join("k.pem");
        let cert = dir.join("c.pem");
        let run = |args: &[&str]| {
            let status = std::process::Command::new("openssl")
                .args(args)
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(
                status.status.success(),
                "{}",
                String::from_utf8_lossy(&status.stderr)
            );
        };
        run(&[
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=t", "-keyout", "k.pem",
            "-out", "c.pem", "-days", "365",
        ]);
        assert!(cert_note(&cert.display().to_string()).is_none());
        run(&[
            "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=old", "-keyout", "old.key",
            "-out", "old.csr",
        ]);
        std::fs::write(
            dir.join("ca.cnf"),
            "[ca]\ndefault_ca=CA\n[CA]\ndir=.\ndatabase=index.txt\nnew_certs_dir=.\n\
certificate=c.pem\nprivate_key=k.pem\nserial=serial\ndefault_md=sha256\npolicy=pol\n\
[pol]\ncommonName=supplied\n",
        )
        .unwrap();
        std::fs::write(dir.join("index.txt"), "").unwrap();
        std::fs::write(dir.join("serial"), "01\n").unwrap();
        run(&[
            "ca",
            "-batch",
            "-config",
            "ca.cnf",
            "-in",
            "old.csr",
            "-out",
            "old.pem",
            "-startdate",
            "20190101000000Z",
            "-enddate",
            "20200101000000Z",
        ]);
        let note = cert_note(&dir.join("old.pem").display().to_string()).unwrap();
        assert!(note.bad);
        assert!(note.text.contains("истёк"));
        assert!(cert_note("").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
