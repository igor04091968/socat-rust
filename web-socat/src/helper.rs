use anyhow::{Context, Result, bail};
use firewall_protocol::{
    FirewallCommand, FirewallResult, MAX_WIRE_BYTES, PROTOCOL_VERSION, WireRequest, WireResponse,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Serialize)]
struct Request<'a> {
    action: &'a str,
    relay: &'a str,
    user: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    settings: Option<&'a Settings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lines: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Settings {
    pub listen: String,
    pub upstream: String,
    pub allow: Vec<String>,
    pub max_connections: usize,
    pub backlog: u32,
    pub eof_grace_seconds: u64,
    pub connect_timeout_seconds: u64,
    pub verbose_payload_logging: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inbound_tls: Option<InboundTls>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_tls: Option<OutboundTls>,
}

#[derive(Debug, Serialize)]
pub struct InboundTls {
    pub certificate: String,
    pub private_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ca: Option<String>,
    pub handshake_timeout_seconds: u64,
}

#[derive(Debug, Serialize)]
pub struct OutboundTls {
    pub ca_file: String,
    pub server_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    pub handshake_timeout_seconds: u64,
}

#[derive(Debug, Deserialize)]
pub struct Answer {
    pub ok: bool,
    pub message: String,
    pub state: String,
}

#[derive(Debug, Deserialize)]
pub struct HistoryEntry {
    pub time: String,
    pub user: String,
    pub relay: String,
    pub action: String,
    pub ok: bool,
    pub message: String,
}

pub async fn control(
    socket: &Path,
    action: &str,
    relay: &str,
    user: &str,
    timeout: Duration,
) -> Result<Answer> {
    send(
        socket,
        &Request {
            action,
            relay,
            user,
            revision: None,
            settings: None,
            port: None,
            lines: None,
        },
        timeout,
    )
    .await
}

pub async fn save(
    socket: &Path,
    relay: &str,
    user: &str,
    revision: &str,
    settings: &Settings,
    timeout: Duration,
) -> Result<Answer> {
    send(
        socket,
        &Request {
            action: "save",
            relay,
            user,
            revision: Some(revision),
            settings: Some(settings),
            port: None,
            lines: None,
        },
        timeout,
    )
    .await
}

pub async fn set_port(
    socket: &Path,
    relay: &str,
    user: &str,
    revision: &str,
    port: u16,
    timeout: Duration,
) -> Result<Answer> {
    send(
        socket,
        &Request {
            action: "port",
            relay,
            user,
            revision: Some(revision),
            settings: None,
            port: Some(port),
            lines: None,
        },
        timeout,
    )
    .await
}

pub async fn log(
    socket: &Path,
    relay: &str,
    user: &str,
    lines: usize,
    timeout: Duration,
) -> Result<Answer> {
    send(
        socket,
        &Request {
            action: "log",
            relay,
            user,
            revision: None,
            settings: None,
            port: None,
            lines: Some(lines),
        },
        timeout,
    )
    .await
}

async fn send(socket: &Path, request: &Request<'_>, timeout: Duration) -> Result<Answer> {
    let stream = tokio::time::timeout(timeout, UnixStream::connect(socket))
        .await
        .context("помощник не ответил вовремя")?
        .with_context(|| format!("подключиться к {}", socket.display()))?;
    let (read, mut write) = stream.into_split();
    let mut line = serde_json::to_string(request)?;
    line.push('\n');
    write
        .write_all(line.as_bytes())
        .await
        .context("отправить запрос помощнику")?;
    write.flush().await.context("отправить запрос помощнику")?;
    let mut reader = BufReader::new(read);
    let mut response = String::new();
    tokio::time::timeout(timeout, reader.read_line(&mut response))
        .await
        .context("помощник не ответил вовремя")?
        .context("прочитать ответ помощника")?;
    let response = response.trim();
    if response.is_empty() {
        bail!("пустой ответ помощника");
    }
    serde_json::from_str(response).context("разобрать ответ помощника")
}

pub fn revision(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).with_context(|| format!("прочитать {}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

pub fn read_history(path: &Path, limit: usize) -> Result<Vec<HistoryEntry>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("прочитать {}", path.display())),
    };
    let mut entries: Vec<HistoryEntry> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    entries.reverse();
    entries.truncate(limit);
    Ok(entries)
}

pub async fn firewall(
    socket: &Path,
    user: &str,
    command: FirewallCommand,
    timeout: Duration,
) -> Result<FirewallResult> {
    let request = WireRequest {
        protocol: PROTOCOL_VERSION,
        action: "firewall".into(),
        relay: String::new(),
        user: user.into(),
        revision: String::new(),
        firewall: Some(command),
    };
    let line = serde_json::to_string(&request)?;
    if line.len() > MAX_WIRE_BYTES {
        bail!("запрос firewall больше {} KiB", MAX_WIRE_BYTES / 1024);
    }
    let stream = tokio::time::timeout(timeout, UnixStream::connect(socket))
        .await
        .context("помощник не ответил вовремя")?
        .with_context(|| format!("подключиться к {}", socket.display()))?;
    let (read, mut write) = stream.into_split();
    write
        .write_all(format!("{line}\n").as_bytes())
        .await
        .context("отправить запрос помощнику")?;
    write.flush().await.context("отправить запрос помощнику")?;
    let mut reader = BufReader::new(read).take((MAX_WIRE_BYTES + 1) as u64);
    let mut response = String::new();
    tokio::time::timeout(timeout, reader.read_line(&mut response))
        .await
        .context("помощник не ответил вовремя")?
        .context("прочитать ответ помощника")?;
    if response.len() > MAX_WIRE_BYTES {
        bail!("ответ помощника больше {} KiB", MAX_WIRE_BYTES / 1024);
    }
    let response: WireResponse =
        serde_json::from_str(response.trim()).context("разобрать ответ помощника")?;
    match response.firewall {
        Some(result) => Ok(result),
        None if response.message.contains("unknown field")
            || response.message.contains("missing field `firewall`") =>
        {
            bail!("помощник устарел и не поддерживает firewall; обновите полный комплект")
        }
        None => bail!(if response.message.is_empty() {
            "помощник не вернул состояние firewall".to_owned()
        } else {
            response.message
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_history_newest_first() {
        let path = std::env::temp_dir().join(format!("ws-hist-{}", std::process::id()));
        let body = concat!(
            "{\"time\":\"1\",\"user\":\"a\",\"relay\":\"r\",\"action\":\"start\",\"ok\":true,\"message\":\"m\"}\n",
            "{\"time\":\"2\",\"user\":\"b\",\"relay\":\"r\",\"action\":\"stop\",\"ok\":false,\"message\":\"m\"}\n",
        );
        std::fs::write(&path, body).unwrap();
        let entries = read_history(&path, 10).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].time, "2");
        assert_eq!(read_history(&path, 1).unwrap().len(), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn missing_history_is_empty() {
        let path = std::env::temp_dir().join("ws-hist-missing-does-not-exist");
        assert!(read_history(&path, 5).unwrap().is_empty());
    }
}
