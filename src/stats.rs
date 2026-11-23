//! Локальная статистика relay для панели. Содержимое трафика не передаётся:
//! только счётчики, адреса, время и последняя причина ошибки.
use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;
use tracing::{info, warn};

const MAX_ERROR_LEN: usize = 300;

#[derive(Debug, Default)]
struct Last {
    ok: Option<bool>,
    at: Option<u64>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub relay: String,
    pub listen: String,
    pub target: String,
    pub max_connections: usize,
    pub active_connections: usize,
    pub total_connections: u64,
    pub last_connect_ok: Option<bool>,
    pub last_connect_at: Option<u64>,
    pub last_error: Option<String>,
    pub updated_at: u64,
}

pub struct Stats {
    relay: String,
    listen: String,
    target: String,
    max_connections: usize,
    active: AtomicUsize,
    total: AtomicU64,
    last: Mutex<Last>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

impl Stats {
    pub fn new(relay: &str, listen: &str, target: &str, max_connections: usize) -> Self {
        Self {
            relay: relay.to_owned(),
            listen: listen.to_owned(),
            target: target.to_owned(),
            max_connections,
            active: AtomicUsize::new(0),
            total: AtomicU64::new(0),
            last: Mutex::new(Last::default()),
        }
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub fn on_accept(&self) {
        self.active.fetch_add(1, Ordering::AcqRel);
        self.total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_release(&self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }

    pub fn on_result(&self, ok: bool, error: Option<&str>) {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        last.ok = Some(ok);
        last.at = Some(now());
        last.error = error.map(|text| {
            let mut text = text.to_owned();
            if text.len() > MAX_ERROR_LEN {
                text.truncate(MAX_ERROR_LEN);
                text.push('…');
            }
            text
        });
    }

    fn snapshot(&self) -> Snapshot {
        let last = self
            .last
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        Snapshot {
            relay: self.relay.clone(),
            listen: self.listen.clone(),
            target: self.target.clone(),
            max_connections: self.max_connections,
            active_connections: self.active.load(Ordering::Acquire),
            total_connections: self.total.load(Ordering::Relaxed),
            last_connect_ok: last.ok,
            last_connect_at: last.at,
            last_error: last.error.clone(),
            updated_at: now(),
        }
    }
}

/// Обслуживает локальный сокет, отдавая по одному JSON-снимку на соединение.
pub async fn serve(stats: std::sync::Arc<Stats>, path: std::path::PathBuf) {
    let _ = std::fs::remove_file(&path);
    let listener = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(error) => {
            warn!(path = %path.display(), %error, "статистика недоступна: не удалось открыть сокет");
            return;
        }
    };
    // Панель работает от отдельного пользователя; данные не секретны.
    let _ = std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o666));
    info!(path = %path.display(), "статистика слушает локальный сокет");
    loop {
        let (mut stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error) => {
                warn!(%error, "ошибка accept на сокете статистики");
                continue;
            }
        };
        let stats = std::sync::Arc::clone(&stats);
        tokio::spawn(async move {
            let snapshot = stats.snapshot();
            let body = match serde_json::to_vec(&snapshot) {
                Ok(mut body) => {
                    body.push(b'\n');
                    body
                }
                Err(error) => {
                    warn!(%error, "не удалось сериализовать статистику");
                    return;
                }
            };
            if let Err(error) = stream.write_all(&body).await {
                warn!(%error, "не удалось записать статистику");
            }
            let _ = stream.shutdown().await;
        });
    }
}

pub fn socket_path(directory: &Path, relay: &str) -> std::path::PathBuf {
    directory.join(format!("{relay}.sock"))
}

pub fn default_directory() -> std::path::PathBuf {
    std::path::PathBuf::from("/run/socat-rust")
}

pub fn ensure_directory(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("создать каталог статистики {}", path.display()))?;
    // Профили работают под разными UID: каталог должен быть общим, а сокеты
    // защищены битом sticky от удаления чужими профилями.
    // Права выставляет root до сброса UID; под профилем chmod может быть
    // недоступен, поэтому ошибка здесь не критична.
    let _ = std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o1777));
    Ok(())
}
