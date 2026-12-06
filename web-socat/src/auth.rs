use crate::config::{Config, Role};
use anyhow::{Result, bail};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const COOKIE_NAME: &str = "ws_session";

#[derive(Debug, Clone)]
pub struct Session {
    pub user: String,
    pub role: Role,
    pub expires: Instant,
    pub csrf: String,
}

#[derive(Default)]
pub struct Sessions {
    inner: Mutex<HashMap<String, Session>>,
}

impl Session {
    pub fn csrf(&self) -> &str {
        &self.csrf
    }
}

fn random_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut token = String::with_capacity(64);
    for byte in bytes {
        token.push_str(&format!("{byte:02x}"));
    }
    token
}

pub fn hash_password(password: &str) -> Result<String> {
    if password.len() < 8 {
        bail!("пароль короче 8 символов");
    }
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

impl Sessions {
    pub fn create(&self, user: &str, role: Role, ttl: Duration) -> String {
        let token = random_token();
        let session = Session {
            user: user.to_owned(),
            role,
            expires: Instant::now() + ttl,
            csrf: random_token(),
        };
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        inner.retain(|_, session| session.expires > Instant::now());
        inner.insert(token.clone(), session);
        token
    }

    pub fn get(&self, token: &str) -> Option<Session> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let now = Instant::now();
        inner.retain(|_, session| session.expires > now);
        inner.get(token).cloned()
    }

    pub fn remove(&self, token: &str) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        inner.remove(token);
    }
}

pub fn cookie_token(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let pair = pair.trim();
        if let Some(value) = pair.strip_prefix(&format!("{COOKIE_NAME}="))
            && !value.is_empty()
        {
            return Some(value.to_owned());
        }
    }
    None
}

pub fn session_cookie(token: &str, ttl: Duration) -> String {
    format!(
        "{COOKIE_NAME}={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
        ttl.as_secs()
    )
}

pub fn clear_cookie() -> String {
    format!("{COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0")
}

/// Возвращает сессию по cookie либо ошибку с готовым ответом-редиректом.
#[allow(clippy::result_large_err)]
pub fn require(
    sessions: &Sessions,
    headers: &axum::http::HeaderMap,
) -> Result<Session, axum::response::Response> {
    let token = cookie_token(headers);
    let session = token.as_deref().and_then(|token| sessions.get(token));
    session.ok_or_else(|| crate::web::redirect("/login"))
}

pub fn authenticate(config: &Config, user: &str, password: &str) -> Option<Role> {
    let entry = config.find_user(user)?;
    if verify_password(password, &entry.password_hash) {
        Some(entry.role)
    } else {
        None
    }
}

pub fn ttl(config: &Config) -> Duration {
    Duration::from_secs(config.session_hours.saturating_mul(3600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn password_roundtrip() {
        let hash = hash_password("secret-pass").unwrap();
        assert!(verify_password("secret-pass", &hash));
        assert!(!verify_password("wrong-pass", &hash));
    }

    #[test]
    fn rejects_short_password() {
        assert!(hash_password("short").is_err());
    }

    #[test]
    fn parses_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            "a=1; ws_session=abc; b=2".parse().unwrap(),
        );
        assert_eq!(cookie_token(&headers).as_deref(), Some("abc"));
    }

    #[test]
    fn ignores_empty_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::COOKIE, "ws_session=".parse().unwrap());
        assert!(cookie_token(&headers).is_none());
    }

    #[test]
    fn session_lifecycle() {
        let sessions = Sessions::default();
        let token = sessions.create("u", Role::Observer, Duration::from_secs(60));
        assert_eq!(sessions.get(&token).unwrap().user, "u");
        sessions.remove(&token);
        assert!(sessions.get(&token).is_none());
    }

    #[test]
    fn expired_session_is_dropped() {
        let sessions = Sessions::default();
        let token = sessions.create("u", Role::Observer, Duration::from_millis(0));
        assert!(sessions.get(&token).is_none());
    }

    #[test]
    fn cookie_flags_present() {
        let value = session_cookie("t", Duration::from_secs(60));
        for flag in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(value.contains(flag));
        }
        assert!(clear_cookie().contains("Max-Age=0"));
    }
}
