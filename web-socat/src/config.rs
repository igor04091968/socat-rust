use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Observer,
    Operator,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Observer => "observer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Role::Observer => 0,
            Role::Operator => 1,
            Role::Admin => 2,
        }
    }

    pub fn at_least(self, other: Role) -> bool {
        self.rank() >= other.rank()
    }
}

#[derive(Debug, Deserialize)]
pub struct User {
    pub name: String,
    pub role: Role,
    pub password_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    /// Canonical browser origin used only when the HTTP request has no Host/authority.
    #[serde(default)]
    pub public_origin: Option<String>,
    pub relays_config: PathBuf,
    #[serde(default = "default_stats_dir")]
    pub stats_dir: PathBuf,
    pub tls_certificate: PathBuf,
    pub tls_private_key: PathBuf,
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
    #[serde(default = "default_stale_seconds")]
    pub stale_seconds: u64,
    #[serde(default = "default_command_timeout_ms")]
    pub command_timeout_ms: u64,
    #[serde(default = "default_helper_socket")]
    pub helper_socket: PathBuf,
    #[serde(default = "default_history_file")]
    pub history_file: PathBuf,
    #[serde(default = "default_history_limit")]
    pub history_limit: usize,
    #[serde(default)]
    pub user: Vec<User>,
    #[serde(default = "default_allowed_networks")]
    pub allowed_networks: Vec<IpNet>,
    #[serde(default = "default_firewall_timeout_ms")]
    pub firewall_timeout_ms: u64,
}

fn default_allowed_networks() -> Vec<IpNet> {
    ["127.0.0.1/32", "::1/128"]
        .iter()
        .map(|net| net.parse().expect("сеть по умолчанию"))
        .collect()
}

fn default_stats_dir() -> PathBuf {
    PathBuf::from("/run/socat-rust")
}

fn default_session_hours() -> u64 {
    8
}

fn default_stale_seconds() -> u64 {
    30
}

fn default_command_timeout_ms() -> u64 {
    2000
}

fn default_helper_socket() -> PathBuf {
    PathBuf::from("/run/socat-helper/control.sock")
}

fn default_history_file() -> PathBuf {
    PathBuf::from("/var/lib/web-socat/history.jsonl")
}

fn default_history_limit() -> usize {
    200
}

fn default_firewall_timeout_ms() -> u64 {
    5_000
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("прочитать конфигурацию {}", path.display()))?;
        let config: Config = toml::from_str(&text)
            .with_context(|| format!("разобрать конфигурацию {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        if self.user.is_empty() {
            bail!("в конфигурации нет ни одного пользователя");
        }
        if let Some(origin) = self.public_origin.as_deref() {
            let Some(authority_text) = origin.strip_prefix("https://") else {
                bail!("public_origin должен быть вида https://host[:port] без пути");
            };
            if authority_text.is_empty()
                || authority_text
                    .bytes()
                    .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@'))
            {
                bail!("public_origin должен быть вида https://host[:port] без пути");
            }
            let parsed: axum::http::Uri = origin
                .parse()
                .context("public_origin должен быть HTTPS origin без пути")?;
            let Some(authority) = parsed.authority() else {
                bail!("public_origin должен содержать authority");
            };
            if parsed.scheme_str() != Some("https") || authority.as_str().is_empty() {
                bail!("public_origin должен быть вида https://host[:port] без пути");
            }
        }
        let mut names = HashSet::new();
        for user in &self.user {
            if user.name.trim().is_empty() {
                bail!("пустое имя пользователя");
            }
            if !names.insert(user.name.as_str()) {
                bail!("повторяющееся имя пользователя: {}", user.name);
            }
            if !user.password_hash.starts_with("$argon2") {
                bail!("{}: хеш пароля должен быть в формате argon2", user.name);
            }
        }
        if !self.user.iter().any(|user| user.role == Role::Admin) {
            bail!("нужен хотя бы один пользователь с ролью admin");
        }
        if self.session_hours == 0 {
            bail!("session_hours должен быть положительным");
        }
        if self.stale_seconds == 0 {
            bail!("stale_seconds должен быть положительным");
        }
        if self.command_timeout_ms == 0 {
            bail!("command_timeout_ms должен быть положительным");
        }
        if self.history_limit == 0 {
            bail!("history_limit должен быть положительным");
        }
        if self.allowed_networks.is_empty() {
            bail!("allowed_networks пуст: панель будет недоступна");
        }
        if self.firewall_timeout_ms == 0 {
            bail!("firewall_timeout_ms должен быть положительным");
        }
        Ok(())
    }

    pub fn find_user(&self, name: &str) -> Option<&User> {
        self.user.iter().find(|user| user.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Config {
        Config {
            listen: "127.0.0.1:8443".into(),
            public_origin: None,
            relays_config: "/etc/socat-rust/relays.toml".into(),
            stats_dir: "/run/socat-rust".into(),
            tls_certificate: "c.pem".into(),
            tls_private_key: "k.pem".into(),
            session_hours: 8,
            stale_seconds: 30,
            command_timeout_ms: 2000,
            helper_socket: "/run/socat-helper/control.sock".into(),
            history_file: "/var/lib/web-socat/history.jsonl".into(),
            history_limit: 200,
            allowed_networks: default_allowed_networks(),
            firewall_timeout_ms: 5_000,
            user: vec![User {
                name: "adm".into(),
                role: Role::Admin,
                password_hash: "$argon2id$x".into(),
            }],
        }
    }

    #[test]
    fn accepts_valid_config() {
        assert!(base().validate().is_ok());
    }

    #[test]
    fn rejects_empty_allowed_networks() {
        let mut config = base();
        config.allowed_networks.clear();
        assert!(config.validate().is_err());
    }

    #[test]
    fn defaults_to_loopback_only() {
        let nets = default_allowed_networks();
        assert_eq!(nets.len(), 2);
        assert!(
            nets.iter()
                .all(|net| net.prefix_len() == 32 || net.prefix_len() == 128)
        );
    }

    #[test]
    fn requires_admin() {
        let mut config = base();
        config.user[0].role = Role::Observer;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_names() {
        let mut config = base();
        config.user.push(User {
            name: "adm".into(),
            role: Role::Observer,
            password_hash: "$argon2id$y".into(),
        });
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_non_argon2_hash() {
        let mut config = base();
        config.user[0].password_hash = "plain".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn role_ordering() {
        assert!(Role::Admin.at_least(Role::Operator));
        assert!(Role::Operator.at_least(Role::Observer));
        assert!(!Role::Observer.at_least(Role::Operator));
    }

    #[test]
    fn accepts_operator_without_admin_conflict() {
        let mut config = base();
        config.user.push(User {
            name: "op".into(),
            role: Role::Operator,
            password_hash: "$argon2id$z".into(),
        });
        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_zero_timeouts() {
        let mut config = base();
        config.stale_seconds = 0;
        assert!(config.validate().is_err());
        let mut config = base();
        config.command_timeout_ms = 0;
        assert!(config.validate().is_err());
    }
}
