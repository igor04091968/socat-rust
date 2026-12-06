mod auth;
mod config;
mod firewall_ui;
mod helper;
mod state;
mod web;

use anyhow::{Context, Result, bail};
use axum_server::tls_rustls::RustlsConfig;
use clap::{Parser, Subcommand};
use config::Config;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Parser)]
#[command(version, about = "Веб-панель состояния socat-rust (только чтение)")]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/web-socat/config.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Запустить HTTPS-панель.
    Serve,
    /// Прочитать пароль со stdin и напечатать argon2-хеш.
    HashPassword,
    /// Сгенерировать самоподписанный сертификат.
    GenCert {
        #[arg(long, default_value = "localhost")]
        cn: String,
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long, value_delimiter = ',')]
        san: Vec<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::HashPassword => hash_password(),
        Command::GenCert { cn, out, san } => gen_cert(&cn, &out, &san),
        Command::Serve => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("создать tokio runtime")?;
            runtime.block_on(serve(&cli.config))
        }
    }
}

fn hash_password() -> Result<()> {
    let mut password = String::new();
    std::io::stdin()
        .read_line(&mut password)
        .context("прочитать пароль со stdin")?;
    let password = password.trim_end_matches(['\r', '\n']);
    let hash = auth::hash_password(password)?;
    println!("{hash}");
    Ok(())
}

fn gen_cert(cn: &str, out: &Path, san: &[String]) -> Result<()> {
    if out.exists() && !out.is_dir() {
        bail!("{} не каталог", out.display());
    }
    std::fs::create_dir_all(out).with_context(|| format!("создать {}", out.display()))?;
    let mut params = rcgen::CertificateParams::new(
        san.iter()
            .map(String::as_str)
            .chain(std::iter::once(cn))
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    )
    .context("параметры сертификата")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = rcgen::KeyPair::generate().context("сгенерировать ключ")?;
    let cert = params.self_signed(&key).context("подписать сертификат")?;
    let cert_path = out.join("cert.pem");
    let key_path = out.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).context("записать сертификат")?;
    std::fs::write(&key_path, key.serialize_pem()).context("записать ключ")?;
    set_key_permissions(&key_path)?;
    println!("сертификат: {}", cert_path.display());
    println!("ключ: {}", key_path.display());
    Ok(())
}

#[cfg(unix)]
fn set_key_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("выставить права 0600 на {}", path.display()))
}

#[cfg(not(unix))]
fn set_key_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

async fn serve(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let listen: SocketAddr = config
        .listen
        .parse()
        .with_context(|| format!("разобрать адрес {}", config.listen))?;
    let tls = RustlsConfig::from_pem_file(&config.tls_certificate, &config.tls_private_key)
        .await
        .with_context(|| {
            format!(
                "загрузить TLS {} / {}",
                config.tls_certificate.display(),
                config.tls_private_key.display()
            )
        })?;
    let app = Arc::new(web::App {
        config,
        sessions: Default::default(),
    });
    let router = web::router(Arc::clone(&app));
    let handle = axum_server::Handle::new();
    let shutdown = handle.clone();
    tokio::spawn(async move {
        wait_for_signal().await;
        shutdown.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
    });
    println!("web-socat слушает https://{listen}");
    axum_server::bind_rustls(listen, tls)
        .handle(handle)
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .context("работа HTTPS-сервера")
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
