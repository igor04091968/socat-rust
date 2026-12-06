use crate::auth::{self, Sessions};
use crate::config::{Config, Role};
use crate::helper;
use crate::state::{self, RelayView, Service};
use axum::Router;
use axum::extract::{ConnectInfo, Form, Query, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub struct App {
    pub config: Config,
    pub sessions: Sessions,
}

pub type Shared = Arc<App>;

pub fn router(app: Shared) -> Router {
    let protected = Router::new()
        .route("/", get(index))
        .route("/login", get(login_form).post(login))
        .route("/logout", post(logout))
        .route("/action", post(action))
        .route("/port", post(port))
        .route("/edit/{name}", get(edit_form))
        .route("/save", post(save))
        .route("/log/{name}", get(log_view))
        .route("/history", get(history))
        .route("/healthz", get(healthz))
        .merge(crate::firewall_ui::router());
    Router::new()
        .merge(protected)
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

async fn guard(
    State(app): State<Shared>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let ip = normalize(addr.ip());
    if !address_allowed(&app.config.allowed_networks, ip) {
        return (StatusCode::FORBIDDEN, format!("адрес {ip} не разрешён\n")).into_response();
    }
    next.run(request).await
}

fn normalize(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
        v4 => v4,
    }
}

fn address_allowed(nets: &[ipnet::IpNet], ip: std::net::IpAddr) -> bool {
    nets.iter().any(|net| net.contains(&ip))
}

pub fn redirect(location: &str) -> Response {
    Redirect::to(location).into_response()
}

pub(crate) fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

pub(crate) fn flash_location(message: &str, error: bool) -> String {
    let key = if error { "err" } else { "msg" };
    format!("/?{key}={}", encode(message))
}

pub(crate) fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

const STYLE: &str = r#"
:root { color-scheme: light dark; --ok:#1a7f37; --bad:#b42318; --warn:#a15c00; --idle:#57606a; }
* { box-sizing: border-box; }
body { margin:0; font:15px/1.45 system-ui, sans-serif; background:#f6f8fa; color:#1f2328; }
header { display:flex; align-items:center; gap:16px; padding:12px 20px; background:#24292f; color:#fff; }
header h1 { font-size:17px; margin:0; font-weight:600; }
header .spacer { flex:1; }
header .who { opacity:.85; font-size:13px; }
main { padding:20px; max-width:1100px; margin:0 auto; }
main.nft-source-page { max-width:min(1600px, 100vw); }
table { width:100%; border-collapse:collapse; background:#fff; border:1px solid #d0d7de; border-radius:8px; overflow:hidden; }
th, td { text-align:left; padding:9px 12px; border-bottom:1px solid #eaeef2; vertical-align:top; }
th { background:#f6f8fa; font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:#57606a; }
tr:last-child td { border-bottom:none; }
.name { font-weight:600; }
.mono { font-family:ui-monospace, monospace; font-size:13px; }
.ok { color:var(--ok); } .bad { color:var(--bad); } .warn { color:var(--warn); } .idle, .muted { color:var(--idle); }
.badge { display:inline-block; padding:1px 8px; border-radius:999px; border:1px solid currentColor; font-size:12px; }
.cert { font-size:11px; margin-top:3px; }
.cert.bad { color:var(--bad); }
.cert.warn { color:#9a6700; }
.flash.warn { border-color:#9a6700; color:#9a6700; }
.stale { font-size:12px; color:var(--warn); }
.empty { padding:24px; text-align:center; color:#57606a; }
form.login { max-width:340px; margin:60px auto; background:#fff; padding:24px; border:1px solid #d0d7de; border-radius:10px; }
form.login label { display:block; margin:10px 0 4px; font-size:13px; }
form.login input { width:100%; padding:8px; border:1px solid #d0d7de; border-radius:6px; }
form.login button { margin-top:16px; width:100%; padding:9px; border:0; border-radius:6px; background:#1f883d; color:#fff; font-weight:600; }
.error { color:var(--bad); margin-top:10px; font-size:13px; }
button.link { background:none; border:0; color:#fff; cursor:pointer; font:inherit; text-decoration:underline; }
.flash { margin:0 0 14px; padding:9px 12px; border-radius:6px; border:1px solid; }
.flash.ok { background:#dafbe1; border-color:#4ac26b; color:#116329; }
.flash.err { background:#ffebe9; border-color:#ff8182; color:#a40e26; }
td.actions { white-space:nowrap; }
td.actions form { display:inline; }
td.actions button { padding:3px 9px; margin:0 4px 0 0; border:1px solid #d0d7de; border-radius:6px; background:#f6f8fa; font:inherit; font-size:13px; cursor:pointer; }
td.actions button.stop { color:var(--bad); }
td.actions a.edit { margin-right:8px; }
td.actions form.port input { width:64px; padding:3px 5px; border:1px solid #d0d7de; border-radius:6px; font:inherit; font-size:13px; }
form.edit { max-width:620px; background:#fff; padding:20px; border:1px solid #d0d7de; border-radius:10px; }
form.nft-source-editor { max-width:none; }
form.edit label { display:block; margin:12px 0 4px; font-size:13px; font-weight:600; }
form.edit input[type=text], form.edit input[type=number], form.edit input[type=file], form.edit textarea { width:100%; padding:7px; border:1px solid #d0d7de; border-radius:6px; font:inherit; }
form.edit textarea { min-height:70px; font-family:ui-monospace, monospace; font-size:13px; }
form.nft-source-editor textarea { height:72vh; min-height:360px; max-height:900px; resize:both; }
.nft-auto-rollback { display:flex; align-items:center; gap:8px; margin:14px 0; }
form.nft-source-editor fieldset.nft-rule-add { margin:14px 0 18px; }
form.nft-source-editor fieldset.nft-tcpudp-fields .row { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; }
@media (max-width:720px) { form.nft-source-editor fieldset.nft-tcpudp-fields .row { grid-template-columns:repeat(2,minmax(0,1fr)); } }
form.edit .hint { font-size:12px; color:var(--idle); margin-top:3px; }
form.edit .row { display:flex; gap:14px; }
form.edit .row > div { flex:1; }
form.edit button { margin-top:18px; padding:8px 16px; border:0; border-radius:6px; background:#1f883d; color:#fff; font-weight:600; cursor:pointer; }
form.edit .check { display:flex; align-items:center; gap:8px; margin-top:14px; font-weight:400; }
form.edit .check input { width:auto; }
form.edit fieldset { border:1px solid #d0d7de; border-radius:8px; padding:12px; margin:16px 0 0; }
form.edit legend { font-weight:600; font-size:13px; padding:0 6px; }
form.edit select { width:100%; padding:7px; border:1px solid #d0d7de; border-radius:6px; font:inherit; }
form.edit .hint.bad { color:var(--bad); }
form.edit .hint.warn { color:#9a6700; }
pre.log { background:#fff; border:1px solid #d0d7de; border-radius:8px; padding:12px; overflow:auto; font:12px/1.4 ui-monospace, monospace; max-height:70vh; }
form.logbar { display:flex; align-items:center; gap:12px; margin:0 0 12px; font-size:13px; }
form.logbar select, form.logbar button { padding:3px 7px; border:1px solid #d0d7de; border-radius:6px; font:inherit; font-size:13px; }
form.logbar button { background:#f6f8fa; cursor:pointer; }
"#;

fn page_refresh(title: &str, body: &str, seconds: &str) -> Html<String> {
    let meta = if seconds == "0" {
        String::new()
    } else {
        format!("<meta http-equiv=\"refresh\" content=\"{seconds}\">")
    };
    Html(format!(
        "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">{meta}\
<title>{title}</title><style>{STYLE}</style></head><body>{body}</body></html>"
    ))
}

pub(crate) fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<title>{title}</title><style>{STYLE}</style></head><body>{body}</body></html>"
    ))
}

fn login_page(error: Option<&str>) -> Html<String> {
    let error = error
        .map(|message| format!("<p class=\"error\">{}</p>", escape(message)))
        .unwrap_or_default();
    page(
        "Вход",
        &format!(
            "<form class=\"login\" method=\"post\" action=\"/login\">\
<h2>web-socat</h2>{error}\
<label for=\"user\">Пользователь</label>\
<input id=\"user\" name=\"user\" autocomplete=\"username\" required autofocus>\
<label for=\"password\">Пароль</label>\
<input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>\
<button type=\"submit\">Войти</button></form>"
        ),
    )
}

async fn healthz() -> &'static str {
    "ok"
}

async fn login_form(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if auth::require(&app.sessions, &headers).is_ok() {
        return redirect("/");
    }
    login_page(None).into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    user: String,
    password: String,
}

async fn login(State(app): State<Shared>, Form(form): Form<LoginForm>) -> Response {
    let Some(role) = auth::authenticate(&app.config, form.user.trim(), &form.password) else {
        return login_page(Some("Неверный пользователь или пароль")).into_response();
    };
    let ttl = auth::ttl(&app.config);
    let token = app.sessions.create(form.user.trim(), role, ttl);
    let mut response = redirect("/").into_response();
    if let Ok(value) = auth::session_cookie(&token, ttl).parse() {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

async fn logout(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(token) = auth::cookie_token(&headers) {
        app.sessions.remove(&token);
    }
    let mut response = redirect("/login").into_response();
    if let Ok(value) = auth::clear_cookie().parse() {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

fn panel_cert_banner(path: &std::path::Path) -> String {
    match state::cert_note(&path.display().to_string()) {
        Some(note) => format!(
            "<p class=\"flash {}\">Сертификат панели: {}</p>",
            if note.bad { "err" } else { "warn" },
            escape(&note.text)
        ),
        None => String::new(),
    }
}

fn cert_hint(note: Option<&state::CertNote>) -> String {
    match note {
        Some(note) => format!(
            "<div class=\"cert {}\">{}</div>",
            if note.bad { "bad" } else { "warn" },
            escape(&note.text)
        ),
        None => String::new(),
    }
}

fn tls_badge(mode: &Option<String>) -> String {
    match mode.as_deref() {
        Some(mode) => format!("<span class=\"badge\">{}</span>", escape(mode)),
        None => "<span class=\"muted\">нет</span>".to_owned(),
    }
}

fn row(view: &RelayView, role: Role, revision: Option<&str>) -> String {
    let port = match view.port_open {
        Some(true) => "<span class=\"ok\">открыт</span>",
        Some(false) => "<span class=\"bad\">закрыт</span>",
        None => "<span class=\"muted\">—</span>",
    };
    let counters = match (view.active, view.total) {
        (Some(active), Some(total)) => format!("{active} / {total}"),
        _ => "—".to_owned(),
    };
    let limit = match view.max_connections {
        Some(limit) => format!("<div class=\"muted\">лимит {limit}</div>"),
        None => String::new(),
    };
    let stale = if view.stale {
        "<div class=\"stale\">данные устарели</div>"
    } else {
        ""
    };
    let actions = {
        let mut cell = format!(
            "<a class=\"edit\" href=\"/log/{}\">Журнал</a>",
            encode(&view.name)
        );
        if role.at_least(Role::Operator) {
            let active = view.active.unwrap_or(0);
            let confirm = format!(
                "onsubmit=\"return confirm(&quot;Профиль {name}: активных соединений {active}. Продолжить?&quot;)\"",
                name = escape(&view.name)
            );
            let button = |action: &str, label: &str, class: &str| {
                format!(
                    "<form method=\"post\" action=\"/action\" {confirm}>\
<input type=\"hidden\" name=\"relay\" value=\"{name}\">\
<input type=\"hidden\" name=\"action\" value=\"{action}\">\
<button type=\"submit\" class=\"{class}\">{label}</button></form>",
                    name = escape(&view.name),
                )
            };
            if let Some(revision) = revision {
                let port = view.listen.rsplit(':').next().unwrap_or_default();
                cell.push_str(&format!(
                "<form method=\"post\" action=\"/port\" class=\"port\">\
<input type=\"hidden\" name=\"relay\" value=\"{name}\">\
<input type=\"hidden\" name=\"revision\" value=\"{revision}\">\
<input type=\"number\" name=\"port\" min=\"1\" max=\"65535\" value=\"{port}\" title=\"Новый порт\" required>\
<button type=\"submit\">Порт</button></form>",
                name = escape(&view.name),
                revision = escape(revision),
                port = escape(port),
            ));
            }
            if role.at_least(Role::Admin) {
                cell.push_str(&format!(
                    "<a class=\"edit\" href=\"/edit/{}\">Изменить</a>",
                    encode(&view.name)
                ));
            }
            if view.service == Service::Running {
                cell.push_str(&button("restart", "Перезапустить", ""));
                cell.push_str(&button("stop", "Остановить", "stop"));
            } else {
                cell.push_str(&button("start", "Запустить", ""));
            }
        }
        format!("<td class=\"actions\">{cell}</td>")
    };
    format!(
        "<tr>\
<td><div class=\"name\">{name}</div><div class=\"mono muted\">{listen}</div></td>\
<td class=\"mono\">{target}</td>\
<td><span class=\"badge {class}\">{label}</span></td>\
<td>{port}</td>\
<td class=\"mono\">{counters}{limit}</td>\
<td class=\"{dest_class}\">{dest}{stale}</td>\
<td>{inbound}</td><td>{outbound}</td>{actions}</tr>",
        name = escape(&view.name),
        listen = escape(&view.listen),
        target = escape(&view.target),
        class = view.service.class(),
        label = view.service.label(),
        dest_class = view.destination.class(),
        dest = escape(&view.destination.label()),
        inbound = format_args!(
            "{}{}",
            tls_badge(&view.inbound_tls),
            cert_hint(view.cert_note.as_ref())
        ),
        outbound = format_args!("{}", tls_badge(&view.outbound_tls)),
    )
}

#[derive(Deserialize, Default)]
struct Flash {
    msg: Option<String>,
    err: Option<String>,
}

fn flash_banner(flash: &Flash) -> String {
    if let Some(message) = &flash.msg {
        format!("<p class=\"flash ok\">{}</p>", escape(message))
    } else if let Some(message) = &flash.err {
        format!("<p class=\"flash err\">{}</p>", escape(message))
    } else {
        String::new()
    }
}

async fn index(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(flash): Query<Flash>,
) -> Response {
    let session = match auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let relays = match state::load_relays(&app.config.relays_config) {
        Ok(relays) => relays,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                page(
                    "Ошибка",
                    &format!(
                        "<main><p class=\"bad\">Не удалось прочитать конфигурацию: {}</p></main>",
                        escape(&format!("{error:#}"))
                    ),
                ),
            )
                .into_response();
        }
    };
    let views = state::collect(
        relays,
        &app.config.stats_dir,
        app.config.stale_seconds,
        Duration::from_millis(app.config.command_timeout_ms),
        Duration::from_millis(300),
    )
    .await;
    let running = views
        .iter()
        .filter(|view| view.service == Service::Running)
        .count();
    let failed = views
        .iter()
        .filter(|view| view.service == Service::Failed)
        .count();
    let body = if views.is_empty() {
        "<p class=\"empty\">В конфигурации нет ретрансляторов.</p>".to_owned()
    } else {
        let revision = if session.role.at_least(Role::Operator) {
            helper::revision(&app.config.relays_config).ok()
        } else {
            None
        };
        let rows: String = views
            .iter()
            .map(|view| row(view, session.role, revision.as_deref()))
            .collect();
        let actions_header = "<th>Действия</th>";
        format!(
            "<table><thead><tr><th>Профиль</th><th>Назначение</th><th>Служба</th>\
<th>Порт</th><th>Соединения активные / всего</th><th>Последнее соединение</th>\
<th>Вход TLS</th><th>Выход TLS</th>{actions_header}</tr></thead><tbody>{rows}</tbody></table>"
        )
    };
    let role = session.role.as_str();
    page(
        "web-socat",
        &format!(
            "<header><h1>web-socat</h1>\
<span class=\"who\">профилей: {total}, работает: {running}, ошибок: {failed}</span>\
<a class=\"who\" href=\"/history\">Журнал</a>\
<span class=\"spacer\"></span>\
<span class=\"who\">{user} · {role}</span>\
<form method=\"post\" action=\"/logout\"><button class=\"link\" type=\"submit\">Выйти</button></form>\
</header><main>{flash}{panel_cert}{body}</main>",
            total = views.len(),
            user = escape(&session.user),
            flash = flash_banner(&flash),
            panel_cert = panel_cert_banner(&app.config.tls_certificate),
        ),
    )
    .into_response()
}

#[derive(Deserialize)]
struct ActionForm {
    relay: String,
    action: String,
}

#[derive(Deserialize)]
struct PortForm {
    relay: String,
    revision: String,
    port: u16,
}

pub(crate) fn same_origin(
    headers: &HeaderMap,
    uri: &axum::http::Uri,
    public_origin: Option<&str>,
) -> bool {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return true;
    };
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| uri.authority().map(|authority| authority.as_str()));
    let Some(origin) = origin.strip_prefix("https://") else {
        return false;
    };
    let Some(origin) = parse_authority(origin) else {
        return false;
    };
    let host = match host {
        Some(host) => match parse_authority(host) {
            Some(host) => host,
            None => return false,
        },
        None => {
            let Some(public_origin) =
                public_origin.and_then(|value| value.strip_prefix("https://"))
            else {
                return false;
            };
            let Some(public_origin) = parse_authority(public_origin) else {
                return false;
            };
            public_origin
        }
    };
    origin.host().eq_ignore_ascii_case(host.host())
        && origin.port_u16().unwrap_or(443) == host.port_u16().unwrap_or(443)
}

fn parse_authority(value: &str) -> Option<axum::http::uri::Authority> {
    if value.is_empty()
        || value
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@'))
    {
        return None;
    }
    value.parse().ok()
}

async fn action(
    State(app): State<Shared>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Form(form): Form<ActionForm>,
) -> Response {
    let session = match auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if !session.role.at_least(Role::Operator) {
        return (
            StatusCode::FORBIDDEN,
            page(
                "Недостаточно прав",
                "<main><p class=\"bad\">Для управления службами нужна роль operator или admin.</p>\
<p><a href=\"/\">Назад</a></p></main>",
            ),
        )
            .into_response();
    }
    if !same_origin(&headers, &uri, app.config.public_origin.as_deref()) {
        return redirect(&flash_location("Запрос с чужого источника", true));
    }
    if !matches!(form.action.as_str(), "start" | "stop" | "restart") {
        return redirect(&flash_location(
            &format!("Неизвестное действие: {}", form.action),
            true,
        ));
    }
    let relays = match state::load_relays(&app.config.relays_config) {
        Ok(relays) => relays,
        Err(error) => {
            return redirect(&flash_location(
                &format!("Конфигурация не прочитана: {error:#}"),
                true,
            ));
        }
    };
    if !relays.iter().any(|relay| relay.name == form.relay) {
        return redirect(&flash_location(
            &format!("Неизвестный профиль: {}", form.relay),
            true,
        ));
    }
    let timeout = Duration::from_millis(app.config.command_timeout_ms.max(35_000));
    let result = helper::control(
        &app.config.helper_socket,
        &form.action,
        &form.relay,
        &session.user,
        timeout,
    )
    .await;
    let (message, error) = match result {
        Ok(answer) => (
            format!(
                "{}: {} (состояние: {})",
                form.relay, answer.message, answer.state
            ),
            !answer.ok,
        ),
        Err(error) => (format!("{}: {error:#}", form.relay), true),
    };
    redirect(&flash_location(&message, error))
}

async fn port(
    State(app): State<Shared>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Form(form): Form<PortForm>,
) -> Response {
    let session = match auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if !session.role.at_least(Role::Operator) {
        return forbidden();
    }
    if !same_origin(&headers, &uri, app.config.public_origin.as_deref()) {
        return redirect(&flash_location("Запрос с чужого источника", true));
    }
    if form.port == 0 {
        return redirect(&flash_location("Порт должен быть 1..65535", true));
    }
    let relays = match state::load_relays(&app.config.relays_config) {
        Ok(relays) => relays,
        Err(error) => {
            return redirect(&flash_location(
                &format!("Конфигурация не прочитана: {error:#}"),
                true,
            ));
        }
    };
    if !relays.iter().any(|relay| relay.name == form.relay) {
        return redirect(&flash_location(
            &format!("Неизвестный профиль: {}", form.relay),
            true,
        ));
    }
    let timeout = Duration::from_millis(app.config.command_timeout_ms.max(35_000));
    let result = helper::set_port(
        &app.config.helper_socket,
        &form.relay,
        &session.user,
        &form.revision,
        form.port,
        timeout,
    )
    .await;
    let (message, error) = match result {
        Ok(answer) => (
            format!(
                "{}: {} (состояние: {})",
                form.relay, answer.message, answer.state
            ),
            !answer.ok,
        ),
        Err(error) => (format!("{}: {error:#}", form.relay), true),
    };
    redirect(&flash_location(&message, error))
}

fn history_row(entry: &helper::HistoryEntry) -> String {
    format!(
        "<tr><td class=\"mono\">{time}</td><td>{user}</td><td class=\"name\">{relay}</td>\
<td>{action}</td><td class=\"{class}\">{result}</td><td class=\"mono muted\">{message}</td></tr>",
        time = escape(&entry.time),
        user = escape(&entry.user),
        relay = escape(&entry.relay),
        action = escape(&entry.action),
        class = if entry.ok { "ok" } else { "bad" },
        result = if entry.ok { "успех" } else { "сбой" },
        message = escape(&entry.message),
    )
}

async fn history(State(app): State<Shared>, headers: HeaderMap) -> Response {
    let session = match auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if !session.role.at_least(Role::Operator) {
        return forbidden();
    }
    let entries = match helper::read_history(&app.config.history_file, app.config.history_limit) {
        Ok(entries) => entries,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                page(
                    "Ошибка",
                    &format!(
                        "<main><p class=\"bad\">Журнал не прочитан: {}</p></main>",
                        escape(&format!("{error:#}"))
                    ),
                ),
            )
                .into_response();
        }
    };
    let body = if entries.is_empty() {
        "<p class=\"empty\">Записей пока нет.</p>".to_owned()
    } else {
        let rows: String = entries.iter().map(history_row).collect();
        format!(
            "<table><thead><tr><th>Время</th><th>Пользователь</th><th>Профиль</th>\
<th>Действие</th><th>Итог</th><th>Сообщение</th></tr></thead><tbody>{rows}</tbody></table>"
        )
    };
    page(
        "Журнал действий",
        &format!(
            "<header><h1>Журнал действий</h1><a class=\"who\" href=\"/\">Состояние</a>\
<span class=\"spacer\"></span><span class=\"who\">{user} · {role}</span></header>\
<main>{body}</main>",
            user = escape(&session.user),
            role = session.role.as_str(),
        ),
    )
    .into_response()
}

#[derive(Deserialize)]
struct LogQuery {
    lines: Option<usize>,
    live: Option<u8>,
}

async fn log_view(
    State(app): State<Shared>,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Query(query): Query<LogQuery>,
) -> Response {
    let session = match auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if let Err(response) = relay_or_redirect(&app, &name) {
        return response;
    }
    let lines = query.lines.unwrap_or(200).clamp(1, 2000);
    let live = query.live.unwrap_or(0) > 0;
    let answer = helper::log(
        &app.config.helper_socket,
        &name,
        &session.user,
        lines,
        Duration::from_millis(app.config.command_timeout_ms),
    )
    .await;
    let (path, text) = match answer {
        Ok(answer) if answer.ok => {
            let mut parts = answer.message.splitn(2, '\n');
            let path = parts.next().unwrap_or_default().to_owned();
            let text = parts.next().unwrap_or_default().to_owned();
            (path, text)
        }
        Ok(answer) => (
            String::new(),
            format!("Журнал не прочитан: {}", answer.message),
        ),
        Err(error) => (String::new(), format!("Журнал не прочитан: {error:#}")),
    };
    let body = if text.is_empty() {
        "<p class=\"empty\">Записей пока нет.</p>".to_owned()
    } else {
        format!("<pre class=\"log\">{}</pre>", escape(&text))
    };
    let refresh = if live { "5" } else { "0" };
    let live_label = if live { "выкл" } else { "вкл" };
    let live_value = if live { "0" } else { "1" };
    let mut choices = vec![50usize, 200, 500, 2000];
    if !choices.contains(&lines) {
        choices.push(lines);
        choices.sort_unstable();
    }
    let options: String = choices
        .iter()
        .map(|value| {
            format!(
                "<option value=\"{value}\"{}>{value}</option>",
                if *value == lines { " selected" } else { "" }
            )
        })
        .collect();
    page_refresh(
        &format!("Журнал {}", name),
        &format!(
            "<header><h1>Журнал {name}</h1><a class=\"who\" href=\"/\">Состояние</a>\
<span class=\"spacer\"></span><span class=\"who\">{user} · {role}</span></header>\
<main><form method=\"get\" action=\"/log/{encoded}\" class=\"logbar\">\
<label>Строк <select name=\"lines\" onchange=\"this.form.submit()\">{options}</select></label>\
<input type=\"hidden\" name=\"live\" value=\"{live_value}\">\
<button type=\"submit\">Обновить</button>\
<a href=\"/log/{encoded}?lines={lines}&live={live_value}\">Автообновление {live_label}</a>\
<span class=\"mono muted\">{path}</span></form>{body}</main>",
            name = escape(&name),
            encoded = encode(&name),
            user = escape(&session.user),
            role = session.role.as_str(),
            path = escape(&path),
        ),
        refresh,
    )
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(origin: Option<&str>, host: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(origin) = origin {
            headers.insert(header::ORIGIN, origin.parse().unwrap());
        }
        if let Some(host) = host {
            headers.insert(header::HOST, host.parse().unwrap());
        }
        headers
    }

    #[test]
    fn address_allowed_matches_networks() {
        let nets: Vec<ipnet::IpNet> = ["10.19.2.0/24", "127.0.0.1/32"]
            .iter()
            .map(|net| net.parse().unwrap())
            .collect();
        assert!(address_allowed(&nets, "10.19.2.83".parse().unwrap()));
        assert!(address_allowed(&nets, "127.0.0.1".parse().unwrap()));
        assert!(!address_allowed(&nets, "10.19.3.1".parse().unwrap()));
    }

    #[test]
    fn normalize_unwraps_v4_mapped() {
        let mapped: std::net::IpAddr = "::ffff:10.19.2.83".parse().unwrap();
        assert_eq!(normalize(mapped).to_string(), "10.19.2.83");
    }

    #[test]
    fn same_origin_accepts_matching() {
        assert!(same_origin(
            &headers(Some("https://panel:8443"), Some("panel:8443")),
            &"/".parse().unwrap(),
            None,
        ));
    }

    fn view() -> RelayView {
        RelayView {
            name: "t0".into(),
            listen: "127.0.0.1:18080".into(),
            target: "127.0.0.1:18081".into(),
            service: Service::Running,
            port_open: Some(true),
            active: Some(0),
            total: Some(0),
            destination: state::Destination::NoData,
            stale: false,
            inbound_tls: None,
            outbound_tls: None,
            max_connections: Some(1),
            cert_note: None,
        }
    }

    #[test]
    fn observer_sees_log_link() {
        let html = row(&view(), Role::Observer, None);
        assert!(html.contains("href=\"/log/t0\""));
        assert!(!html.contains("action=\"/action\""));
    }

    #[test]
    fn operator_sees_log_and_controls() {
        let html = row(&view(), Role::Operator, Some("rev"));
        assert!(html.contains("href=\"/log/t0\""));
        assert!(html.contains("action=\"/port\""));
        assert!(html.contains("action=\"/action\""));
    }

    #[test]
    fn same_origin_uses_authority_without_host() {
        let uri: axum::http::Uri = "https://panel:8443/save".parse().unwrap();
        assert!(same_origin(
            &headers(Some("https://panel:8443"), None),
            &uri,
            None,
        ));
    }

    #[test]
    fn same_origin_rejects_foreign() {
        assert!(!same_origin(
            &headers(Some("https://evil"), Some("panel:8443")),
            &"/".parse().unwrap(),
            None,
        ));
    }

    #[test]
    fn same_origin_allows_missing_origin() {
        assert!(same_origin(
            &headers(None, Some("panel:8443")),
            &"/".parse().unwrap(),
            None,
        ));
    }

    #[test]
    fn same_origin_requires_host() {
        assert!(!same_origin(
            &headers(Some("https://panel"), None),
            &"/".parse().unwrap(),
            None,
        ));
    }

    #[test]
    fn encodes_flash() {
        assert_eq!(flash_location("a b&c", false), "/?msg=a%20b%26c");
        assert_eq!(flash_location("x", true), "/?err=x");
    }

    fn form() -> SaveForm {
        SaveForm {
            relay: "r".into(),
            revision: "rev".into(),
            listen: "10.0.13.5:8080".into(),
            upstream: "10.0.13.6:9090".into(),
            allow: "10.0.13.0/24\n\n 10.1.0.0/16 ".into(),
            max_connections: "10".into(),
            backlog: "5".into(),
            eof_grace_seconds: "1".into(),
            connect_timeout_seconds: "2".into(),
            verbose_payload_logging: Some("1".into()),
            inbound_mode: "none".into(),
            inbound_cert: String::new(),
            inbound_key: String::new(),
            inbound_ca: String::new(),
            outbound_mode: "none".into(),
            outbound_ca: String::new(),
            outbound_name: String::new(),
            outbound_cert: String::new(),
            outbound_key: String::new(),
        }
    }

    #[test]
    fn builds_settings() {
        let settings = build_settings(&form()).unwrap();
        assert_eq!(settings.listen, "10.0.13.5:8080");
        assert_eq!(settings.allow, vec!["10.0.13.0/24", "10.1.0.0/16"]);
        assert!(settings.verbose_payload_logging);
    }

    #[test]
    fn rejects_bad_addresses() {
        let mut bad = form();
        bad.listen = "localhost:1".into();
        assert!(build_settings(&bad).unwrap_err().contains("IPv4"));
        let mut bad = form();
        bad.upstream = "10.0.13.6".into();
        assert!(build_settings(&bad).is_err());
        let mut bad = form();
        bad.allow = "10.0.0.0/33".into();
        assert!(build_settings(&bad).unwrap_err().contains("allow"));
    }

    #[test]
    fn builds_tls_settings() {
        let mut form = form();
        form.verbose_payload_logging = None;
        form.inbound_mode = "mtls".into();
        form.inbound_cert = "/etc/socat-rust/tls/s.crt".into();
        form.inbound_key = "/etc/socat-rust/tls/s.key".into();
        form.inbound_ca = "/etc/socat-rust/tls/c.crt".into();
        form.outbound_mode = "tls".into();
        form.outbound_ca = "/etc/socat-rust/tls/u.crt".into();
        form.outbound_name = "up.example".into();
        let settings = build_settings(&form).unwrap();
        assert_eq!(
            settings.inbound_tls.unwrap().client_ca.as_deref(),
            Some("/etc/socat-rust/tls/c.crt")
        );
        assert_eq!(settings.outbound_tls.unwrap().server_name, "up.example");
    }

    #[test]
    fn tls_requires_paths_and_no_verbose() {
        let mut form = form();
        form.inbound_mode = "tls".into();
        assert!(build_settings(&form).unwrap_err().contains("сертификат"));
        form.inbound_cert = "/etc/socat-rust/tls/s.crt".into();
        form.inbound_key = "/etc/socat-rust/tls/s.key".into();
        assert!(
            build_settings(&form)
                .unwrap_err()
                .contains("подробный журнал")
        );
        form.verbose_payload_logging = None;
        assert!(build_settings(&form).is_ok());
        form.outbound_mode = "tls".into();
        assert!(build_settings(&form).unwrap_err().contains("CA"));
    }

    #[test]
    fn rejects_out_of_range_numbers() {
        let mut bad = form();
        bad.max_connections = "0".into();
        assert!(build_settings(&bad).is_err());
        let mut bad = form();
        bad.backlog = "70000".into();
        assert!(build_settings(&bad).is_err());
        let mut bad = form();
        bad.eof_grace_seconds = "x".into();
        assert!(build_settings(&bad).is_err());
    }

    #[test]
    fn escapes_html() {
        assert_eq!(
            escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }
}

pub(crate) fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        page(
            "Недостаточно прав",
            "<main><p class=\"bad\">Изменение настроек доступно роли admin.</p>\
<p><a href=\"/\">Назад</a></p></main>",
        ),
    )
        .into_response()
}

fn cert_state(path: &str) -> String {
    let path = path.trim();
    if path.is_empty() {
        return String::new();
    }
    let check = |seconds: &str| {
        std::process::Command::new("openssl")
            .args(["x509", "-noout", "-checkend", seconds, "-in", path])
            .output()
            .map(|output| output.status.success())
    };
    let date = std::process::Command::new("openssl")
        .args(["x509", "-noout", "-enddate", "-in", path])
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .unwrap_or_default();
    match check("0") {
        Ok(false) => format!(
            "<div class=\"hint bad\">сертификат истёк: {}</div>",
            escape(&date)
        ),
        Ok(true) => match check("2592000") {
            Ok(false) => format!(
                "<div class=\"hint warn\">сертификат истекает меньше чем через 30 дней: {}</div>",
                escape(&date)
            ),
            _ => format!("<div class=\"hint\">{}</div>", escape(&date)),
        },
        Err(_) => "<div class=\"hint\">срок сертификата не прочитан</div>".into(),
    }
}

fn options(values: &[(&str, &str)], current: &str) -> String {
    values
        .iter()
        .map(|(value, label)| {
            format!(
                "<option value=\"{value}\"{}>{label}</option>",
                if *value == current { " selected" } else { "" }
            )
        })
        .collect()
}

#[allow(clippy::result_large_err)]
fn relay_or_redirect(app: &App, name: &str) -> Result<state::RawRelay, Response> {
    let relays = state::load_relays(&app.config.relays_config).map_err(|error| {
        redirect(&flash_location(
            &format!("Конфигурация не прочитана: {error:#}"),
            true,
        ))
    })?;
    relays
        .into_iter()
        .find(|relay| relay.name == name)
        .ok_or_else(|| {
            redirect(&flash_location(
                &format!("Неизвестный профиль: {name}"),
                true,
            ))
        })
}

async fn edit_form(
    State(app): State<Shared>,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Query(flash): Query<Flash>,
) -> Response {
    let session = match auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if !session.role.at_least(Role::Admin) {
        return forbidden();
    }
    let relay = match relay_or_redirect(&app, &name) {
        Ok(relay) => relay,
        Err(response) => return response,
    };
    let revision = match helper::revision(&app.config.relays_config) {
        Ok(revision) => revision,
        Err(error) => {
            return redirect(&flash_location(
                &format!("Конфигурация не прочитана: {error:#}"),
                true,
            ));
        }
    };
    let allow = relay.allow.join("\n");
    page(
        &format!("Настройка {}", relay.name),
        &format!(
            "<header><h1>Настройка {name}</h1><a class=\"who\" href=\"/\">Состояние</a>\
<span class=\"spacer\"></span><span class=\"who\">{user} · {role}</span></header>\
<main>{flash}{panel_cert}<form class=\"edit\" method=\"post\" action=\"/save\">\
<input type=\"hidden\" name=\"revision\" value=\"{revision}\">\
<input type=\"hidden\" name=\"relay\" value=\"{name}\">\
<label for=\"listen\">Адрес прослушивания</label>\
<input id=\"listen\" name=\"listen\" type=\"text\" value=\"{listen}\" required>\
<div class=\"hint\">IPv4:порт, например 10.0.13.5:8080</div>\
<label for=\"upstream\">Адрес назначения</label>\
<input id=\"upstream\" name=\"upstream\" type=\"text\" value=\"{upstream}\" required>\
<div class=\"hint\">IPv4:порт; DNS-имя не поддерживается</div>\
<label for=\"allow\">Разрешённые сети</label>\
<textarea id=\"allow\" name=\"allow\" placeholder=\"по одной сети в строке\">{allow}</textarea>\
<div class=\"hint\">Пусто — без ограничения. Формат CIDR, например 10.0.13.0/24</div>\
<div class=\"row\"><div><label for=\"max_connections\">Лимит соединений</label>\
<input id=\"max_connections\" name=\"max_connections\" type=\"number\" min=\"1\" max=\"100000\" value=\"{max_connections}\" required></div>\
<div><label for=\"backlog\">Очередь подключений</label>\
<input id=\"backlog\" name=\"backlog\" type=\"number\" min=\"1\" max=\"65535\" value=\"{backlog}\" required></div></div>\
<div class=\"row\"><div><label for=\"eof_grace_seconds\">Задержка EOF, с</label>\
<input id=\"eof_grace_seconds\" name=\"eof_grace_seconds\" type=\"number\" min=\"0\" max=\"3600\" value=\"{eof}\" required></div>\
<div><label for=\"connect_timeout_seconds\">Таймаут соединения, с</label>\
<input id=\"connect_timeout_seconds\" name=\"connect_timeout_seconds\" type=\"number\" min=\"0\" max=\"3600\" value=\"{timeout}\" required></div></div>\
<fieldset><legend>TLS</legend>\
<div class=\"hint\">Сквозная передача — оба направления «нет»: TLS завершают клиент и назначение, панель видит только байты.</div>\
<label for=\"inbound_mode\">Входящее направление</label>\
<select id=\"inbound_mode\" name=\"inbound_mode\">{inbound_options}</select>\
<label for=\"inbound_cert\">Сертификат сервера</label>\
<input id=\"inbound_cert\" name=\"inbound_cert\" type=\"text\" value=\"{inbound_cert}\" placeholder=\"/etc/socat-rust/tls/server.crt\">{inbound_state}\
<label for=\"inbound_key\">Ключ сервера</label>\
<input id=\"inbound_key\" name=\"inbound_key\" type=\"text\" value=\"{inbound_key}\" placeholder=\"/etc/socat-rust/tls/server.key\">\
<label for=\"inbound_ca\">CA клиентских сертификатов (mTLS)</label>\
<input id=\"inbound_ca\" name=\"inbound_ca\" type=\"text\" value=\"{inbound_ca}\" placeholder=\"/etc/socat-rust/tls/clients.crt\">\
<label for=\"outbound_mode\">Исходящее направление</label>\
<select id=\"outbound_mode\" name=\"outbound_mode\">{outbound_options}</select>\
<label for=\"outbound_ca\">CA назначения</label>\
<input id=\"outbound_ca\" name=\"outbound_ca\" type=\"text\" value=\"{outbound_ca}\" placeholder=\"/etc/socat-rust/tls/upstream.crt\">\
<label for=\"outbound_name\">Имя в сертификате назначения</label>\
<input id=\"outbound_name\" name=\"outbound_name\" type=\"text\" value=\"{outbound_name}\">\
<label for=\"outbound_cert\">Клиентский сертификат (необязательно)</label>\
<input id=\"outbound_cert\" name=\"outbound_cert\" type=\"text\" value=\"{outbound_cert}\">\
<label for=\"outbound_key\">Ключ клиентского сертификата</label>\
<input id=\"outbound_key\" name=\"outbound_key\" type=\"text\" value=\"{outbound_key}\">\
</fieldset>\
<label class=\"check\"><input type=\"checkbox\" name=\"verbose_payload_logging\" value=\"1\"{verbose}>Подробный журнал трафика</label>\
<button type=\"submit\">Сохранить</button></form></main>",
            name = escape(&relay.name),
            user = escape(&session.user),
            role = session.role.as_str(),
            flash = flash_banner(&flash),
            panel_cert = panel_cert_banner(&app.config.tls_certificate),
            revision = escape(&revision),
            listen = escape(&relay.listen),
            upstream = escape(relay.upstream.as_deref().unwrap_or("")),
            allow = escape(&allow),
            max_connections = relay.max_connections.unwrap_or(1),
            backlog = relay.backlog,
            eof = relay.eof_grace_seconds,
            timeout = relay.connect_timeout_seconds,
            verbose = if relay.verbose_payload_logging { " checked" } else { "" },
            inbound_options = options(
                &[("none", "нет"), ("tls", "TLS"), ("mtls", "mTLS")],
                relay.inbound_tls.as_ref().map(|tls| tls.mode.as_deref().unwrap_or("tls")).unwrap_or("none"),
            ),
            outbound_options = options(
                &[("none", "нет"), ("tls", "TLS")],
                relay.outbound_tls.as_ref().map(|tls| tls.mode.as_deref().unwrap_or("tls")).unwrap_or("none"),
            ),
            inbound_cert = escape(relay.inbound_tls.as_ref().map(|tls| tls.certificate.as_str()).unwrap_or("")),
            inbound_key = escape(relay.inbound_tls.as_ref().map(|tls| tls.private_key.as_str()).unwrap_or("")),
            inbound_ca = escape(relay.inbound_tls.as_ref().and_then(|tls| tls.client_ca.as_deref()).unwrap_or("")),
            inbound_state = cert_state(relay.inbound_tls.as_ref().map(|tls| tls.certificate.as_str()).unwrap_or("")),
            outbound_ca = escape(relay.outbound_tls.as_ref().map(|tls| tls.ca_file.as_str()).unwrap_or("")),
            outbound_name = escape(relay.outbound_tls.as_ref().map(|tls| tls.server_name.as_str()).unwrap_or("")),
            outbound_cert = escape(relay.outbound_tls.as_ref().and_then(|tls| tls.certificate.as_deref()).unwrap_or("")),
            outbound_key = escape(relay.outbound_tls.as_ref().and_then(|tls| tls.private_key.as_deref()).unwrap_or("")),
        ),
    )
    .into_response()
}

#[derive(Deserialize)]
struct SaveForm {
    relay: String,
    revision: String,
    listen: String,
    upstream: String,
    #[serde(default)]
    allow: String,
    max_connections: String,
    backlog: String,
    eof_grace_seconds: String,
    connect_timeout_seconds: String,
    #[serde(default)]
    verbose_payload_logging: Option<String>,
    #[serde(default)]
    inbound_mode: String,
    #[serde(default)]
    inbound_cert: String,
    #[serde(default)]
    inbound_key: String,
    #[serde(default)]
    inbound_ca: String,
    #[serde(default)]
    outbound_mode: String,
    #[serde(default)]
    outbound_ca: String,
    #[serde(default)]
    outbound_name: String,
    #[serde(default)]
    outbound_cert: String,
    #[serde(default)]
    outbound_key: String,
}

fn absolute(value: &str, field: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("{field}: путь не задан"));
    }
    if !std::path::Path::new(value).is_absolute() {
        return Err(format!("{field}: нужен абсолютный путь"));
    }
    Ok(value.to_owned())
}

fn tls_settings(
    form: &SaveForm,
) -> Result<(Option<helper::InboundTls>, Option<helper::OutboundTls>), String> {
    let inbound = match form.inbound_mode.as_str() {
        "" | "none" => None,
        "tls" | "mtls" => {
            let client_ca = if form.inbound_mode == "mtls" {
                Some(absolute(&form.inbound_ca, "CA клиентских сертификатов")?)
            } else {
                None
            };
            Some(helper::InboundTls {
                certificate: absolute(&form.inbound_cert, "сертификат входящего TLS")?,
                private_key: absolute(&form.inbound_key, "ключ входящего TLS")?,
                client_ca,
                handshake_timeout_seconds: 10,
            })
        }
        other => return Err(format!("режим входящего TLS: {other}")),
    };
    let outbound = match form.outbound_mode.as_str() {
        "" | "none" => None,
        "tls" => Some(helper::OutboundTls {
            ca_file: absolute(&form.outbound_ca, "CA исходящего TLS")?,
            server_name: {
                let name = form.outbound_name.trim();
                if name.is_empty() {
                    return Err("server_name исходящего TLS пуст".into());
                }
                name.to_owned()
            },
            certificate: if form.outbound_cert.trim().is_empty() {
                None
            } else {
                Some(absolute(&form.outbound_cert, "клиентский сертификат")?)
            },
            private_key: if form.outbound_key.trim().is_empty() {
                None
            } else {
                Some(absolute(
                    &form.outbound_key,
                    "ключ клиентского сертификата",
                )?)
            },
            handshake_timeout_seconds: 10,
        }),
        other => return Err(format!("режим исходящего TLS: {other}")),
    };
    if (inbound.is_some() || outbound.is_some()) && form.verbose_payload_logging.is_some() {
        return Err("для TLS подробный журнал трафика недоступен".into());
    }
    Ok((inbound, outbound))
}

fn number<T>(value: &str, field: &str, min: T, max: T) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display,
{
    let parsed: T = value
        .trim()
        .parse()
        .map_err(|_| format!("{field}: ожидается число"))?;
    if parsed < min || parsed > max {
        return Err(format!("{field}: вне диапазона {min}..{max}"));
    }
    Ok(parsed)
}

fn build_settings(form: &SaveForm) -> Result<helper::Settings, String> {
    let listen: std::net::SocketAddr = form
        .listen
        .trim()
        .parse()
        .map_err(|_| "адрес прослушивания: ожидается IPv4:порт".to_owned())?;
    if !listen.ip().is_ipv4() {
        return Err("адрес прослушивания должен быть IPv4".into());
    }
    let upstream: std::net::SocketAddr = form
        .upstream
        .trim()
        .parse()
        .map_err(|_| "адрес назначения: ожидается IPv4:порт".to_owned())?;
    if !upstream.ip().is_ipv4() {
        return Err("адрес назначения должен быть IPv4".into());
    }
    let mut allow = Vec::new();
    for line in form.allow.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        line.parse::<ipnet::IpNet>()
            .map_err(|_| format!("сеть allow: {line}"))?;
        allow.push(line.to_owned());
    }
    let (inbound, outbound) = tls_settings(form)?;
    Ok(helper::Settings {
        listen: listen.to_string(),
        upstream: upstream.to_string(),
        allow,
        max_connections: number(&form.max_connections, "лимит соединений", 1usize, 100_000)?,
        backlog: number(&form.backlog, "очередь", 1u32, 65_535)?,
        eof_grace_seconds: number(&form.eof_grace_seconds, "задержка EOF", 0u64, 3600)?,
        connect_timeout_seconds: number(&form.connect_timeout_seconds, "таймаут", 0u64, 3600)?,
        verbose_payload_logging: form.verbose_payload_logging.is_some(),
        inbound_tls: inbound,
        outbound_tls: outbound,
    })
}

async fn save(
    State(app): State<Shared>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    Form(form): Form<SaveForm>,
) -> Response {
    let session = match auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if !session.role.at_least(Role::Admin) {
        return forbidden();
    }
    let edit = format!("/edit/{}", encode(&form.relay));
    if !same_origin(&headers, &uri, app.config.public_origin.as_deref()) {
        return redirect(&format!(
            "{edit}?err={}",
            encode("Запрос с чужого источника")
        ));
    }
    let settings = match build_settings(&form) {
        Ok(settings) => settings,
        Err(message) => return redirect(&format!("{edit}?err={}", encode(&message))),
    };
    let timeout = Duration::from_millis(app.config.command_timeout_ms.max(35_000));
    match helper::save(
        &app.config.helper_socket,
        &form.relay,
        &session.user,
        &form.revision,
        &settings,
        timeout,
    )
    .await
    {
        Ok(answer) if answer.ok => redirect(&flash_location(
            &format!("{}: {}", form.relay, answer.message),
            false,
        )),
        Ok(answer) => redirect(&format!(
            "{edit}?err={}",
            encode(&format!("{}: {}", form.relay, answer.message))
        )),
        Err(error) => redirect(&format!(
            "{edit}?err={}",
            encode(&format!("{}: {error:#}", form.relay))
        )),
    }
}
