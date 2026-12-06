use crate::config::Role;
use crate::helper;
use crate::web::{Shared, escape, flash_location, forbidden, page, redirect, same_origin};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Form, Multipart, Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use firewall_protocol::{
    AuditRecord, FirewallCommand, FirewallResult, FirewallRule, FirewallStatus, MAX_IPTABLES_INPUT,
    MAX_RULES, PortRange, RuleAction, RuleFamily, RuleHook, RuleProtocol, RuleSourceTable,
    convert_iptables_save, strip_iptables_interfaces,
};
use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize, Default)]
struct Flash {
    msg: Option<String>,
    err: Option<String>,
}

#[derive(Deserialize)]
struct RuleForm {
    csrf: String,
    id: String,
    order: String,
    hook: String,
    family: String,
    protocol: String,
    source: String,
    destination: String,
    port_start: String,
    port_end: String,
    #[serde(default)]
    interface: String,
    action: String,
    #[serde(default)]
    comment: String,
}

const MAX_IMPORT_BODY: usize = MAX_IPTABLES_INPUT + 64 * 1024;

#[derive(Default)]
struct IptablesImportFields {
    csrf: Option<String>,
    family: Option<String>,
    rules_text: Option<String>,
    rules_file: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct ToggleForm {
    csrf: String,
    id: String,
    enabled: bool,
}

#[derive(Deserialize)]
struct DeleteForm {
    csrf: String,
    id: String,
}

#[derive(Deserialize)]
struct DraftForm {
    csrf: String,
    expected_revision: String,
    draft_revision: String,
}

#[derive(Deserialize)]
struct ApplyForm {
    csrf: String,
    expected_revision: String,
    request_id: String,
    draft_revision: String,
}

#[derive(Deserialize)]
struct PendingForm {
    csrf: String,
    operation_id: String,
    revision: String,
}

#[derive(Deserialize)]
struct SourcePreviewForm {
    csrf: String,
    expected_revision: String,
    contents: String,
}

#[derive(Deserialize)]
struct SourceApplyForm {
    csrf: String,
    expected_revision: String,
    preview_revision: String,
    contents: String,
    #[serde(default)]
    auto_rollback: Option<bool>,
    #[serde(default)]
    rollback_option_present: Option<String>,
}

#[derive(Deserialize)]
struct SourceRuleAddForm {
    csrf: String,
    expected_revision: String,
    contents: String,
    direction: String,
    protocol: String,
    rule_action: String,
    #[serde(default)]
    rule_comment: String,
    #[serde(default)]
    source_address: String,
    #[serde(default)]
    destination_address: String,
    #[serde(default)]
    source_port: String,
    #[serde(default)]
    destination_port: String,
    #[serde(default)]
    input_interface: String,
    #[serde(default)]
    output_interface: String,
    #[serde(default)]
    owner_uid: String,
    #[serde(default)]
    dnat: bool,
    #[serde(default)]
    dnat_address: String,
    #[serde(default)]
    dnat_port: String,
    #[serde(default)]
    snat: bool,
    #[serde(default)]
    snat_address: String,
    #[serde(default)]
    snat_port: String,
}

#[derive(Deserialize)]
struct SourceRevisionForm {
    csrf: String,
    revision: String,
}

const MAX_NFT_SOURCE_FORM_BODY: usize = 4 * 1024 * 1024;
const MAX_NFT_SOURCE_BYTES: usize = 1_000_000;

#[derive(Deserialize)]
struct ConfirmPath {
    operation_id: String,
}

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/firewall", get(view))
        .route("/firewall/rule", post(add_rule))
        .route(
            "/firewall/import-iptables",
            post(import_iptables).layer(DefaultBodyLimit::max(MAX_IMPORT_BODY)),
        )
        .route("/firewall/toggle", post(toggle_rule))
        .route("/firewall/delete", post(delete_rule))
        .route("/firewall/preview", post(preview))
        .route("/firewall/apply", post(apply))
        .route("/firewall/confirm/{operation_id}", get(confirm_page))
        .route("/firewall/confirm", post(confirm))
        .route("/firewall/rollback", post(rollback))
        .route(
            "/firewall/source/preview",
            post(source_preview).layer(DefaultBodyLimit::max(MAX_NFT_SOURCE_FORM_BODY)),
        )
        .route(
            "/firewall/source/add-rule",
            post(source_add_rule).layer(DefaultBodyLimit::max(MAX_NFT_SOURCE_FORM_BODY)),
        )
        .route(
            "/firewall/source/apply",
            post(source_apply).layer(DefaultBodyLimit::max(MAX_NFT_SOURCE_FORM_BODY)),
        )
        .route("/firewall/source/confirm", post(source_confirm))
        .route("/firewall/source/rollback", post(source_rollback))
}

fn flash_markup(flash: &Flash) -> String {
    if let Some(message) = &flash.msg {
        format!("<p class=\"flash ok\">{}</p>", escape(message))
    } else if let Some(message) = &flash.err {
        format!("<p class=\"flash err\">{}</p>", escape(message))
    } else {
        String::new()
    }
}

fn nav(user: &str, role: Role) -> String {
    format!(
        "<header><h1>Межсетевой экран</h1><a class=\"who\" href=\"/\">Профили</a>\
<a class=\"who\" href=\"/history\">Журнал</a><span class=\"spacer\"></span>\
<span class=\"who\">{user} · {role}</span>\
<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"\">\
<button class=\"link\" type=\"submit\">Выйти</button></form></header>",
        user = escape(user),
        role = role.as_str(),
    )
}

fn hidden_csrf(csrf: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        escape(csrf)
    )
}

fn status_badges(status: &FirewallStatus) -> String {
    let write = if status.writable {
        "<span class=\"badge ok\">запись доступна</span>"
    } else {
        "<span class=\"badge bad\">только просмотр</span>"
    };
    let compatible = if status.compatible {
        "<span class=\"badge ok\">helper совместим</span>"
    } else {
        "<span class=\"badge bad\">helper/nft недоступен</span>"
    };
    let pending = status.pending.as_ref().map_or_else(String::new, |pending| {
        let remaining = pending.deadline_unix - chrono::Utc::now().timestamp();
        format!(
            "<span class=\"badge warn\">ждёт подтверждения: {} с</span>",
            remaining.max(0)
        )
    });
    format!("{write} {compatible} {pending}")
}

fn emergency_banner(message: Option<&str>) -> String {
    message.map_or_else(String::new, |message| {
        format!(
            "<p class=\"flash err\" role=\"alert\">Firewall приостановлен: {}</p>",
            escape(message)
        )
    })
}

fn rule_row(rule: &FirewallRule, csrf: &str, can_edit: bool) -> String {
    let actions = if can_edit {
        format!(
            "<form method=\"post\" action=\"/firewall/toggle\">{}<input type=\"hidden\" name=\"id\" value=\"{}\">\
<input type=\"hidden\" name=\"enabled\" value=\"{}\"><button type=\"submit\">{}</button></form>\
<form method=\"post\" action=\"/firewall/delete\">{}<input type=\"hidden\" name=\"id\" value=\"{}\">\
<button type=\"submit\">Удалить</button></form>",
            hidden_csrf(csrf),
            escape(&rule.id),
            if rule.enabled { "false" } else { "true" },
            if rule.enabled {
                "Выключить"
            } else {
                "Включить"
            },
            hidden_csrf(csrf),
            escape(&rule.id),
        )
    } else {
        String::new()
    };
    let ports = if rule.destination_port.start == rule.destination_port.end {
        rule.destination_port.start.to_string()
    } else {
        format!(
            "{}-{}",
            rule.destination_port.start, rule.destination_port.end
        )
    };
    let mut match_details = vec![format!(
        "{source} → {destination}:{ports}",
        source = escape(&rule.source),
        destination = escape(&rule.destination),
    )];
    if !rule.additional_destination_ports.is_empty() {
        match_details.push(format!(
            "dports {}",
            rule.additional_destination_ports
                .iter()
                .map(|port| escape(&format!("{}-{}", port.start, port.end)))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if !rule.source_ports.is_empty() {
        match_details.push(format!(
            "sports {}",
            rule.source_ports
                .iter()
                .map(|port| escape(&format!("{}-{}", port.start, port.end)))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if !rule.connection_states.is_empty() {
        match_details.push(format!(
            "ct {}",
            rule.connection_states
                .iter()
                .map(|state| state.label())
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if let Some(icmp_type) = &rule.icmp_type {
        match_details.push(format!("icmp {icmp_type}"));
    }
    if let Some(reject_with) = &rule.reject_with {
        match_details.push(format!("reject-with {reject_with}"));
    }
    let interface = match (&rule.interface, &rule.output_interface) {
        (None, None) => "любой".to_owned(),
        (Some(input), None) => escape(input),
        (None, Some(output)) => format!("out {}", escape(output)),
        (Some(input), Some(output)) => format!("in {} / out {}", escape(input), escape(output)),
    };
    format!(
        "<tr><td>{order}</td><td class=\"mono\">{id}</td><td>{hook}</td><td>{family}</td>\
<td>{protocol}</td><td class=\"mono\">{match_details}</td>\
<td class=\"mono\">{interface}</td><td class=\"{class}\">{action}</td>\
<td>{comment}</td><td class=\"actions\">{actions}</td></tr>",
        order = rule.order,
        id = escape(&rule.id),
        hook = rule.hook.label(),
        family = rule.family.label(),
        protocol = rule.protocol.label(),
        match_details = match_details.join("<br>"),
        interface = interface,
        class = if rule.action == RuleAction::Allow {
            "ok"
        } else {
            "bad"
        },
        action = rule.action.label(),
        comment = escape(&rule.comment),
    )
}

fn audit_rows(entries: &[AuditRecord]) -> String {
    if entries.is_empty() {
        return "<p class=\"empty\">Аудит firewall пока пуст.</p>".into();
    }
    let rows: String = entries
        .iter()
        .map(|entry| {
            format!(
                "<tr><td class=\"mono\">{time}</td><td>{author}</td><td>{operation}</td>\
<td class=\"mono\">{previous}</td><td class=\"mono\">{new}</td><td>{result}</td>\
<td class=\"{class}\">{confirmed}</td><td>{reason}</td></tr>",
                time = escape(&entry.time),
                author = escape(&entry.author),
                operation = escape(&entry.operation),
                previous = escape(entry.previous_revision.as_deref().unwrap_or("нет")),
                new = escape(entry.new_revision.as_deref().unwrap_or("нет")),
                result = escape(&entry.result),
                class = if entry.confirmed { "ok" } else { "warn" },
                confirmed = if entry.confirmed { "да" } else { "нет" },
                reason = escape(&entry.reason),
            )
        })
        .collect();
    format!(
        "<h2>Аудит</h2><table><thead><tr><th>Время</th><th>Автор</th><th>Операция</th>\
<th>Было</th><th>Стало</th><th>Результат</th><th>Подтверждено</th><th>Причина</th>\
</tr></thead><tbody>{rows}</tbody></table>"
    )
}

fn add_form(csrf: &str, forward_enabled: bool) -> String {
    let forward_option = if forward_enabled {
        "<option value=\"forward\">FORWARD</option>"
    } else {
        ""
    };
    format!(
        "<h2>Добавить правило</h2><form class=\"edit\" method=\"post\" action=\"/firewall/rule\">\
{h}<div class=\"row\"><div><label>ID</label><input name=\"id\" required pattern=\"[A-Za-z0-9_.:-]+\" maxlength=\"64\"></div>\
<div><label>Порядок</label><input name=\"order\" type=\"number\" min=\"1\" max=\"{max_rules}\" required></div></div>\
<div class=\"row\"><div><label>Hook</label><select name=\"hook\"><option value=\"input\">INPUT</option><option value=\"output\">OUTPUT</option>{forward}</select></div>\
<div><label>Семейство</label><select name=\"family\"><option value=\"ipv4\">IPv4</option><option value=\"ipv6\">IPv6</option></select></div>\
<div><label>Протокол</label><select name=\"protocol\"><option value=\"tcp\">TCP</option><option value=\"udp\">UDP</option></select></div></div>\
<label>Источник CIDR</label><input name=\"source\" placeholder=\"10.19.2.0/24\" required>\
<label>Назначение CIDR</label><input name=\"destination\" placeholder=\"10.0.100.8/32\" required>\
<div class=\"row\"><div><label>Порт с</label><input name=\"port_start\" type=\"number\" min=\"1\" max=\"65535\" required></div>\
<div><label>Порт по</label><input name=\"port_end\" type=\"number\" min=\"1\" max=\"65535\" required></div></div>\
<label>Интерфейс (для FORWARD — входной)</label><input name=\"interface\" maxlength=\"15\" placeholder=\"ens18.100\">\
<label>Действие</label><select name=\"action\"><option value=\"allow\">allow</option><option value=\"drop\">drop</option></select>\
<label>Комментарий</label><input name=\"comment\" maxlength=\"512\">\
<button type=\"submit\">Добавить</button></form>",
        h = hidden_csrf(csrf),
        forward = forward_option,
        max_rules = MAX_RULES,
    )
}

fn iptables_import_form(csrf: &str) -> String {
    format!(
        "<section><h2>Конвертировать iptables-save</h2><p class=\"muted\">Загрузите файл с выводом iptables-save или ip6tables-save либо вставьте текст. IP-адреса и сети, TCP/UDP-порты источника и назначения, multiport, conntrack state, ICMP type и reject-with сохраняются; ограничения по старым именам интерфейсов снимаются. Явные ACCEPT/DROP/REJECT сохраняют свои действия. Базовые nft-цепочки получают политику accept независимо от старой политики iptables. Неподдерживаемые условия и таблицы показываются в отчёте со строками. Импорт создаёт только черновик и предварительную проверку; правила не применяются автоматически.</p><form class=\"edit\" method=\"post\" action=\"/firewall/import-iptables\" enctype=\"multipart/form-data\">{csrf}<label>Семейство исходных правил</label><select name=\"family\"><option value=\"ipv4\">IPv4</option><option value=\"ipv6\">IPv6</option></select><label>Файл правил</label><input name=\"rules_file\" type=\"file\" accept=\".rules,.txt,.v4,.v6,text/plain\"><p class=\"hint\">Файл в UTF-8, не больше {} KiB. BOM допускается.</p><label>Или текст iptables-save</label><textarea name=\"rules_text\" rows=\"16\" maxlength=\"{max_input}\" placeholder=\"*filter\n:INPUT ACCEPT [0:0]\n...\" spellcheck=\"false\"></textarea><button type=\"submit\">Конвертировать в черновик</button></form></section>",
        MAX_IPTABLES_INPUT / 1024,
        csrf = hidden_csrf(csrf),
        max_input = MAX_IPTABLES_INPUT,
    )
}

fn page_body(status: &FirewallStatus, csrf: &str, can_edit: bool, flash_html: &str) -> String {
    if status.nft_source.revision.is_some() || status.nft_source.error.is_some() {
        let interfaces = system_interface_names();
        let users = local_system_users();
        return nft_source_page_body(
            status,
            csrf,
            can_edit,
            flash_html,
            None,
            &interfaces,
            &users,
        );
    }
    let confirmed = status.confirmed_revision.as_deref().unwrap_or("нет");
    let expected_revision = status.confirmed_revision.as_deref().unwrap_or("none");
    let rows: String = if status.draft.rules.is_empty() {
        "<tr><td colspan=\"10\" class=\"empty\">Правил нет: политика не ограничивает трафик.</td></tr>".into()
    } else {
        status
            .draft
            .rules
            .iter()
            .map(|rule| rule_row(rule, csrf, can_edit))
            .collect()
    };
    let preview = status.preview.as_ref().map_or_else(String::new, |preview| {
        format!(
            "<section><h2>Предварительная проверка</h2>\
<p>Добавлено: {added}; изменено: {changed}; удалено: {removed}</p>\
{changes}{warnings}<details><summary>Сгенерированный nft</summary><pre class=\"log\">{nft}</pre></details></section>",
            added = preview.diff.added.len(),
            changed = preview.diff.changed.len(),
            removed = preview.diff.removed.len(),
            changes = if preview.diff.added.is_empty()
                && preview.diff.changed.is_empty()
                && preview.diff.removed.is_empty()
            {
                String::new()
            } else {
                format!(
                    "<ul>{}{}{}</ul>",
                    preview
                        .diff
                        .added
                        .iter()
                        .map(|line| format!("<li class=\"ok\">+ {}</li>", escape(line)))
                        .collect::<String>(),
                    preview
                        .diff
                        .changed
                        .iter()
                        .map(|line| format!("<li class=\"warn\">~ {}</li>", escape(line)))
                        .collect::<String>(),
                    preview
                        .diff
                        .removed
                        .iter()
                        .map(|line| format!("<li class=\"bad\">− {}</li>", escape(line)))
                        .collect::<String>(),
                )
            },
            warnings = preview
                .warnings
                .iter()
                .map(|warning| format!("<p class=\"flash warn\">{}</p>", escape(warning)))
                .collect::<String>(),
            nft = escape(&preview.nft),
        )
    });
    let actions = if can_edit && status.writable {
        let apply = status.preview.as_ref().map_or_else(String::new, |preview| {
            format!(
                "<form method=\"post\" action=\"/firewall/apply\" target=\"_blank\" rel=\"noopener\" onsubmit=\"return confirm('Применить политику с автоматическим откатом через 120 секунд?')\">{h}\
<input type=\"hidden\" name=\"expected_revision\" value=\"{expected}\">\
<input type=\"hidden\" name=\"request_id\" value=\"{request_id}\">\
<input type=\"hidden\" name=\"draft_revision\" value=\"{draft_revision}\">\
<button type=\"submit\">Применить на 120 секунд</button></form>",
                h = hidden_csrf(csrf),
                expected = escape(expected_revision),
                request_id = escape(&preview.request_id),
                draft_revision = escape(&preview.draft_revision),
            )
        });
        format!(
            "<section><h2>Применение</h2>\
<form method=\"post\" action=\"/firewall/preview\">{h}\
<input type=\"hidden\" name=\"expected_revision\" value=\"{expected}\">\
<input type=\"hidden\" name=\"draft_revision\" value=\"{draft}\">\
<button type=\"submit\">Проверить изменения</button></form>{preview}{apply}</section>",
            h = hidden_csrf(csrf),
            expected = escape(expected_revision),
            draft = escape(&status.draft.revision),
            preview = preview,
            apply = apply,
        )
    } else if preview.is_empty() {
        String::new()
    } else {
        format!("<section><h2>Предварительная проверка</h2>{preview}</section>")
    };
    let pending = status.pending.as_ref().map_or_else(String::new, |pending| {
        format!(
            "<section class=\"pending\"><h2>Требуется подтверждение</h2>\
<p>Операция <span class=\"mono\">{id}</span>, кандидат <span class=\"mono\">{revision}</span>.</p>\
<p>Откройте панель в новом TCP-соединении. Откат: {deadline}.</p>\
<form method=\"post\" action=\"/firewall/confirm\">{h}\
<input type=\"hidden\" name=\"operation_id\" value=\"{id}\">\
<input type=\"hidden\" name=\"revision\" value=\"{revision}\">\
<input type=\"hidden\" name=\"draft_revision\" value=\"{revision}\">\
<button type=\"submit\">Подтвердить из нового соединения</button></form>\
<form method=\"post\" action=\"/firewall/rollback\">{h}\
<input type=\"hidden\" name=\"operation_id\" value=\"{id}\">\
<input type=\"hidden\" name=\"revision\" value=\"{revision}\">\
<button type=\"submit\">Вернуть сейчас</button></form></section>",
            id = escape(&pending.id),
            revision = escape(&pending.candidate_revision),
            deadline = escape(
                &chrono::DateTime::from_timestamp(pending.deadline_unix, 0)
                    .map(|date| date.with_timezone(&chrono::Local).to_rfc3339())
                    .unwrap_or_else(|| pending.deadline_unix.to_string()),
            ),
            h = hidden_csrf(csrf),
        )
    });
    format!(
        "<main>{flash}{emergency}<p>{badges}</p>\
<table><tbody><tr><th>Таблица</th><td class=\"mono\">{table}</td></tr>\
<tr><th>Область</th><td>{scope}</td></tr><tr><th>Приоритет</th><td>{priority}</td></tr>\
<tr><th>Активная ревизия</th><td class=\"mono\">{confirmed}</td></tr>\
<tr><th>KESL</th><td>{kesl}</td></tr><tr><th>nft</th><td class=\"mono\">{nft}</td></tr>\
<tr><th>Откат</th><td>{timer}</td></tr></tbody></table>\
<p class=\"muted\">Таблица inet snb; hooks: {scope}. Без NAT, marks, очередей и произвольного nft. \
IPv4 и IPv6 задаются отдельно. Разрешение SNB означает пропуск дальше; запрет KESL остаётся окончательным.</p>\
{pending}<h2>Черновик и порядок</h2>\
<table><thead><tr><th>№</th><th>ID</th><th>Hook</th><th>Семейство</th><th>Протокол</th>\
<th>Сети и порт</th><th>Интерфейс</th><th>Действие</th><th>Комментарий</th><th>Действия</th>\
</tr></thead><tbody>{rows}</tbody></table>{add}{actions}<p class=\"mono muted\">Ревизия черновика: {draft}</p>{audit}</main>",
        flash = flash_html,
        emergency = emergency_banner(status.emergency.as_deref()),
        badges = status_badges(status),
        table = escape(&status.table),
        scope = escape(&status.scope),
        priority = status.priority,
        confirmed = escape(confirmed),
        kesl = escape(&status.kesl_status),
        nft = escape(&status.nft_version),
        timer = if status.writable {
            "включён, 120 секунд"
        } else {
            "запись недоступна"
        },
        pending = pending,
        rows = rows,
        add = if can_edit && status.writable {
            format!(
                "{}{}",
                add_form(
                    csrf,
                    status.supported_hooks.iter().any(|hook| hook == "forward"),
                ),
                iptables_import_form(csrf)
            )
        } else {
            String::new()
        },
        actions = actions,
        draft = escape(&status.draft.revision),
        audit = audit_rows(&status.recent_audit),
    )
}

fn nft_source_page_body(
    status: &FirewallStatus,
    csrf: &str,
    can_edit: bool,
    flash_html: &str,
    contents_override: Option<&str>,
    interfaces: &[String],
    users: &[(u32, String)],
) -> String {
    let source = &status.nft_source;
    let contents = contents_override.unwrap_or(&source.contents);
    let ready =
        source.revision.is_some() && source.active_revision.is_some() && source.error.is_none();
    let state = if let Some(error) = &source.error {
        format!("<p class=\"flash err\">{}</p>", escape(error))
    } else if !ready {
        "<p class=\"flash warn\">Не удалось прочитать исходный файл и активную таблицу; запись выключена.</p>".into()
    } else {
        format!(
            "<p class=\"flash ok\">Источник и активная таблица прочитаны напрямую.<br>SHA-256 файла: \
<span class=\"mono\">{}</span><br>SHA-256 вывода ядра: <span class=\"mono\">{}</span></p>",
            escape(source.revision.as_deref().unwrap_or_default()),
            escape(source.active_revision.as_deref().unwrap_or_default()),
        )
    };
    let pending = if can_edit {
        source.pending_revision.as_ref().map_or_else(String::new, |revision| {
        let rollback_status = source.pending_deadline_unix
            .map(|deadline| {
                let remaining = (deadline as i64 - chrono::Utc::now().timestamp()).max(0);
                format!("Автооткат через {remaining} с.")
            })
            .unwrap_or_else(|| "Автоматический откат отключён.".into());
        format!(
            "<section class=\"pending\"><h2>Изменение ожидает проверки</h2>\
<p>Проверьте доступ в новом соединении. {rollback_status}</p>\
<form method=\"post\" action=\"/firewall/source/confirm\" target=\"_blank\">{csrf}\
<input type=\"hidden\" name=\"revision\" value=\"{revision}\"><button type=\"submit\">Подтвердить из нового соединения</button></form>\
<form method=\"post\" action=\"/firewall/source/rollback\">{csrf}\
<input type=\"hidden\" name=\"revision\" value=\"{revision}\"><button type=\"submit\">Вернуть предыдущую версию</button></form></section>",
            csrf = hidden_csrf(csrf),
            revision = escape(revision),
        )
    })
    } else {
        String::new()
    };
    let editor = if can_edit && status.writable && ready && source.pending_revision.is_none() {
        let open = if contents_override.is_some() {
            " open"
        } else {
            ""
        };
        let interface_options = interfaces
            .iter()
            .map(|name| {
                format!(
                    "<option value=\"{}\">{}</option>",
                    escape(name),
                    escape(name)
                )
            })
            .collect::<String>();
        let owner_options = users
            .iter()
            .map(|(uid, name)| {
                format!(
                    "<option value=\"{uid}\">{} (UID {uid})</option>",
                    escape(name)
                )
            })
            .collect::<String>();
        format!(
            "<details{open}><summary>Редактировать /etc/nftables/snb.nft</summary>\
<form class=\"edit nft-source-editor\" method=\"post\" action=\"/firewall/source/preview\">{csrf}\
<input type=\"hidden\" name=\"expected_revision\" value=\"{revision}\">\
<fieldset class=\"nft-rule-add\"><legend>Добавить правило в исходник</legend>\
<label for=\"nft-rule-direction\">Направление</label><select id=\"nft-rule-direction\" name=\"direction\">\
<option value=\"input\">input — входящий трафик</option><option value=\"output\">output — исходящий трафик</option>\
<option value=\"forward\">forward — транзитный трафик</option></select>\
<fieldset class=\"nft-interface-fields\"><legend>Интерфейсы (необязательно)</legend>\
<div id=\"nft-rule-iif-fields\"><label for=\"nft-rule-iif\">Входящий интерфейс</label><select id=\"nft-rule-iif\" name=\"input_interface\"><option value=\"\">Любой интерфейс</option>{interfaces}</select></div>\
<div id=\"nft-rule-oif-fields\"><label for=\"nft-rule-oif\">Исходящий интерфейс</label><select id=\"nft-rule-oif\" name=\"output_interface\"><option value=\"\">Любой интерфейс</option>{interfaces}</select></div>\
<p id=\"nft-rule-interface-hint\" class=\"hint\">Список интерфейсов прочитан из системы при открытии страницы. Обновите страницу после изменения сетевых интерфейсов. Для DNAT в направлении forward ограничение по исходящему интерфейсу недоступно до маршрутизации.</p></fieldset>\
<fieldset id=\"nft-rule-owner-fields\" class=\"nft-owner-fields\" hidden><legend>Владелец сокета (необязательно)</legend>\
<label for=\"nft-rule-owner\">Локальный пользователь</label><select id=\"nft-rule-owner\" name=\"owner_uid\" disabled><option value=\"\">Любой пользователь</option>{owners}</select>\
<p class=\"hint\">Условие nft <code>meta skuid</code> доступно только для исходящего трафика output. Пользователи загружаются из /etc/passwd при открытии страницы.</p></fieldset>\
<script>(function(){{const direction=document.getElementById('nft-rule-direction');const fields=document.getElementById('nft-rule-owner-fields');const owner=document.getElementById('nft-rule-owner');if(!direction||!fields||!owner)return;const update=()=>{{const enabled=direction.value==='output';fields.hidden=!enabled;owner.disabled=!enabled}};direction.addEventListener('change',update);update()}})();</script>\
<label for=\"nft-rule-protocol\">Протокол</label>\
<input id=\"nft-rule-protocol\" name=\"protocol\" type=\"text\" list=\"nft-rule-protocols\" maxlength=\"32\" value=\"tcp\" placeholder=\"пусто — все протоколы\">\
<datalist id=\"nft-rule-protocols\"><option value=\"tcp\"><option value=\"udp\"><option value=\"icmp\"><option value=\"gre\"></datalist>\
<p class=\"hint\">Можно указать другое имя или номер протокола. Пустое поле соответствует всем протоколам.</p>\
<fieldset id=\"nft-tcp-udp-fields\" class=\"nft-tcpudp-fields\"><legend>Поля TCP/UDP (необязательно)</legend>\
<div class=\"row\"><div><label for=\"nft-rule-source-address\">Адрес источника</label><input id=\"nft-rule-source-address\" name=\"source_address\" type=\"text\" placeholder=\"192.0.2.10 или 192.0.2.0/24\"></div>\
<div><label for=\"nft-rule-destination-address\">Адрес назначения</label><input id=\"nft-rule-destination-address\" name=\"destination_address\" type=\"text\" placeholder=\"198.51.100.20 или 198.51.100.0/24\"></div>\
<div><label for=\"nft-rule-source-port\">Порт источника</label><input id=\"nft-rule-source-port\" name=\"source_port\" type=\"text\" placeholder=\"50000 или 50000-50100\"></div>\
<div><label for=\"nft-rule-destination-port\">Порт назначения</label><input id=\"nft-rule-destination-port\" name=\"destination_port\" type=\"text\" placeholder=\"443 или 8000-8010\"></div></div>\
<p class=\"hint\">Допустимы IPv4-адреса или CIDR-сети и отдельный порт либо диапазон портов.</p></fieldset>\
<label for=\"nft-rule-action\">Действие</label><select id=\"nft-rule-action\" name=\"rule_action\">\
<option value=\"accept\">Разрешить</option><option value=\"drop\">Запретить</option>\
<option value=\"log\">Логировать</option></select>\
<label for=\"nft-rule-comment\">Описание правила (необязательно)</label><input id=\"nft-rule-comment\" name=\"rule_comment\" type=\"text\" maxlength=\"128\" placeholder=\"Например: доступ сервера обновлений\">\
<p class=\"hint\">Пустое поле оставит автоматически сформированный комментарий. Максимум 128 байт.</p>\
<fieldset class=\"nft-nat-fields\"><legend>Преобразование адресов и портов (необязательно)</legend>\
<label><input id=\"nft-rule-dnat-enabled\" type=\"checkbox\" name=\"dnat\" value=\"true\"> DNAT — заменить адрес назначения</label>\
<div id=\"nft-rule-dnat-fields\" hidden><label for=\"nft-rule-dnat-address\">Новый адрес назначения</label>\
<input id=\"nft-rule-dnat-address\" name=\"dnat_address\" type=\"text\" inputmode=\"decimal\" maxlength=\"15\" placeholder=\"10.0.0.10\" disabled><p id=\"nft-rule-dnat-feedback\" class=\"hint\" aria-live=\"polite\"></p>\
<div id=\"nft-rule-dnat-port-fields\"><label for=\"nft-rule-dnat-port\">Новый порт назначения (необязательно)</label>\
<input id=\"nft-rule-dnat-port\" name=\"dnat_port\" type=\"text\" inputmode=\"numeric\" maxlength=\"11\" placeholder=\"8080 или 8000-8010\" disabled><p id=\"nft-rule-dnat-port-feedback\" class=\"hint\" aria-live=\"polite\"></p></div></div>\
<label><input id=\"nft-rule-snat-enabled\" type=\"checkbox\" name=\"snat\" value=\"true\"> SNAT — заменить адрес источника</label>\
<div id=\"nft-rule-snat-fields\" hidden><label for=\"nft-rule-snat-address\">Новый адрес источника</label>\
<input id=\"nft-rule-snat-address\" name=\"snat_address\" type=\"text\" inputmode=\"decimal\" maxlength=\"15\" placeholder=\"10.0.0.1\" disabled><p id=\"nft-rule-snat-feedback\" class=\"hint\" aria-live=\"polite\"></p>\
<div id=\"nft-rule-snat-port-fields\"><label for=\"nft-rule-snat-port\">Новый порт источника (необязательно)</label>\
<input id=\"nft-rule-snat-port\" name=\"snat_port\" type=\"text\" inputmode=\"numeric\" maxlength=\"11\" placeholder=\"40000 или 40000-40100\" disabled><p id=\"nft-rule-snat-port-feedback\" class=\"hint\" aria-live=\"polite\"></p></div></div>\
<p class=\"hint\">Действие выше применяется в filter-цепочке; DNAT/SNAT добавляют отдельные правила в nat. DNAT: nat_prerouting для input/forward, nat_output для output. Если DNAT направляет пакет на другой узел, выберите forward: после маршрутизации фильтр использует filter_forward. SNAT: nat_input для input (цепочка создаётся автоматически), nat_postrouting для output/forward. Порт можно заменить значением или диапазоном; преобразование портов доступно только для TCP/UDP. NAT-правило добавится первым в цепочке.</p></fieldset>\
<button type=\"submit\" formaction=\"/firewall/source/add-rule\">Добавить</button>\
<p class=\"hint\">Новое правило добавится первым в выбранную цепочку. Для «Логировать» обработка продолжается следующими правилами. После добавления запустите проверку синтаксиса.</p></fieldset>\
<script>(function(){{const protocol=document.getElementById('nft-rule-protocol');const fields=document.getElementById('nft-tcp-udp-fields');if(protocol&&fields){{const toggle=()=>{{const enabled=['tcp','udp'].includes(protocol.value.trim().toLowerCase());fields.hidden=!enabled;fields.querySelectorAll('input').forEach(input=>input.disabled=!enabled)}};protocol.addEventListener('input',toggle);toggle()}}const ipv4Valid=value=>{{const octets=value.trim().split('.');return octets.length===4&&octets.every(part=>part.length>0&&part.length<=3&&[...part].every(char=>char>='0'&&char<='9')&&Number(part)<=255)}};['dnat','snat'].forEach(kind=>{{const check=document.getElementById('nft-rule-'+kind+'-enabled');const group=document.getElementById('nft-rule-'+kind+'-fields');const address=document.getElementById('nft-rule-'+kind+'-address');const feedback=document.getElementById('nft-rule-'+kind+'-feedback');if(!check||!group||!address)return;const validate=()=>{{const enabled=check.checked;const value=address.value.trim();const valid=ipv4Valid(value);group.hidden=!enabled;address.disabled=!enabled;address.required=enabled;address.setCustomValidity(enabled&&!valid?'Укажите корректный IPv4-адрес':'');if(feedback)feedback.textContent=!enabled?'':!value?'Введите IPv4-адрес':valid?'IPv4-адрес корректен':'Неверный IPv4-адрес'}};check.addEventListener('change',validate);address.addEventListener('input',validate);validate()}})}})();</script>\
<script>(function(){{const protocol=document.getElementById('nft-rule-protocol');const isTcpUdp=()=>protocol&&['tcp','udp'].includes(protocol.value.trim().toLowerCase());const validPort=value=>{{const parts=value.trim().split('-');if(parts.length>2)return false;const ports=parts.map(part=>/^[0-9]+$/.test(part)?Number(part):NaN);return ports.every(port=>Number.isInteger(port)&&port>=1&&port<=65535)&&(ports.length===1||ports[0]<=ports[1])}};['dnat','snat'].forEach(kind=>{{const check=document.getElementById('nft-rule-'+kind+'-enabled');const fields=document.getElementById('nft-rule-'+kind+'-port-fields');const port=document.getElementById('nft-rule-'+kind+'-port');const feedback=document.getElementById('nft-rule-'+kind+'-port-feedback');if(!check||!fields||!port)return;const validate=()=>{{const active=check.checked;const value=port.value.trim();const valid=!value||validPort(value);const protocolValid=!value||isTcpUdp();fields.hidden=!active;port.disabled=!active;port.setCustomValidity(active&&!protocolValid?'Преобразование портов доступно только для TCP или UDP':active&&!valid?'Укажите порт 1..65535 или возрастающий диапазон':'');if(feedback)feedback.textContent=!active||!value?'':!protocolValid?'Преобразование портов доступно только для TCP или UDP':valid?'Порт или диапазон корректен':'Неверный порт или диапазон'}};check.addEventListener('change',validate);port.addEventListener('input',validate);if(protocol)protocol.addEventListener('input',validate);validate()}})}})();</script>\
<script>(function(){{const direction=document.getElementById('nft-rule-direction');const dnat=document.getElementById('nft-rule-dnat-enabled');const iifGroup=document.getElementById('nft-rule-iif-fields');const oifGroup=document.getElementById('nft-rule-oif-fields');const iif=document.getElementById('nft-rule-iif');const oif=document.getElementById('nft-rule-oif');const hint=document.getElementById('nft-rule-interface-hint');if(!direction||!iifGroup||!oifGroup||!iif||!oif)return;const update=()=>{{const value=direction.value;const inputEnabled=value!=='output';const outputEnabled=value!=='input';iifGroup.hidden=!inputEnabled;iif.disabled=!inputEnabled;oifGroup.hidden=!outputEnabled;oif.disabled=!outputEnabled;const conflict=value==='forward'&&dnat&&dnat.checked&&oif.value!=='';oif.setCustomValidity(conflict?'DNAT в forward не может ограничиваться исходящим интерфейсом до маршрутизации':'');if(hint&&conflict)hint.textContent='Для DNAT в forward очистите исходящий интерфейс: перевод выполняется до маршрутизации.';else if(hint)hint.textContent='Список интерфейсов прочитан из системы при открытии страницы. Обновите страницу после изменения сетевых интерфейсов. Для DNAT в направлении forward ограничение по исходящему интерфейсу недоступно до маршрутизации.'}};direction.addEventListener('change',update);iif.addEventListener('change',update);oif.addEventListener('change',update);if(dnat)dnat.addEventListener('change',update);update()}})();</script>\
<label for=\"nft-source\">Полный исходный файл; разрешена одна таблица <code>ip snb</code>.</label>\
<textarea id=\"nft-source\" name=\"contents\" rows=\"48\" spellcheck=\"false\" wrap=\"off\">{contents}</textarea>\
<button type=\"submit\">Проверить синтаксис</button></form></details>",
            open = open,
            csrf = hidden_csrf(csrf),
            revision = escape(source.revision.as_deref().unwrap_or_default()),
            contents = escape(contents),
            interfaces = interface_options,
            owners = owner_options,
        )
    } else {
        "<p class=\"muted\">Редактирование доступно администраторам после чтения и файла, и активной таблицы.</p>".into()
    };
    format!(
        "<main class=\"nft-source-page\">{flash}<h2>Рабочие правила nftables</h2>{state}\
<table><tbody><tr><th>Постоянный источник</th><td class=\"mono\">{path}</td></tr>\
<tr><th>Активная таблица</th><td class=\"mono\">ip snb</td></tr>\
<tr><th>nft</th><td class=\"mono\">{nft}</td></tr></tbody></table>\
<p>Источник загружает snb-nft.service. Изменения проходят nft -c, затем временно применяются с автоматическим откатом.</p>\
{pending}{editor}<details><summary>Активный вывод ядра: nft -a list table ip snb</summary>\
<pre class=\"log\">{active}</pre></details></main>",
        flash = flash_html,
        state = state,
        path = escape(&source.path),
        nft = escape(&status.nft_version),
        pending = pending,
        editor = editor,
        active = escape(&source.active),
    )
}

async fn source_preview(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<SourcePreviewForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let revision = firewall_protocol::sha256_hex(form.contents.as_bytes());
    match helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::SourcePreview {
            expected_revision: form.expected_revision.clone(),
            contents: form.contents.clone(),
        },
        Duration::from_millis(app.config.firewall_timeout_ms.max(120_000)),
    )
    .await
    {
        Ok(result) if result.ok => source_review_page(
            &session.user,
            session.role,
            session.csrf(),
            &form.expected_revision,
            &revision,
            &form.contents,
            &result.message,
        ),
        Ok(result) => redirect(&firewall_location(&result.message, true)),
        Err(error) => redirect(&firewall_location(&format!("{error:#}"), true)),
    }
}

fn nft_source_response(
    user: &str,
    role: Role,
    csrf: &str,
    status: &FirewallStatus,
    contents_override: Option<&str>,
    flash_html: &str,
    interfaces: &[String],
    users: &[(u32, String)],
) -> Response {
    page(
        "Межсетевой экран",
        &format!(
            "{}{}",
            nav(user, role),
            nft_source_page_body(
                status,
                csrf,
                role.at_least(Role::Admin),
                flash_html,
                contents_override,
                interfaces,
                users,
            )
        ),
    )
    .into_response()
}

async fn source_add_rule(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<SourceRuleAddForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    if !status.writable
        || status.nft_source.pending_revision.is_some()
        || status.nft_source.error.is_some()
    {
        return redirect(&firewall_location(
            "исходник недоступен для добавления правила; обновите страницу",
            true,
        ));
    }
    if status.nft_source.revision.as_deref() != Some(form.expected_revision.as_str()) {
        return redirect(&firewall_location(
            "исходник изменился; обновите страницу перед добавлением правила",
            true,
        ));
    }
    let interfaces = system_interface_names();
    let users = local_system_users();
    match add_simple_nft_rule(
        &form.contents,
        &form.direction,
        &form.protocol,
        &form.rule_action,
        &form.rule_comment,
        &form.source_address,
        &form.destination_address,
        &form.source_port,
        &form.destination_port,
        &form.input_interface,
        &form.output_interface,
        &form.owner_uid,
        &interfaces,
        &users,
        form.dnat,
        &form.dnat_address,
        &form.dnat_port,
        form.snat,
        &form.snat_address,
        &form.snat_port,
    ) {
        Ok((contents, chain)) => {
            let flash = format!(
                "<p class=\"flash ok\">Правило добавлено в исходник; задействованы цепочки <code>{}</code>. Активные правила не менялись; запустите проверку синтаксиса.</p>",
                escape(&chain)
            );
            nft_source_response(
                &session.user,
                session.role,
                session.csrf(),
                &status,
                Some(&contents),
                &flash,
                &interfaces,
                &users,
            )
        }
        Err(error) => {
            let flash = format!("<p class=\"flash err\">{}</p>", escape(&error));
            nft_source_response(
                &session.user,
                session.role,
                session.csrf(),
                &status,
                Some(&form.contents),
                &flash,
                &interfaces,
                &users,
            )
        }
    }
}

fn add_simple_nft_rule(
    contents: &str,
    direction: &str,
    protocol: &str,
    action: &str,
    rule_comment: &str,
    source_address: &str,
    destination_address: &str,
    source_port: &str,
    destination_port: &str,
    input_interface: &str,
    output_interface: &str,
    owner_uid: &str,
    available_interfaces: &[String],
    available_users: &[(u32, String)],
    dnat: bool,
    dnat_address: &str,
    dnat_port: &str,
    snat: bool,
    snat_address: &str,
    snat_port: &str,
) -> Result<(String, String), String> {
    if contents.is_empty() || contents.len() > MAX_NFT_SOURCE_BYTES || contents.contains('\0') {
        return Err("текст исходника пуст, слишком велик или содержит NUL".into());
    }
    let (chain, label) = match direction {
        "input" => ("filter_input", "input"),
        "output" => ("filter_output", "output"),
        "forward" => ("filter_forward", "forward"),
        _ => return Err("неизвестное направление".into()),
    };
    let owner_uid = normalize_owner_uid(direction, owner_uid, available_users)?;
    let protocol = protocol.trim().to_ascii_lowercase();
    if protocol.len() > 32
        || !protocol
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err("протокол задаётся одним именем или номером без пробелов".into());
    }
    if !protocol.is_empty()
        && protocol.bytes().all(|byte| byte.is_ascii_digit())
        && protocol.parse::<u8>().is_err()
    {
        return Err("номер IP-протокола должен быть в диапазоне 0..255".into());
    }
    let tcp_udp = matches!(protocol.as_str(), "tcp" | "udp");
    let source_address = normalize_ipv4_match(source_address, "адрес источника")?;
    let destination_address = normalize_ipv4_match(destination_address, "адрес назначения")?;
    let source_port = normalize_port_match(source_port, "порт источника")?;
    let destination_port = normalize_port_match(destination_port, "порт назначения")?;
    let dnat_address = normalize_nat_address(dnat, dnat_address, "DNAT: адрес назначения")?;
    let dnat_port = normalize_nat_port(dnat, dnat_port, "DNAT: порт назначения")?;
    let snat_address = normalize_nat_address(snat, snat_address, "SNAT: адрес источника")?;
    let snat_port = normalize_nat_port(snat, snat_port, "SNAT: порт источника")?;
    if !tcp_udp
        && (source_address.is_some()
            || destination_address.is_some()
            || source_port.is_some()
            || destination_port.is_some()
            || dnat_port.is_some()
            || snat_port.is_some())
    {
        return Err("адреса и порты можно задать только для TCP или UDP".into());
    }
    let nft_comment = quote_nft_comment(rule_comment)?;
    let (verdict, action_label) = match action {
        "accept" => ("counter accept", "allow"),
        "drop" => ("counter drop", "drop"),
        "log" => ("counter log prefix \"SNB web rule \" level info", "log"),
        _ => return Err("неизвестное действие".into()),
    };

    let normalized = contents.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = normalized
        .split('\n')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let table_count = lines
        .iter()
        .filter(|line| {
            line.split_whitespace()
                .take(4)
                .eq(["add", "table", "ip", "snb"])
        })
        .count();
    if table_count != 1 {
        return Err("в исходнике должна быть ровно одна таблица ip snb".into());
    }
    let chain_indices = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            line.split_whitespace()
                .take(5)
                .eq(["add", "chain", "ip", "snb", chain])
                .then_some(index)
        })
        .collect::<Vec<_>>();
    if chain_indices.len() != 1 {
        return Err(format!(
            "в исходнике должна быть ровно одна цепочка ip snb {chain}"
        ));
    }
    let input_interface =
        normalize_system_interface(input_interface, "входящий интерфейс", available_interfaces)?;
    let output_interface = normalize_system_interface(
        output_interface,
        "исходящий интерфейс",
        available_interfaces,
    )?;
    match direction {
        "input" if output_interface.is_some() => {
            return Err("исходящий интерфейс нельзя задать для направления input".into());
        }
        "output" if input_interface.is_some() => {
            return Err("входящий интерфейс нельзя задать для направления output".into());
        }
        _ => {}
    }
    if dnat && direction == "forward" && output_interface.is_some() {
        return Err(
            "DNAT в направлении forward выполняется до маршрутизации и не может быть ограничен исходящим интерфейсом".into(),
        );
    }
    let mut matches = String::new();
    if !protocol.is_empty() {
        matches.push_str(&format!(" ip protocol {protocol}"));
    }
    if let Some(address) = source_address.as_deref() {
        matches.push_str(&format!(" ip saddr {address}"));
    }
    if let Some(address) = destination_address.as_deref() {
        matches.push_str(&format!(" ip daddr {address}"));
    }
    if let Some(port) = source_port.as_deref() {
        matches.push_str(&format!(" {protocol} sport {port}"));
    }
    if let Some(port) = destination_port.as_deref() {
        matches.push_str(&format!(" {protocol} dport {port}"));
    }
    if direction == "output" {
        append_interface_match(&mut matches, "oifname", output_interface.as_deref());
        append_owner_match(&mut matches, owner_uid);
    } else {
        append_interface_match(&mut matches, "iifname", input_interface.as_deref());
    }
    let mut filter_matches = String::new();
    append_interface_match(&mut filter_matches, "iifname", input_interface.as_deref());
    append_interface_match(&mut filter_matches, "oifname", output_interface.as_deref());
    append_owner_match(&mut filter_matches, owner_uid);
    if !protocol.is_empty() {
        filter_matches.push_str(&format!(" ip protocol {protocol}"));
    }
    if let Some(address) = source_address.as_deref() {
        filter_matches.push_str(&format!(" ip saddr {address}"));
    }
    if let Some(address) = dnat_address
        .as_deref()
        .filter(|_| destination_address.is_some())
        .or_else(|| destination_address.as_deref())
    {
        filter_matches.push_str(&format!(" ip daddr {address}"));
    }
    if let Some(port) = source_port.as_deref() {
        filter_matches.push_str(&format!(" {protocol} sport {port}"));
    }
    if let Some(port) = dnat_port.as_deref().or(destination_port.as_deref()) {
        filter_matches.push_str(&format!(" {protocol} dport {port}"));
    }
    let mut snat_matches = String::new();
    if !protocol.is_empty() {
        snat_matches.push_str(&format!(" ip protocol {protocol}"));
    }
    if let Some(address) = source_address.as_deref() {
        snat_matches.push_str(&format!(" ip saddr {address}"));
    }
    if let Some(address) = destination_address.as_deref() {
        snat_matches.push_str(&format!(
            " ip daddr {}",
            dnat_address.as_deref().unwrap_or(address)
        ));
    }
    if let Some(port) = source_port.as_deref() {
        snat_matches.push_str(&format!(" {protocol} sport {port}"));
    }
    if let Some(port) = dnat_port.as_deref().or(destination_port.as_deref()) {
        snat_matches.push_str(&format!(" {protocol} dport {port}"));
    }
    append_interface_match(&mut snat_matches, "iifname", input_interface.as_deref());
    append_interface_match(&mut snat_matches, "oifname", output_interface.as_deref());
    append_owner_match(&mut snat_matches, owner_uid);
    let filter_comment = nft_comment
        .clone()
        .unwrap_or_else(|| format!("\"SNB web {label} {action_label}\""));
    let rule =
        format!("add rule ip snb {chain}{filter_matches} {verdict} comment {filter_comment}");
    lines.insert(chain_indices[0] + 1, rule);

    let mut touched_chains = vec![chain];
    if let Some(address) = dnat_address {
        let target = nat_target(&address, dnat_port.as_deref());
        let nat_chain = if direction == "output" {
            "nat_output"
        } else {
            "nat_prerouting"
        };
        let nat_comment = nft_comment
            .clone()
            .unwrap_or_else(|| format!("\"SNB web {label} dnat\""));
        insert_nft_rule_after_chain(
            &mut lines,
            nat_chain,
            format!(
                "add rule ip snb {nat_chain}{matches} counter dnat ip to {target} comment {nat_comment}"
            ),
        )?;
        touched_chains.push(nat_chain);
    }
    if let Some(address) = snat_address {
        let target = nat_target(&address, snat_port.as_deref());
        let nat_chain = match direction {
            "input" => "nat_input",
            "output" | "forward" => "nat_postrouting",
            _ => return Err("неизвестное направление".into()),
        };
        if nat_chain == "nat_input" {
            ensure_nat_input_chain(&mut lines)?;
        }
        let nat_comment = nft_comment
            .clone()
            .unwrap_or_else(|| format!("\"SNB web {label} snat\""));
        insert_nft_rule_after_chain(
            &mut lines,
            nat_chain,
            format!(
                "add rule ip snb {nat_chain}{snat_matches} counter snat ip to {target} comment {nat_comment}"
            ),
        )?;
        touched_chains.push(nat_chain);
    }
    let mut result = lines.join("\n");
    if !result.ends_with('\n') {
        result.push('\n');
    }
    if result.len() > MAX_NFT_SOURCE_BYTES {
        return Err("после добавления исходник превысит 1 000 000 байт".into());
    }
    Ok((result, touched_chains.join(", ")))
}

fn normalize_nat_address(
    enabled: bool,
    value: &str,
    field: &str,
) -> Result<Option<String>, String> {
    if !enabled {
        return Ok(None);
    }
    value
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .map(|address| Some(address.to_string()))
        .map_err(|_| format!("{field}: укажите корректный IPv4-адрес"))
}

fn system_interface_names() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut names = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.is_empty() && name.len() <= 15 && !name.chars().any(char::is_control))
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    names
}

fn local_system_users() -> Vec<(u32, String)> {
    let Ok(contents) = std::fs::read_to_string("/etc/passwd") else {
        return Vec::new();
    };
    let mut users = Vec::new();
    for line in contents.lines() {
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.len() != 7 {
            continue;
        }
        let name = fields[0];
        if name.is_empty()
            || name.starts_with('+')
            || name.starts_with('-')
            || name.chars().any(char::is_control)
        {
            continue;
        }
        let Ok(uid) = fields[2].parse::<u32>() else {
            continue;
        };
        if users.iter().any(|(existing_uid, _)| *existing_uid == uid) {
            continue;
        }
        users.push((uid, name.to_owned()));
    }
    users.sort_by(|left, right| left.1.cmp(&right.1).then(left.0.cmp(&right.0)));
    users
}

fn quote_nft_comment(value: &str) -> Result<Option<String>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > 128 {
        return Err("комментарий nft не должен превышать 128 байт UTF-8".into());
    }
    if value.chars().any(char::is_control) {
        return Err("комментарий не должен содержать управляющие символы".into());
    }
    Ok(Some(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    )))
}

fn normalize_owner_uid(
    direction: &str,
    value: &str,
    available_users: &[(u32, String)],
) -> Result<Option<u32>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if direction != "output" {
        return Err("владельца сокета можно задать только для направления output".into());
    }
    let uid = value
        .parse::<u32>()
        .map_err(|_| "выберите пользователя из локального списка".to_owned())?;
    if !available_users
        .iter()
        .any(|(available_uid, _)| *available_uid == uid)
    {
        return Err("пользователь больше не найден в /etc/passwd; обновите страницу".into());
    }
    Ok(Some(uid))
}

fn append_owner_match(expression: &mut String, owner_uid: Option<u32>) {
    if let Some(uid) = owner_uid {
        expression.push_str(&format!(" meta skuid {uid}"));
    }
}

fn normalize_system_interface(
    value: &str,
    field: &str,
    available: &[String],
) -> Result<Option<String>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if !available.iter().any(|name| name == value) {
        return Err(format!(
            "{field}: интерфейс отсутствует в системе; обновите страницу и выберите существующий"
        ));
    }
    Ok(Some(value.to_owned()))
}

fn append_interface_match(expression: &mut String, key: &str, interface: Option<&str>) {
    if let Some(interface) = interface {
        let escaped = interface.replace('\\', "\\\\").replace('"', "\\\"");
        expression.push_str(&format!(" {key} \"{escaped}\""));
    }
}

fn normalize_nat_port(enabled: bool, value: &str, field: &str) -> Result<Option<String>, String> {
    if !enabled {
        return Ok(None);
    }
    normalize_port_match(value, field)
}

fn nat_target(address: &str, port: Option<&str>) -> String {
    port.map_or_else(|| address.to_owned(), |port| format!("{address}:{port}"))
}

fn insert_nft_rule_after_chain(
    lines: &mut Vec<String>,
    chain: &str,
    rule: String,
) -> Result<(), String> {
    let chain_indices = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            line.split_whitespace()
                .take(5)
                .eq(["add", "chain", "ip", "snb", chain])
                .then_some(index)
        })
        .collect::<Vec<_>>();
    if chain_indices.len() != 1 {
        return Err(format!(
            "в исходнике должна быть ровно одна цепочка ip snb {chain}"
        ));
    }
    lines.insert(chain_indices[0] + 1, rule);
    Ok(())
}

fn ensure_nat_input_chain(lines: &mut Vec<String>) -> Result<(), String> {
    let declarations = lines
        .iter()
        .filter(|line| {
            line.split_whitespace()
                .take(5)
                .eq(["add", "chain", "ip", "snb", "nat_input"])
        })
        .collect::<Vec<_>>();
    match declarations.as_slice() {
        [declaration] if declaration.contains("type nat hook input") => Ok(()),
        [] => {
            lines.push(
                "add chain ip snb nat_input { type nat hook input priority 100; policy accept; }"
                    .into(),
            );
            Ok(())
        }
        [_] => Err("цепочка ip snb nat_input должна быть base-цепочкой hook input типа nat".into()),
        _ => Err("в исходнике найдено несколько цепочек ip snb nat_input".into()),
    }
}

fn normalize_ipv4_match(value: &str, field: &str) -> Result<Option<String>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Ok(address) = value.parse::<std::net::Ipv4Addr>() {
        return Ok(Some(address.to_string()));
    }
    value
        .parse::<ipnet::Ipv4Net>()
        .map(|network| Some(network.to_string()))
        .map_err(|_| format!("{field}: укажите IPv4-адрес или CIDR-сеть"))
}

fn normalize_port_match(value: &str, field: &str) -> Result<Option<String>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let valid_port = |part: &str| {
        part.parse::<u16>()
            .ok()
            .filter(|port| (1..=u16::MAX).contains(port))
    };
    let valid = if let Some((start, end)) = value.split_once('-') {
        valid_port(start)
            .zip(valid_port(end))
            .is_some_and(|(start, end)| start <= end)
    } else {
        valid_port(value).is_some()
    };
    if !valid {
        return Err(format!(
            "{field}: укажите порт 1..65535 или возрастающий диапазон"
        ));
    }
    Ok(Some(value.to_owned()))
}

fn source_review_page(
    user: &str,
    role: Role,
    csrf: &str,
    expected_revision: &str,
    revision: &str,
    contents: &str,
    message: &str,
) -> Response {
    page(
        "Проверка nft-правил",
        &format!(
            "{}<main><section><h2>Проверка пройдена</h2><p>{}</p>\
<p>Кандидат <span class=\"mono\">{}</span>. Заменяется только /etc/nftables/snb.nft и перезапускается snb-nft.service.</p>\
<form method=\"post\" action=\"/firewall/source/apply\" target=\"_blank\">{}\
<input type=\"hidden\" name=\"expected_revision\" value=\"{}\">\
<input type=\"hidden\" name=\"preview_revision\" value=\"{}\">\
<input type=\"hidden\" name=\"rollback_option_present\" value=\"true\">\
<textarea name=\"contents\" hidden>{}</textarea>\
<label class=\"nft-auto-rollback\"><input type=\"checkbox\" name=\"auto_rollback\" value=\"true\" checked>Автооткат через 5 минут</label>\
<button type=\"submit\" onclick=\"return confirm(this.form.elements.auto_rollback.checked ? 'Применить проверенную таблицу ip snb? Без подтверждения она откатится через 5 минут.' : 'Применить таблицу ip snb без автоматического отката?')\">Применить</button></form>\
<p><a href=\"/firewall\">Отменить</a></p></section></main>",
            nav(user, role),
            escape(message),
            escape(revision),
            hidden_csrf(csrf),
            escape(expected_revision),
            escape(revision),
            escape(contents),
        ),
    )
    .into_response()
}

async fn source_apply(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<SourceApplyForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::SourceApply {
            expected_revision: form.expected_revision,
            preview_revision: form.preview_revision,
            contents: form.contents,
            auto_rollback: if form.rollback_option_present.is_some() {
                form.auto_rollback.unwrap_or(false)
            } else {
                form.auto_rollback.unwrap_or(true)
            },
        },
        Duration::from_millis(app.config.firewall_timeout_ms.max(360_000)),
    )
    .await;
    match result {
        Ok(result) if result.ok => redirect(&firewall_location(&result.message, false)),
        Ok(result) => redirect(&firewall_location(&result.message, true)),
        Err(error) => redirect(&firewall_location(&format!("{error:#}"), true)),
    }
}

async fn source_confirm(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<SourceRevisionForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    flash_result(
        helper::firewall(
            &app.config.helper_socket,
            &session.user,
            FirewallCommand::SourceConfirm {
                revision: form.revision,
            },
            Duration::from_millis(app.config.firewall_timeout_ms.max(20_000)),
        )
        .await,
    )
}

async fn source_rollback(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<SourceRevisionForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    flash_result(
        helper::firewall(
            &app.config.helper_socket,
            &session.user,
            FirewallCommand::SourceRollback {
                revision: form.revision,
            },
            Duration::from_millis(app.config.firewall_timeout_ms.max(360_000)),
        )
        .await,
    )
}

async fn status_for(app: &crate::web::App, user: &str) -> Result<FirewallStatus, String> {
    helper::firewall(
        &app.config.helper_socket,
        user,
        FirewallCommand::Status,
        Duration::from_millis(app.config.firewall_timeout_ms),
    )
    .await
    .map(|result| result.status)
    .map_err(|error| format!("{error:#}"))
}

async fn view(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(flash): Query<Flash>,
) -> Response {
    let session = match crate::auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => {
            return page(
                "Межсетевой экран",
                &format!(
                    "{}<main><p class=\"flash err\">Firewall недоступен: {}</p></main>",
                    nav(&session.user, session.role),
                    escape(&error)
                ),
            )
            .into_response();
        }
    };
    page(
        "Межсетевой экран",
        &format!(
            "{}{}",
            nav(&session.user, session.role),
            page_body(
                &status,
                session.csrf(),
                session.role.at_least(Role::Admin),
                &flash_banner(&flash)
            )
        ),
    )
    .into_response()
}

fn flash_banner(flash: &Flash) -> String {
    flash_markup(flash)
}

fn csrf_ok(session: &crate::auth::Session, csrf: &str) -> bool {
    !csrf.is_empty() && csrf.as_bytes() == session.csrf().as_bytes()
}

fn revision_token(value: &str) -> &str {
    match value {
        "none" | "нет" => "none",
        value => value,
    }
}

fn parse_rule(form: RuleForm, forward_enabled: bool) -> Result<FirewallRule, String> {
    let order = form
        .order
        .trim()
        .parse::<u32>()
        .map_err(|_| "порядок должен быть числом".to_owned())?;
    let start = form
        .port_start
        .trim()
        .parse::<u16>()
        .map_err(|_| "начало порта вне 1..65535".to_owned())?;
    let end = form
        .port_end
        .trim()
        .parse::<u16>()
        .map_err(|_| "конец порта вне 1..65535".to_owned())?;
    let hook = match form.hook.as_str() {
        "input" => RuleHook::Input,
        "output" => RuleHook::Output,
        "forward" if forward_enabled => RuleHook::Forward,
        "forward" => return Err("FORWARD отключён для этого хоста".into()),
        _ => return Err("неизвестный hook".into()),
    };
    let family = match form.family.as_str() {
        "ipv4" => RuleFamily::Ipv4,
        "ipv6" => RuleFamily::Ipv6,
        _ => return Err("неизвестное семейство".into()),
    };
    let protocol = match form.protocol.as_str() {
        "tcp" => RuleProtocol::Tcp,
        "udp" => RuleProtocol::Udp,
        _ => return Err("неизвестный протокол".into()),
    };
    let action = match form.action.as_str() {
        "allow" => RuleAction::Allow,
        "drop" => RuleAction::Drop,
        _ => return Err("неизвестное действие".into()),
    };
    let interface = form.interface.trim();
    Ok(FirewallRule {
        id: form.id.trim().into(),
        enabled: true,
        order,
        source_table: RuleSourceTable::Filter,
        hook,
        family,
        protocol,
        source: form.source.trim().into(),
        destination: form.destination.trim().into(),
        additional_sources: Vec::new(),
        additional_destinations: Vec::new(),
        destination_port: PortRange { start, end },
        additional_destination_ports: Vec::new(),
        source_ports: Vec::new(),
        source_ports_negated: false,
        destination_ports_negated: false,
        connection_states: Vec::new(),
        icmp_type: None,
        source_negated: false,
        destination_negated: false,
        tcp_flags: None,
        interface: (!interface.is_empty()).then(|| interface.into()),
        interface_negated: false,
        input_interface: None,
        input_interface_negated: false,
        output_interface: None,
        output_interface_negated: false,
        reject_with: None,
        owner_uid: None,
        owner_uid_negated: false,
        log_prefix: None,
        log_level: None,
        action,
        comment: form.comment.trim().into(),
        match_expressions: Vec::new(),
        nft_action: None,
        nft_action_args: None,
    })
}

async fn preview(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<DraftForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    if revision_token(&form.expected_revision)
        != status.confirmed_revision.as_deref().unwrap_or("none")
    {
        return redirect(&firewall_location(
            "подтверждённая ревизия изменилась; обновите страницу",
            true,
        ));
    }
    if form.draft_revision != status.draft.revision {
        return redirect(&firewall_location(
            "черновик изменился; обновите страницу",
            true,
        ));
    }
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::Preview {
            draft: status.draft,
        },
        Duration::from_millis(app.config.firewall_timeout_ms.max(10_000)),
    )
    .await;
    flash_result(result)
}

async fn apply(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<ApplyForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    let expected_revision = revision_token(&form.expected_revision).to_owned();
    if expected_revision != status.confirmed_revision.as_deref().unwrap_or("none") {
        return redirect(&firewall_location(
            "подтверждённая ревизия изменилась; обновите страницу",
            true,
        ));
    }
    if form.request_id.is_empty()
        || status.preview.as_ref().is_none_or(|preview| {
            preview.request_id != form.request_id || preview.draft_revision != form.draft_revision
        })
    {
        return redirect(&firewall_location(
            "нужно повторить предварительную проверку",
            true,
        ));
    }
    if form.draft_revision != status.draft.revision {
        return redirect(&firewall_location(
            "черновик изменился после предварительной проверки",
            true,
        ));
    }
    let operation_id = form.request_id.clone();
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::Apply {
            request_id: form.request_id,
            expected_revision,
            draft_revision: form.draft_revision,
            draft: status.draft,
        },
        Duration::from_millis(app.config.firewall_timeout_ms.max(30_000)),
    )
    .await;
    match result {
        Ok(result) if result.ok => redirect(&format!(
            "/firewall/confirm/{}",
            crate::web::encode(&operation_id)
        )),
        Ok(result) => redirect(&firewall_location(&result.message, true)),
        Err(error) => redirect(&firewall_location(&format!("{error:#}"), true)),
    }
}

async fn confirm_page(
    State(app): State<Shared>,
    headers: HeaderMap,
    axum::extract::Path(path): axum::extract::Path<ConfirmPath>,
) -> Response {
    let session = match crate::auth::require(&app.sessions, &headers) {
        Ok(session) => session,
        Err(response) => return response,
    };
    if !session.role.at_least(Role::Admin) {
        return forbidden();
    }
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    let Some(pending) = status.pending else {
        return redirect(&firewall_location("нет операции для подтверждения", true));
    };
    if pending.id != path.operation_id {
        return redirect(&firewall_location("операция не найдена", true));
    }
    let deadline = chrono::DateTime::from_timestamp(pending.deadline_unix, 0)
        .map(|date| date.with_timezone(&chrono::Local).to_rfc3339())
        .unwrap_or_else(|| pending.deadline_unix.to_string());
    let response = page(
        "Подтверждение firewall",
        &format!(
            "<main><section class=\"pending\"><h2>Подтвердить из нового соединения</h2>\
<p>Операция <span class=\"mono\">{id}</span>, кандидат <span class=\"mono\">{revision}</span>.</p>\
<p>Для подтверждения это окно откроет отдельное TCP-соединение. Откат: {deadline}.</p>\
<form method=\"post\" action=\"/firewall/confirm\">{csrf}\
<input type=\"hidden\" name=\"operation_id\" value=\"{id}\">\
<input type=\"hidden\" name=\"revision\" value=\"{revision}\">\
<button type=\"submit\">Подтвердить</button></form>\
<form method=\"post\" action=\"/firewall/rollback\">{csrf}\
<input type=\"hidden\" name=\"operation_id\" value=\"{id}\">\
<input type=\"hidden\" name=\"revision\" value=\"{revision}\">\
<button type=\"submit\">Вернуть сейчас</button></form>\
<p><a href=\"/firewall\">Назад к firewall</a></p></section></main>",
            id = escape(&pending.id),
            revision = escape(&pending.candidate_revision),
            csrf = hidden_csrf(session.csrf()),
            deadline = escape(&deadline),
        ),
    )
    .into_response();
    ([(header::CONNECTION, "close")], response).into_response()
}

async fn confirm(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<PendingForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::Confirm {
            operation_id: form.operation_id,
            revision: form.revision.clone(),
            draft_revision: form.revision,
        },
        Duration::from_millis(app.config.firewall_timeout_ms.max(15_000)),
    )
    .await;
    flash_result(result)
}

async fn rollback(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<PendingForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::Rollback {
            operation_id: form.operation_id,
            revision: form.revision,
        },
        Duration::from_millis(app.config.firewall_timeout_ms.max(15_000)),
    )
    .await;
    flash_result(result)
}

async fn toggle_rule(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<ToggleForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    let mut draft = status.draft;
    if let Err(error) = draft.set_rule_enabled(&form.id, form.enabled) {
        return redirect(&firewall_location(&format!("{error:#}"), true));
    }
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::Preview { draft },
        Duration::from_millis(app.config.firewall_timeout_ms.max(10_000)),
    )
    .await;
    flash_result(result)
}

async fn delete_rule(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<DeleteForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    let mut draft = status.draft;
    if let Err(error) = draft.remove_rule(&form.id) {
        return redirect(&firewall_location(&format!("{error:#}"), true));
    }
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::Preview { draft },
        Duration::from_millis(app.config.firewall_timeout_ms.max(10_000)),
    )
    .await;
    flash_result(result)
}

async fn add_rule(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<RuleForm>,
) -> Response {
    if let Err(response) = admin_change(&app, &headers, &form.csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    let forward_enabled = status.supported_hooks.iter().any(|hook| hook == "forward");
    let mut draft = status.draft;
    let rule = match parse_rule(form, forward_enabled) {
        Ok(rule) => rule,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    if let Err(error) = draft.append_rule_with_forward(rule, forward_enabled) {
        return redirect(&firewall_location(&format!("{error:#}"), true));
    }
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::Preview { draft },
        Duration::from_millis(app.config.firewall_timeout_ms.max(10_000)),
    )
    .await;
    flash_result(result)
}

async fn read_iptables_import(mut multipart: Multipart) -> Result<IptablesImportFields, String> {
    let mut fields = IptablesImportFields::default();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|error| format!("разобрать загрузку: {error}"))?
    {
        let name = field.name().unwrap_or_default().to_owned();
        match name.as_str() {
            "csrf" | "family" | "rules_text" | "rules_file" => {}
            _ => continue,
        }
        let bytes = field
            .bytes()
            .await
            .map_err(|error| format!("прочитать поле {name}: {error}"))?;
        if bytes.len() > MAX_IPTABLES_INPUT {
            return Err(format!(
                "поле {name} больше {} KiB",
                MAX_IPTABLES_INPUT / 1024
            ));
        }
        match name.as_str() {
            "csrf" => set_import_string(&mut fields.csrf, bytes.as_ref(), "csrf")?,
            "family" => set_import_string(&mut fields.family, bytes.as_ref(), "family")?,
            "rules_text" => {
                let text = decode_import_text(bytes.as_ref(), "текст iptables-save")?;
                set_import_value(&mut fields.rules_text, text, "rules_text")?;
            }
            "rules_file" => set_import_value(&mut fields.rules_file, bytes.to_vec(), "rules_file")?,
            _ => unreachable!("известные имена полей проверены выше"),
        }
    }
    Ok(fields)
}

fn set_import_string(slot: &mut Option<String>, bytes: &[u8], name: &str) -> Result<(), String> {
    let value = decode_import_text(bytes, name)?;
    set_import_value(slot, value, name)
}

fn set_import_value<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("поле {name} передано несколько раз"));
    }
    *slot = Some(value);
    Ok(())
}

fn decode_import_text(bytes: &[u8], source: &str) -> Result<String, String> {
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| format!("{source}: ожидается UTF-8"))
}

fn select_import_text(
    file: Option<Vec<u8>>,
    pasted: Option<String>,
) -> Result<(String, &'static str), String> {
    let (text, source) = match file {
        Some(bytes) => (decode_import_text(&bytes, "файл правил")?, "из файла"),
        None => (
            pasted.ok_or_else(|| "выберите файл или вставьте текст правил".to_owned())?,
            "из поля вставки",
        ),
    };
    if text.trim().is_empty() {
        return Err("источник правил пуст".into());
    }
    Ok((text, source))
}

async fn import_iptables(
    State(app): State<Shared>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    let fields = match read_iptables_import(multipart).await {
        Ok(fields) => fields,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    let csrf = fields.csrf.as_deref().unwrap_or_default();
    if let Err(response) = admin_change(&app, &headers, csrf).await {
        return response;
    }
    let session = crate::auth::require(&app.sessions, &headers).unwrap();
    let status = match status_for(&app, &session.user).await {
        Ok(status) => status,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    if !status.writable {
        return redirect(&firewall_location("запись firewall недоступна", true));
    }
    let family = match fields.family.as_deref().unwrap_or_default() {
        "ipv4" => RuleFamily::Ipv4,
        "ipv6" => RuleFamily::Ipv6,
        _ => return redirect(&firewall_location("неизвестное семейство", true)),
    };
    let first_order = status
        .draft
        .rules
        .iter()
        .map(|r| r.order)
        .max()
        .unwrap_or(0);
    let (rules_text, input_source) = match select_import_text(fields.rules_file, fields.rules_text)
    {
        Ok(selected) => selected,
        Err(error) => return redirect(&firewall_location(&error, true)),
    };
    let mut report = match convert_iptables_save(&rules_text, family, first_order) {
        Ok(report) => report,
        Err(error) => {
            return redirect(&firewall_location(
                &format!("ошибка конвертации: {error:#}"),
                true,
            ));
        }
    };
    strip_iptables_interfaces(&mut report.rules);
    if report.rules.is_empty() {
        let details = report
            .issues
            .iter()
            .take(5)
            .map(|i| format!("строка {}: {}", i.line, i.message))
            .collect::<Vec<_>>()
            .join("; ");
        return redirect(&firewall_location(
            &format!(
                "подходящих правил не найдено{}",
                if details.is_empty() {
                    String::new()
                } else {
                    format!("; {details}")
                }
            ),
            true,
        ));
    }
    let forward_enabled = status.supported_hooks.iter().any(|hook| hook == "forward");
    let converted = report.rules.len();
    let mut draft = status.draft;
    for rule in report.rules.drain(..) {
        if let Err(error) = draft.append_rule_with_forward(rule, forward_enabled) {
            return redirect(&firewall_location(
                &format!("конвертация прервана: {error:#}; черновик не сохранён"),
                true,
            ));
        }
    }
    let safety = format!(
        "Во входной таблице filter: {} правил; разобрано: {}; не импортировано: {}; переходов в пользовательские chain развёрнуто: {}.",
        report.input_rules,
        report.converted_input_rules,
        report.skipped_input_rules,
        report.expanded_user_chain_rules
    );
    let skipped = report
        .issues
        .iter()
        .take(4)
        .map(|i| format!("строка {}: {}", i.line, i.message))
        .collect::<Vec<_>>()
        .join("; ");
    let summary = format!(
        "Получено правил политики: {converted} {input_source}. {safety} Диагностических сообщений: {}. {}",
        report.issues.len(),
        skipped
    );
    let result = helper::firewall(
        &app.config.helper_socket,
        &session.user,
        FirewallCommand::Preview { draft },
        Duration::from_millis(app.config.firewall_timeout_ms.max(10_000)),
    )
    .await;
    match result {
        Ok(result) if result.ok => redirect(&firewall_location(
            &format!("{summary} {}", result.message),
            false,
        )),
        Ok(result) => redirect(&firewall_location(
            &format!("{summary} Ошибка проверки: {}", result.message),
            true,
        )),
        Err(error) => redirect(&firewall_location(
            &format!("{summary} Ошибка проверки: {error:#}"),
            true,
        )),
    }
}

fn firewall_location(message: &str, error: bool) -> String {
    let key = if error { "err" } else { "msg" };
    format!("/firewall?{key}={}", crate::web::encode(message))
}

fn flash_result(result: Result<FirewallResult, anyhow::Error>) -> Response {
    match result {
        Ok(result) => redirect(&firewall_location(&result.message, !result.ok)),
        Err(error) => redirect(&firewall_location(&format!("{error:#}"), true)),
    }
}

async fn admin_change(
    app: &crate::web::App,
    headers: &HeaderMap,
    csrf: &str,
) -> Result<(), Response> {
    let session = crate::auth::require(&app.sessions, headers)?;
    if !session.role.at_least(Role::Admin) {
        return Err(forbidden());
    }
    if !csrf_ok(&session, csrf) {
        return Err(redirect(&flash_location("CSRF-токен неверен", true)));
    }
    if !same_origin(
        headers,
        &"/firewall".parse().expect("статический URI"),
        app.config.public_origin.as_deref(),
    ) {
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok());
        let host = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok());
        eprintln!("web-socat rejected firewall POST origin={origin:?} host={host:?}");
        return Err(redirect(&firewall_location(
            "Запрос с чужого источника",
            true,
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Sessions;
    use crate::config::Config;
    use crate::web::App;
    use axum::http::{HeaderMap, StatusCode, header};
    use std::sync::Arc;

    #[test]
    fn forward_option_is_shown_only_when_helper_reports_support() {
        assert!(add_form("csrf", true).contains("value=\"forward\""));
        assert!(!add_form("csrf", false).contains("value=\"forward\""));
    }

    #[test]
    fn rule_order_limit_is_rendered_from_shared_constant() {
        let form = add_form("csrf", false);
        assert!(form.contains(&format!("max=\"{MAX_RULES}\"")));
        assert_eq!(MAX_RULES, 3500);
    }

    #[test]
    fn rule_row_shows_the_complete_imported_match() {
        let mut item = FirewallRule {
            id: "full".into(),
            enabled: true,
            order: 1,
            source_table: RuleSourceTable::Filter,
            hook: RuleHook::Forward,
            family: RuleFamily::Ipv4,
            protocol: RuleProtocol::Tcp,
            source: "10.0.0.0/8".into(),
            destination: "192.168.0.0/16".into(),
            destination_port: PortRange { start: 80, end: 80 },
            additional_destination_ports: vec![PortRange {
                start: 443,
                end: 443,
            }],
            source_ports: vec![PortRange {
                start: 8080,
                end: 8085,
            }],
            connection_states: vec![firewall_protocol::ConnectionState::Established],
            icmp_type: None,
            source_negated: false,
            destination_negated: false,
            tcp_flags: None,
            interface: Some("ens18.100".into()),
            interface_negated: false,
            input_interface: None,
            input_interface_negated: false,
            output_interface: Some("ens18".into()),
            output_interface_negated: false,
            reject_with: None,
            action: RuleAction::Allow,
            comment: String::new(),
            match_expressions: Vec::new(),
            nft_action: None,
            nft_action_args: None,
        };
        let row = rule_row(&item, "csrf", true);
        assert!(row.contains("dports 443-443"));
        assert!(row.contains("sports 8080-8085"));
        assert!(row.contains("ct established"));
        assert!(row.contains("in ens18.100 / out ens18"));

        item.protocol = RuleProtocol::Icmp;
        item.icmp_type = Some("echo-request".into());
        assert!(rule_row(&item, "csrf", true).contains("icmp echo-request"));
    }

    #[test]
    fn import_form_accepts_file_or_pasted_utf8_text() {
        let form = iptables_import_form("csrf");
        assert!(form.contains("enctype=\"multipart/form-data\""));
        assert!(form.contains("name=\"rules_file\" type=\"file\""));
        assert!(form.contains(&format!("maxlength=\"{MAX_IPTABLES_INPUT}\"")));
        assert!(!form.contains("required"));
    }

    #[test]
    fn import_source_prefers_file_and_rejects_empty_input() {
        let (text, source) = select_import_text(
            Some(b"\xef\xbb\xbf*filter\nCOMMIT\n".to_vec()),
            Some("pasted".into()),
        )
        .unwrap();
        assert_eq!(text, "*filter\nCOMMIT\n");
        assert_eq!(source, "из файла");
        assert_eq!(
            select_import_text(None, Some("-A INPUT -j ACCEPT".into()))
                .unwrap()
                .1,
            "из поля вставки"
        );
        assert!(select_import_text(None, None).is_err());
        assert!(select_import_text(Some(Vec::new()), None).is_err());
        assert!(decode_import_text(&[0xff], "файл правил").is_err());
    }

    #[test]
    fn emergency_banner_explains_read_only_mode_and_escapes_text() {
        let banner = emergency_banner(Some("<table> не совпадает"));
        assert!(banner.contains("role=\"alert\""));
        assert!(banner.contains("&lt;table&gt; не совпадает"));
        assert!(!banner.contains("<table>"));
        assert!(emergency_banner(None).is_empty());
    }

    fn app() -> Arc<App> {
        Arc::new(App {
            config: Config {
                listen: "127.0.0.1:0".into(),
                public_origin: None,
                relays_config: "/tmp/relays.toml".into(),
                stats_dir: "/tmp/socat-rust".into(),
                tls_certificate: "/tmp/panel.crt".into(),
                tls_private_key: "/tmp/panel.key".into(),
                session_hours: 8,
                stale_seconds: 30,
                command_timeout_ms: 2_000,
                helper_socket: "/tmp/helper.sock".into(),
                history_file: "/tmp/history.jsonl".into(),
                history_limit: 20,
                user: Vec::new(),
                allowed_networks: vec!["127.0.0.1/32".parse().unwrap()],
                firewall_timeout_ms: 5_000,
            },
            sessions: Sessions::default(),
        })
    }

    fn request_headers(token: &str, origin: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{}={token}", crate::auth::COOKIE_NAME)
                .parse()
                .unwrap(),
        );
        headers.insert(header::HOST, "panel:8443".parse().unwrap());
        if let Some(origin) = origin {
            headers.insert(header::ORIGIN, origin.parse().unwrap());
        }
        headers
    }

    #[tokio::test]
    async fn mutation_gate_accepts_admin_with_matching_csrf_and_origin() {
        let app = app();
        let token = app
            .sessions
            .create("administrator", Role::Admin, Duration::from_secs(60));
        let session = app.sessions.get(&token).unwrap();
        let headers = request_headers(&token, Some("https://panel:8443"));

        assert!(
            admin_change(app.as_ref(), &headers, session.csrf())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn mutation_gate_rejects_missing_or_invalid_csrf_and_foreign_origin() {
        let app = app();
        let token = app
            .sessions
            .create("administrator", Role::Admin, Duration::from_secs(60));
        let valid = app.sessions.get(&token).unwrap();
        let headers = request_headers(&token, Some("https://panel:8443"));

        let missing = admin_change(app.as_ref(), &headers, "").await.unwrap_err();
        assert_eq!(missing.status(), StatusCode::SEE_OTHER);
        let invalid = admin_change(app.as_ref(), &headers, "wrong-token")
            .await
            .unwrap_err();
        assert_eq!(invalid.status(), StatusCode::SEE_OTHER);
        assert_eq!(valid.role, Role::Admin);

        let foreign = request_headers(&token, Some("https://attacker.example"));
        let response = admin_change(app.as_ref(), &foreign, valid.csrf())
            .await
            .unwrap_err();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(
            response.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .contains("/firewall?err=")
        );
    }

    #[tokio::test]
    async fn mutation_gate_rejects_observer_and_missing_sessions() {
        let app = app();
        let token = app
            .sessions
            .create("observer", Role::Observer, Duration::from_secs(60));
        let session = app.sessions.get(&token).unwrap();
        let headers = request_headers(&token, Some("https://panel:8443"));
        let response = admin_change(app.as_ref(), &headers, session.csrf())
            .await
            .unwrap_err();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = admin_change(app.as_ref(), &HeaderMap::new(), "valid-looking-token")
            .await
            .unwrap_err();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/login");
    }
}
