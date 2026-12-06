use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

mod iptables;
pub use iptables::{
    IptablesAuditRecord, IptablesAuditStatus, IptablesImportReport, IptablesIssue,
    MAX_IPTABLES_INPUT, convert_iptables_save, strip_iptables_interfaces,
};

pub const PROTOCOL_VERSION: u16 = 3;
pub const TABLE_FAMILY: &str = "inet";
pub const TABLE_NAME: &str = "snb";
pub const OWNER_MARKER: &str = "snb-web-socat-v1";
pub const MAX_RULES: usize = 5000;
pub const MAX_WIRE_BYTES: usize = 8_388_608;
pub const BASE_PRIORITY: i32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleFamily {
    Ipv4,
    Ipv6,
}

impl RuleFamily {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        }
    }

    fn accepts(self, net: &IpNet) -> bool {
        matches!(
            (self, net),
            (Self::Ipv4, IpNet::V4(_)) | (Self::Ipv6, IpNet::V6(_))
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleHook {
    Prerouting,
    Input,
    Output,
    Forward,
    Postrouting,
}

impl RuleHook {
    pub fn label(self) -> &'static str {
        match self {
            Self::Prerouting => "PREROUTING",
            Self::Input => "INPUT",
            Self::Output => "OUTPUT",
            Self::Forward => "FORWARD",
            Self::Postrouting => "POSTROUTING",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSourceTable {
    Raw,
    Mangle,
    Nat,
    Filter,
}

impl Default for RuleSourceTable {
    fn default() -> Self {
        Self::Filter
    }
}

impl RuleSourceTable {
    fn label(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Mangle => "mangle",
            Self::Nat => "nat",
            Self::Filter => "filter",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleProtocol {
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Gre,
}

impl RuleProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Any => "ANY",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Icmp => "ICMP",
            Self::Icmpv6 => "ICMPv6",
            Self::Gre => "GRE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Drop,
    Reject,
}

impl RuleAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Drop => "drop",
            Self::Reject => "reject",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionState {
    New,
    Established,
    Related,
    Invalid,
    Untracked,
}

impl ConnectionState {
    pub fn label(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Established => "established",
            Self::Related => "related",
            Self::Invalid => "invalid",
            Self::Untracked => "untracked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressCondition {
    pub network: String,
    #[serde(default)]
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    pub id: String,
    pub enabled: bool,
    pub order: u32,
    #[serde(default)]
    pub source_table: RuleSourceTable,
    pub hook: RuleHook,
    pub family: RuleFamily,
    pub protocol: RuleProtocol,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_sources: Vec<AddressCondition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_destinations: Vec<AddressCondition>,
    pub destination_port: PortRange,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_destination_ports: Vec<PortRange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_ports: Vec<PortRange>,
    #[serde(default)]
    pub source_ports_negated: bool,
    #[serde(default)]
    pub destination_ports_negated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connection_states: Vec<ConnectionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<String>,
    #[serde(default)]
    pub source_negated: bool,
    #[serde(default)]
    pub destination_negated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_interface: Option<String>,
    #[serde(default)]
    pub input_interface_negated: bool,
    #[serde(default)]
    pub interface_negated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_interface: Option<String>,
    #[serde(default)]
    pub output_interface_negated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_with: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_uid: Option<String>,
    #[serde(default)]
    pub owner_uid_negated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    pub action: RuleAction,
    #[serde(default)]
    pub comment: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_expressions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nft_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nft_action_args: Option<String>,
}

impl FirewallRule {
    pub fn matches(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.hook == other.hook
            && self.source_table == other.source_table
            && self.family == other.family
            && self.protocol == other.protocol
            && self.source == other.source
            && self.source_negated == other.source_negated
            && self.destination == other.destination
            && self.destination_negated == other.destination_negated
            && self.additional_sources == other.additional_sources
            && self.additional_destinations == other.additional_destinations
            && self.destination_port == other.destination_port
            && self.additional_destination_ports == other.additional_destination_ports
            && self.source_ports == other.source_ports
            && self.source_ports_negated == other.source_ports_negated
            && self.destination_ports_negated == other.destination_ports_negated
            && self.connection_states == other.connection_states
            && self.icmp_type == other.icmp_type
            && self.tcp_flags == other.tcp_flags
            && self.interface == other.interface
            && self.interface_negated == other.interface_negated
            && self.input_interface == other.input_interface
            && self.input_interface_negated == other.input_interface_negated
            && self.output_interface == other.output_interface
            && self.output_interface_negated == other.output_interface_negated
            && self.reject_with == other.reject_with
            && self.owner_uid == other.owner_uid
            && self.owner_uid_negated == other.owner_uid_negated
            && self.log_prefix == other.log_prefix
            && self.log_level == other.log_level
            && self.action == other.action
            && self.match_expressions == other.match_expressions
            && self.nft_action == other.nft_action
            && self.nft_action_args == other.nft_action_args
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyDocument {
    pub schema_version: u16,
    pub revision: String,
    pub rules: Vec<FirewallRule>,
}

impl Default for PolicyDocument {
    fn default() -> Self {
        let mut policy = Self {
            schema_version: 1,
            revision: String::new(),
            rules: Vec::new(),
        };
        policy.revision = policy.computed_revision();
        policy
    }
}

impl PolicyDocument {
    pub fn new(mut rules: Vec<FirewallRule>) -> Result<Self> {
        rules.sort_by_key(|rule| rule.order);
        let mut policy = Self {
            schema_version: 1,
            revision: String::new(),
            rules,
        };
        policy.revision = policy.computed_revision();
        policy.validate()?;
        Ok(policy)
    }

    pub fn refresh_revision(&mut self) {
        self.revision = self.computed_revision();
    }

    pub fn computed_revision(&self) -> String {
        let canonical = serde_json::json!({
            "schema_version": self.schema_version,
            "rules": self.rules,
        });
        sha256_hex(canonical.to_string().as_bytes())
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            bail!("поддерживается только schema_version = 1");
        }
        if self.rules.len() > MAX_RULES {
            bail!("больше {MAX_RULES} правил");
        }
        let mut ids = HashSet::new();
        let mut orders = HashSet::new();
        for rule in &self.rules {
            if rule.id.is_empty()
                || rule.id.len() > 64
                || !rule
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
            {
                bail!(
                    "ID {:?}: нужны 1..64 символа A-Z, a-z, 0-9, - _ . :",
                    rule.id
                );
            }
            if !ids.insert(rule.id.as_str()) {
                bail!("повтор ID правила: {}", rule.id);
            }
            if rule.order == 0 || rule.order > MAX_RULES as u32 {
                bail!("{}: order должен быть 1..{MAX_RULES}", rule.id);
            }
            let hook_allowed = match rule.source_table {
                RuleSourceTable::Raw => {
                    matches!(rule.hook, RuleHook::Prerouting | RuleHook::Output)
                }
                RuleSourceTable::Mangle => true,
                RuleSourceTable::Nat => matches!(
                    rule.hook,
                    RuleHook::Prerouting
                        | RuleHook::Input
                        | RuleHook::Output
                        | RuleHook::Postrouting
                ),
                RuleSourceTable::Filter => matches!(
                    rule.hook,
                    RuleHook::Input | RuleHook::Output | RuleHook::Forward
                ),
            };
            if !hook_allowed {
                bail!(
                    "{}: hook {} не поддерживается для таблицы {}",
                    rule.id,
                    rule.hook.label(),
                    rule.source_table.label()
                );
            }
            if !orders.insert(rule.order) {
                bail!("повтор order = {}", rule.order);
            }
            if rule.destination_port.start == 0
                || rule.destination_port.end == 0
                || rule.destination_port.start > rule.destination_port.end
            {
                bail!(
                    "{}: диапазон портов должен быть 1..65535 и не обратным",
                    rule.id
                );
            }
            for port in &rule.additional_destination_ports {
                validate_port_range(port, &rule.id, "дополнительный порт назначения")?;
            }
            for port in &rule.source_ports {
                validate_port_range(port, &rule.id, "порт источника")?;
            }
            if rule.source_negated && rule.source.trim().is_empty() {
                bail!("{}: отрицание источника задано без адреса", rule.id);
            }
            if rule.destination_negated && rule.destination.trim().is_empty() {
                bail!("{}: отрицание назначения задано без адреса", rule.id);
            }
            if rule.source_ports_negated && rule.source_ports.is_empty() {
                bail!("{}: отрицание портов источника задано без портов", rule.id);
            }
            if rule.destination_ports_negated
                && rule.destination_port
                    == (PortRange {
                        start: 1,
                        end: 65535,
                    })
                && rule.additional_destination_ports.is_empty()
            {
                bail!("{}: отрицание портов назначения задано без портов", rule.id);
            }
            if rule.interface_negated && rule.interface.is_none() {
                bail!("{}: отрицание интерфейса задано без интерфейса", rule.id);
            }
            if rule.output_interface_negated && rule.output_interface.is_none() {
                bail!(
                    "{}: отрицание выходного интерфейса задано без интерфейса",
                    rule.id
                );
            }
            if rule.tcp_flags.is_some() && rule.protocol != RuleProtocol::Tcp {
                bail!("{}: TCP flags заданы не для TCP", rule.id);
            }
            if let Some(flags) = &rule.tcp_flags
                && (flags.is_empty()
                    || flags.len() > 128
                    || !flags.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b' ' | b'/' | b',' | b'!' | b'-')
                    }))
            {
                bail!("{}: недопустимые TCP flags {:?}", rule.id, flags);
            }
            if rule.icmp_type.is_some()
                && !matches!(rule.protocol, RuleProtocol::Icmp | RuleProtocol::Icmpv6)
            {
                bail!("{}: тип ICMP задан для другого протокола", rule.id);
            }
            if let Some(icmp_type) = &rule.icmp_type
                && (icmp_type.is_empty()
                    || icmp_type.len() > 64
                    || !icmp_type.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                    }))
            {
                bail!("{}: недопустимый тип ICMP {:?}", rule.id, icmp_type);
            }
            let source = parse_optional_network(&rule.source)
                .with_context(|| format!("{}: CIDR источника {}", rule.id, rule.source))?;
            let destination = parse_optional_network(&rule.destination)
                .with_context(|| format!("{}: CIDR назначения {}", rule.id, rule.destination))?;
            if source.is_some_and(|network| !rule.family.accepts(&network))
                || destination.is_some_and(|network| !rule.family.accepts(&network))
            {
                bail!(
                    "{}: семейство {} не совпадает с сетями",
                    rule.id,
                    rule.family.label()
                );
            }
            for condition in rule
                .additional_sources
                .iter()
                .chain(&rule.additional_destinations)
            {
                let network: IpNet = condition.network.parse().with_context(|| {
                    format!(
                        "{}: некорректная дополнительная сеть {}",
                        rule.id, condition.network
                    )
                })?;
                if !rule.family.accepts(&network) {
                    bail!(
                        "{}: дополнительная сеть {} не совпадает с семейством",
                        rule.id,
                        condition.network
                    );
                }
            }
            if let Some(interface) = &rule.interface
                && (interface.is_empty()
                    || interface.len() > 15
                    || !interface.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@')
                    }))
            {
                bail!("{}: недопустимое имя интерфейса {:?}", rule.id, interface);
            }
            if let Some(interface) = &rule.input_interface
                && (interface.is_empty()
                    || interface.len() > 15
                    || !interface.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'@')
                    }))
            {
                bail!(
                    "{}: недопустимое имя входного интерфейса {:?}",
                    rule.id,
                    interface
                );
            }
            if rule.input_interface_negated && rule.input_interface.is_none() {
                bail!(
                    "{}: отрицание входного интерфейса задано без интерфейса",
                    rule.id
                );
            }
            if let Some(interface) = &rule.output_interface
                && (interface.is_empty()
                    || interface.len() > 15
                    || !interface.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@')
                    }))
            {
                bail!(
                    "{}: недопустимое имя выходного интерфейса {:?}",
                    rule.id,
                    interface
                );
            }
            if rule.output_interface.is_some()
                && rule.hook != RuleHook::Output
                && rule.hook != RuleHook::Forward
                && rule.hook != RuleHook::Postrouting
            {
                bail!(
                    "{}: выходной интерфейс допустим только для OUTPUT/FORWARD/POSTROUTING",
                    rule.id
                );
            }
            for expression in &rule.match_expressions {
                if expression.trim().is_empty()
                    || expression.len() > 256
                    || expression.chars().any(char::is_control)
                    || expression.contains(';')
                {
                    bail!("{}: недопустимое match expression", rule.id);
                }
            }
            if let Some(action) = &rule.nft_action {
                if action != &action.to_ascii_lowercase()
                    || !matches!(
                        action.as_str(),
                        "log"
                            | "dnat"
                            | "snat"
                            | "redirect"
                            | "masquerade"
                            | "ct_mark_set"
                            | "ct_mark_restore"
                            | "meta_mark_restore"
                            | "meta_mark_set"
                            | "meta_dscp_set"
                            | "ip_tos_set"
                            | "continue"
                            | "return"
                    )
                {
                    bail!("{}: недопустимое nft-действие", rule.id);
                }
                validate_nft_action(rule, action)?;
            }
            if rule.nft_action_args.is_some() && rule.nft_action.is_none() {
                bail!("{}: nft-аргументы заданы без действия", rule.id);
            }
            if let Some(owner_uid) = &rule.owner_uid
                && (owner_uid.is_empty()
                    || owner_uid.len() > 64
                    || !owner_uid
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
            {
                bail!("{}: недопустимый владелец сокета {:?}", rule.id, owner_uid);
            }
            if rule.owner_uid.is_some()
                && !matches!(rule.hook, RuleHook::Output | RuleHook::Postrouting)
            {
                bail!(
                    "{}: owner допускается только на OUTPUT/POSTROUTING",
                    rule.id
                );
            }
            if rule.owner_uid_negated && rule.owner_uid.is_none() {
                bail!("{}: отрицание owner задано без UID", rule.id);
            }
            if let Some(prefix) = &rule.log_prefix
                && (prefix.len() > 128 || prefix.chars().any(char::is_control))
            {
                bail!("{}: недопустимый LOG prefix", rule.id);
            }
            if rule.log_level.as_deref().is_some_and(|level| {
                !matches!(
                    level,
                    "emerg" | "alert" | "crit" | "err" | "warn" | "notice" | "info" | "debug"
                )
            }) {
                bail!("{}: недопустимый LOG level", rule.id);
            }
            if (rule.log_prefix.is_some() || rule.log_level.is_some())
                && rule.nft_action.as_deref() != Some("log")
            {
                bail!("{}: LOG параметры заданы без действия log", rule.id);
            }
            if let Some(with) = &rule.reject_with
                && (with.len() > 64
                    || !with.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')
                    }))
            {
                bail!("{}: недопустимый reject-with {:?}", rule.id, with);
            }
            if rule.reject_with.is_some() && rule.action != RuleAction::Reject {
                bail!("{}: reject-with задан без действия reject", rule.id);
            }
            if rule.comment.len() > 512 || rule.comment.chars().any(char::is_control) {
                bail!(
                    "{}: комментарий длиннее 512 символов или содержит управляющие символы",
                    rule.id
                );
            }
        }
        if self.revision != self.computed_revision() {
            bail!("ревизия политики не соответствует содержимому");
        }
        Ok(())
    }

    pub fn validate_with_disabled_forward(&self) -> Result<()> {
        self.validate_with_forward(false)
    }

    pub fn validate_with_forward(&self, forward_enabled: bool) -> Result<()> {
        self.validate()?;
        if !forward_enabled && self.rules.iter().any(|rule| rule.hook == RuleHook::Forward) {
            bail!("FORWARD скрыт до подтверждения роли IP-маршрутизатора");
        }
        Ok(())
    }

    pub fn validate_draft(&self) -> Result<()> {
        self.validate_draft_with_forward(false)
    }

    pub fn validate_draft_with_forward(&self, forward_enabled: bool) -> Result<()> {
        if self.schema_version != 1 {
            bail!("поддерживается только schema_version = 1");
        }
        let mut copy = self.clone();
        copy.refresh_revision();
        copy.validate_with_forward(forward_enabled)
    }

    pub fn set_rule_enabled(&mut self, id: &str, enabled: bool) -> Result<()> {
        if !self.rules.iter().any(|rule| rule.id == id) {
            bail!("правило не найдено: {id}");
        }
        self.rules.iter_mut().for_each(|rule| {
            if rule.id == id {
                rule.enabled = enabled;
            }
        });
        self.refresh_revision();
        Ok(())
    }

    pub fn append_rule(&mut self, rule: FirewallRule) -> Result<()> {
        self.append_rule_with_forward(rule, false)
    }

    pub fn append_rule_with_forward(
        &mut self,
        rule: FirewallRule,
        forward_enabled: bool,
    ) -> Result<()> {
        if self.rules.len() >= MAX_RULES {
            bail!("достигнут предел {MAX_RULES} правил");
        }
        self.rules.push(rule);
        self.refresh_revision();
        self.validate_draft_with_forward(forward_enabled)
    }

    pub fn remove_rule(&mut self, id: &str) -> Result<()> {
        let before = self.rules.len();
        self.rules.retain(|rule| rule.id != id);
        if self.rules.len() == before {
            bail!("правило не найдено: {id}");
        }
        self.refresh_revision();
        Ok(())
    }

    pub fn enabled_rules(&self) -> impl Iterator<Item = &FirewallRule> {
        let mut rules: Vec<_> = self.rules.iter().filter(|rule| rule.enabled).collect();
        rules.sort_by_key(|rule| rule.order);
        rules.into_iter()
    }
}

fn parse_optional_network(value: &str) -> Result<Option<IpNet>> {
    if value.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(value.trim().parse()?))
    }
}

fn validate_port_range(port: &PortRange, id: &str, label: &str) -> Result<()> {
    if port.start == 0 || port.end == 0 || port.start > port.end {
        bail!("{id}: {label} должен быть в 1..65535 и не обратным");
    }
    Ok(())
}

fn validate_nft_action(rule: &FirewallRule, action: &str) -> Result<()> {
    let args = rule.nft_action_args.as_deref().unwrap_or_default();
    match action {
        "log" | "masquerade" | "ct_mark_restore" | "meta_mark_restore" | "continue" | "return" => {
            if !args.is_empty() {
                bail!("{}: действие {action} не принимает аргументы", rule.id);
            }
        }
        "dnat" | "snat" => {
            if rule.source_table != RuleSourceTable::Nat {
                bail!("{}: {action} допустим только в nat", rule.id);
            }
            let (address, port) = args
                .split_once(':')
                .map_or((args, None), |(address, port)| (address, Some(port)));
            address
                .parse::<std::net::Ipv4Addr>()
                .with_context(|| format!("{}: некорректный {action} address", rule.id))?;
            if let Some(port) = port {
                validate_nft_port_argument(port, &rule.id)?;
            }
        }
        "redirect" => {
            if rule.source_table != RuleSourceTable::Nat {
                bail!("{}: redirect допустим только в nat", rule.id);
            }
            validate_nft_port_argument(args, &rule.id)?;
        }
        "ct_mark_set" | "meta_mark_set" => {
            if !matches!(
                rule.source_table,
                RuleSourceTable::Mangle | RuleSourceTable::Nat
            ) {
                bail!("{}: действие метки допустимо только в mangle/nat", rule.id);
            }
            validate_u32_literal(args, &rule.id)?;
        }
        "ip_tos_set" => {
            if rule.source_table != RuleSourceTable::Mangle {
                bail!("{}: установка TOS допустима только в mangle", rule.id);
            }
            parse_u32_literal(args, &rule.id)?;
        }
        "meta_dscp_set" => {
            if rule.source_table != RuleSourceTable::Mangle {
                bail!("{}: установка DSCP допустима только в mangle", rule.id);
            }
            validate_u32_literal(args, &rule.id)?;
        }
        _ => bail!("{}: недопустимое nft-действие {action}", rule.id),
    }
    Ok(())
}

fn validate_nft_port_argument(value: &str, id: &str) -> Result<()> {
    let (start, end) = value
        .split_once('-')
        .map_or((value, None), |(start, end)| (start, Some(end)));
    let start = start
        .parse::<u16>()
        .with_context(|| format!("{id}: некорректный порт назначения"))?;
    let end = end
        .map(|value| value.parse::<u16>())
        .transpose()
        .with_context(|| format!("{id}: некорректный диапазон портов"))?
        .unwrap_or(start);
    if start == 0 || end == 0 || start > end {
        bail!("{id}: диапазон портов должен быть 1..65535 и не обратным");
    }
    Ok(())
}

fn parse_u32_literal(value: &str, id: &str) -> Result<u32> {
    if let Some(hex) = value.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).with_context(|| format!("{id}: некорректное hex-значение"))
    } else {
        value
            .parse::<u32>()
            .with_context(|| format!("{id}: некорректное целое число"))
    }
}

fn validate_u32_literal(value: &str, id: &str) -> Result<()> {
    parse_u32_literal(value, id).map(|_| ())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

pub fn validate_interface_exists(interface: &str) -> Result<()> {
    let path = std::path::Path::new("/sys/class/net").join(interface);
    if !path.exists() {
        bail!("интерфейс {interface} не существует");
    }
    Ok(())
}

pub fn nft_batch(policy: &PolicyDocument, table_exists: bool) -> Result<String> {
    nft_batch_with_priority(policy, table_exists, BASE_PRIORITY, false)
}

pub fn nft_batch_with_forward(
    policy: &PolicyDocument,
    table_exists: bool,
    forward_enabled: bool,
) -> Result<String> {
    nft_batch_with_priority(policy, table_exists, BASE_PRIORITY, forward_enabled)
}

pub fn nft_batch_with_priority(
    policy: &PolicyDocument,
    table_exists: bool,
    filter_priority: i32,
    forward_enabled: bool,
) -> Result<String> {
    policy.validate_with_forward(forward_enabled)?;
    let mut output = String::new();
    if table_exists {
        output.push_str("delete table inet snb\n");
    }
    output.push_str(&format!(
        "table inet snb {{\n  chain owner {{\n    comment \"rev:{} {OWNER_MARKER}\";\n  }}\n",
        policy.revision
    ));
    let mut groups = Vec::new();
    for source_table in [
        RuleSourceTable::Raw,
        RuleSourceTable::Mangle,
        RuleSourceTable::Nat,
        RuleSourceTable::Filter,
    ] {
        for hook in [
            RuleHook::Prerouting,
            RuleHook::Input,
            RuleHook::Forward,
            RuleHook::Output,
            RuleHook::Postrouting,
        ] {
            let rules: Vec<_> = policy
                .enabled_rules()
                .filter(|rule| rule.source_table == source_table && rule.hook == hook)
                .collect();
            let required_filter_base = source_table == RuleSourceTable::Filter
                && matches!(hook, RuleHook::Input | RuleHook::Output);
            if rules.is_empty() && !required_filter_base {
                continue;
            }
            if hook == RuleHook::Forward && !forward_enabled {
                bail!("FORWARD скрыт до подтверждения роли IP-маршрутизатора");
            }
            let chain = format!(
                "{}_{}",
                source_table.label(),
                hook.label().to_ascii_lowercase()
            );
            let (chain_type, priority) = match source_table {
                RuleSourceTable::Raw => ("filter", -300),
                RuleSourceTable::Mangle => (
                    if hook == RuleHook::Output {
                        "route"
                    } else {
                        "filter"
                    },
                    if hook == RuleHook::Prerouting {
                        -151
                    } else {
                        -150
                    },
                ),
                RuleSourceTable::Nat => (
                    "nat",
                    if hook == RuleHook::Postrouting {
                        99
                    } else {
                        -100
                    },
                ),
                RuleSourceTable::Filter => ("filter", filter_priority),
            };
            groups.push((chain, chain_type, hook, priority, rules));
        }
    }
    for (chain, chain_type, hook, priority, rules) in groups {
        output.push_str(&format!(
            "  chain {chain} {{\n    type {chain_type} hook {} priority {priority}; policy accept;\n",
            hook.label().to_ascii_lowercase()
        ));
        for rule in rules {
            output.push_str("    ");
            output.push_str(&nft_match(rule)?);
            output.push('\n');
        }
        output.push_str("  }\n");
    }
    output.push_str("}\n");
    if output.len() > 1_000_000 {
        bail!("сгенерированный nft-пакет больше 1 MiB");
    }
    Ok(output)
}

fn nft_match(rule: &FirewallRule) -> Result<String> {
    let source = parse_optional_network(&rule.source).context("CIDR источника")?;
    let destination = parse_optional_network(&rule.destination).context("CIDR назначения")?;
    let (prefix, source_direction, destination_direction) = match rule.family {
        RuleFamily::Ipv4 => ("ip", "saddr", "daddr"),
        RuleFamily::Ipv6 => ("ip6", "saddr", "daddr"),
    };
    let mut parts = Vec::new();
    if let Some(interface) = &rule.interface {
        let direction = match rule.hook {
            RuleHook::Prerouting | RuleHook::Input | RuleHook::Forward => "iifname",
            RuleHook::Output | RuleHook::Postrouting => "oifname",
        };
        parts.push(if rule.interface_negated {
            format!("{direction} != \"{interface}\"")
        } else {
            format!("{direction} \"{interface}\"")
        });
    }
    if let Some(interface) = &rule.input_interface {
        parts.push(if rule.input_interface_negated {
            format!("iifname != \"{interface}\"")
        } else {
            format!("iifname \"{interface}\"")
        });
    }
    if let Some(interface) = &rule.input_interface {
        parts.push(if rule.input_interface_negated {
            format!("iifname != \"{interface}\"")
        } else {
            format!("iifname \"{interface}\"")
        });
    }
    if let Some(interface) = &rule.output_interface {
        parts.push(if rule.output_interface_negated {
            format!("oifname != \"{interface}\"")
        } else {
            format!("oifname \"{interface}\"")
        });
    }
    if let Some(source) = source {
        parts.push(format!(
            "{prefix} {source_direction} {}{source}",
            if rule.source_negated { "!= " } else { "" }
        ));
    }
    if let Some(destination) = destination {
        parts.push(format!(
            "{prefix} {destination_direction} {}{destination}",
            if rule.destination_negated { "!= " } else { "" }
        ));
    }
    for condition in &rule.additional_sources {
        let network: IpNet = condition.network.parse()?;
        let protocol = if network.addr().is_ipv4() {
            "ip"
        } else {
            "ip6"
        };
        parts.push(format!(
            "{protocol} saddr {}{}",
            if condition.negated { "!= " } else { "" },
            network
        ));
    }
    for condition in &rule.additional_destinations {
        let network: IpNet = condition.network.parse()?;
        let protocol = if network.addr().is_ipv4() {
            "ip"
        } else {
            "ip6"
        };
        parts.push(format!(
            "{protocol} daddr {}{}",
            if condition.negated { "!= " } else { "" },
            network
        ));
    }
    if let Some(owner_uid) = &rule.owner_uid {
        parts.push(format!(
            "meta skuid {}{owner_uid}",
            if rule.owner_uid_negated { "!= " } else { "" }
        ));
    }
    if !rule.connection_states.is_empty() {
        let states = rule
            .connection_states
            .iter()
            .map(|state| state.label())
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("ct state {{ {states} }}"));
    }
    parts.extend(rule.match_expressions.iter().cloned());
    if let Some(flags) = &rule.tcp_flags {
        parts.push(flags.clone());
    }
    match rule.protocol {
        RuleProtocol::Any => {}
        RuleProtocol::Tcp | RuleProtocol::Udp => {
            let protocol = rule.protocol.label().to_ascii_lowercase();
            let mut destination_ports =
                Vec::with_capacity(rule.additional_destination_ports.len().saturating_add(1));
            destination_ports.push(format_port_range(&rule.destination_port));
            destination_ports.extend(
                rule.additional_destination_ports
                    .iter()
                    .map(format_port_range),
            );
            parts.push(format!(
                "{protocol} dport {}{{ {} }}",
                if rule.destination_ports_negated {
                    "!= "
                } else {
                    ""
                },
                destination_ports.join(", ")
            ));
            if !rule.source_ports.is_empty() {
                let ports = rule
                    .source_ports
                    .iter()
                    .map(format_port_range)
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(format!(
                    "{protocol} sport {}{{ {ports} }}",
                    if rule.source_ports_negated { "!= " } else { "" }
                ));
            }
        }
        RuleProtocol::Icmp | RuleProtocol::Icmpv6 => {
            let protocol = rule.protocol.label().to_ascii_lowercase();
            if let Some(icmp_type) = &rule.icmp_type {
                parts.push(format!("{protocol} type {icmp_type}"));
            }
        }
        RuleProtocol::Gre => parts.push(match rule.family {
            RuleFamily::Ipv4 => "ip protocol gre".to_owned(),
            RuleFamily::Ipv6 => "ip6 nexthdr 47".to_owned(),
        }),
    }
    let verdict = if let Some(action) = &rule.nft_action {
        let args = rule.nft_action_args.as_deref().unwrap_or_default();
        match (action.as_str(), args.is_empty()) {
            ("log", true) => {
                let mut log = String::from("counter log");
                if let Some(prefix) = &rule.log_prefix {
                    log.push_str(&format!(" prefix {}", nft_quote(prefix)));
                }
                if let Some(level) = &rule.log_level {
                    log.push_str(&format!(" level {level}"));
                }
                log
            }
            ("dnat", false) => format!("counter dnat to {args}"),
            ("snat", false) => format!("counter snat to {args}"),
            ("redirect", false) => format!("counter redirect to {args}"),
            ("masquerade", true) => "counter masquerade".to_owned(),
            ("ct_mark_set", false) => format!("counter ct mark set {args}"),
            ("ct_mark_restore", true) => "counter meta mark set ct mark".to_owned(),
            ("meta_mark_restore", true) => "counter meta mark set ct mark".to_owned(),
            ("meta_mark_set", false) => format!("counter meta mark set {args}"),
            ("meta_dscp_set", false) => format!("counter meta priority set {args}"),
            ("ip_tos_set", false) => format!("counter ip tos set {args}"),
            ("continue", true) => "counter".to_owned(),
            ("return", true) => "counter return".to_owned(),
            _ => bail!("{}: неполное nft-действие {action}", rule.id),
        }
    } else {
        match rule.action {
            RuleAction::Allow => "counter accept".to_owned(),
            RuleAction::Drop => "counter drop".to_owned(),
            RuleAction::Reject => rule.reject_with.as_ref().map_or_else(
                || "counter reject".to_owned(),
                |with| format!("counter reject with {with}"),
            ),
        }
    };
    parts.push(format!("{verdict} comment \"snb-rule-{}\"", rule.id));
    Ok(parts.join(" "))
}

fn nft_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn format_port_range(range: &PortRange) -> String {
    if range.start == range.end {
        range.start.to_string()
    } else {
        format!("{}-{}", range.start, range.end)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FirewallCommand {
    Status,
    SourcePreview {
        expected_revision: String,
        contents: String,
    },
    SourceApply {
        expected_revision: String,
        preview_revision: String,
        contents: String,
        #[serde(default = "source_auto_rollback_default")]
        auto_rollback: bool,
    },
    SourceConfirm {
        revision: String,
    },
    SourceRollback {
        revision: String,
    },
    Preview {
        draft: PolicyDocument,
    },
    Apply {
        request_id: String,
        expected_revision: String,
        draft_revision: String,
        draft: PolicyDocument,
    },
    Confirm {
        operation_id: String,
        revision: String,
        draft_revision: String,
    },
    Rollback {
        operation_id: String,
        revision: String,
    },
    Expire,
    Recover,
}

fn source_auto_rollback_default() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub request_id: String,
    pub draft_revision: String,
    pub nft: String,
    pub warnings: Vec<String>,
    pub diff: RuleDiff,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOperation {
    pub id: String,
    pub operation: String,
    pub author: String,
    pub previous_revision: Option<String>,
    pub candidate_revision: String,
    pub candidate: PolicyDocument,
    pub started_unix: i64,
    pub deadline_unix: i64,
    pub observed_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub operation_id: String,
    pub time: String,
    pub author: String,
    pub operation: String,
    pub previous_revision: Option<String>,
    pub new_revision: Option<String>,
    pub changed_ids: Vec<String>,
    pub result: String,
    pub confirmed: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallStatus {
    pub compatible: bool,
    pub writable: bool,
    pub nft_path: String,
    pub nft_version: String,
    pub table: String,
    pub scope: String,
    pub priority: i32,
    pub supported_hooks: Vec<String>,
    pub confirmed_revision: Option<String>,
    pub confirmed: Option<PolicyDocument>,
    pub draft: PolicyDocument,
    pub pending: Option<PendingOperation>,
    pub preview: Option<Preview>,
    pub last_operation: Option<AuditRecord>,
    pub emergency: Option<String>,
    pub kesl_status: String,
    pub capability_note: String,
    pub recent_audit: Vec<AuditRecord>,
    #[serde(default)]
    pub nft_source: NftSourceStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NftSourceStatus {
    pub path: String,
    pub revision: Option<String>,
    pub contents: String,
    pub active: String,
    pub active_revision: Option<String>,
    pub pending_revision: Option<String>,
    pub pending_deadline_unix: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallResult {
    pub ok: bool,
    pub message: String,
    pub status: FirewallStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireRequest {
    pub protocol: u16,
    pub action: String,
    #[serde(default)]
    pub relay: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub firewall: Option<FirewallCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub firewall: Option<FirewallResult>,
}

pub fn diff_policies(before: Option<&PolicyDocument>, after: &PolicyDocument) -> RuleDiff {
    let before = before.cloned().unwrap_or_default();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for rule in &after.rules {
        match before.rules.iter().find(|old| old.id == rule.id) {
            None => added.push(format!("{}: {}", rule.id, describe_rule(rule))),
            Some(old) if old != rule => {
                changed.push(format!("{}: {}", rule.id, describe_rule(rule)))
            }
            Some(_) => {}
        }
    }
    for rule in &before.rules {
        if !after.rules.iter().any(|new| new.id == rule.id) {
            removed.push(format!("{}: {}", rule.id, describe_rule(rule)));
        }
    }
    RuleDiff {
        added,
        removed,
        changed,
    }
}

pub fn changed_ids(before: Option<&PolicyDocument>, after: &PolicyDocument) -> Vec<String> {
    let diff = diff_policies(before, after);
    let mut ids = Vec::new();
    for line in diff
        .added
        .iter()
        .chain(diff.changed.iter())
        .chain(diff.removed.iter())
    {
        if let Some((id, _)) = line.split_once(':') {
            ids.push(id.to_owned());
        }
    }
    ids.sort();
    ids.dedup();
    ids
}

pub fn describe_rule(rule: &FirewallRule) -> String {
    let mut description = format!(
        "{} {} {} {}→{} {}:{}-{} {} {}",
        rule.order,
        rule.hook.label(),
        rule.family.label(),
        rule.source,
        rule.destination,
        rule.protocol.label(),
        rule.destination_port.start,
        rule.destination_port.end,
        rule.action.label(),
        rule.interface.as_deref().unwrap_or("any")
    );
    if let Some(interface) = &rule.input_interface {
        description.push_str(&format!(" in:{interface}"));
    }
    if let Some(interface) = &rule.output_interface {
        description.push_str(&format!(" out:{interface}"));
    }
    if !rule.connection_states.is_empty() {
        let states = rule
            .connection_states
            .iter()
            .map(|state| state.label())
            .collect::<Vec<_>>()
            .join(",");
        description.push_str(&format!(" ct:{states}"));
    }
    if !rule.additional_destination_ports.is_empty() {
        let ports = rule
            .additional_destination_ports
            .iter()
            .map(format_port_range)
            .collect::<Vec<_>>()
            .join(",");
        description.push_str(&format!(" +dports:{ports}"));
    }
    if !rule.source_ports.is_empty() {
        let ports = rule
            .source_ports
            .iter()
            .map(format_port_range)
            .collect::<Vec<_>>()
            .join(",");
        description.push_str(&format!(" sports:{ports}"));
    }
    if let Some(icmp_type) = &rule.icmp_type {
        description.push_str(&format!(" icmp:{icmp_type}"));
    }
    description
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, order: u32, action: RuleAction) -> FirewallRule {
        FirewallRule {
            id: id.into(),
            enabled: true,
            order,
            source_table: RuleSourceTable::Filter,
            hook: RuleHook::Input,
            family: RuleFamily::Ipv4,
            protocol: RuleProtocol::Tcp,
            source: "10.19.2.0/24".into(),
            destination: "10.0.100.8/32".into(),
            destination_port: PortRange {
                start: 443,
                end: 443,
            },
            additional_destination_ports: Vec::new(),
            source_ports: Vec::new(),
            connection_states: Vec::new(),
            icmp_type: None,
            source_negated: false,
            destination_negated: false,
            tcp_flags: None,
            interface: Some("ens18.100".into()),
            interface_negated: false,
            input_interface: None,
            input_interface_negated: false,
            output_interface: None,
            output_interface_negated: false,
            reject_with: None,
            action,
            comment: "test".into(),
            match_expressions: Vec::new(),
            nft_action: None,
            nft_action_args: None,
        }
    }

    #[test]
    fn revision_is_deterministic_and_sensitive() {
        let policy = PolicyDocument::new(vec![rule("web", 1, RuleAction::Allow)]).unwrap();
        let mut same = policy.clone();
        same.refresh_revision();
        assert_eq!(policy.revision, same.revision);
        same.rules[0].action = RuleAction::Drop;
        same.refresh_revision();
        assert_ne!(policy.revision, same.revision);
    }

    #[test]
    fn rejects_duplicate_id_and_family_mismatch() {
        let mut duplicate = rule("x", 1, RuleAction::Allow);
        duplicate.order = 2;
        assert!(PolicyDocument::new(vec![rule("x", 1, RuleAction::Allow), duplicate]).is_err());
        let mut wrong = rule("x", 1, RuleAction::Allow);
        wrong.source = "2001:db8::/32".into();
        assert!(PolicyDocument::new(vec![wrong]).is_err());
    }

    #[test]
    fn generator_has_controlled_matches() {
        let policy = PolicyDocument::new(vec![
            rule("allow-web", 1, RuleAction::Allow),
            rule("drop-other", 2, RuleAction::Drop),
        ])
        .unwrap();
        let text = nft_batch(&policy, false).unwrap();
        assert!(text.contains("table inet snb"));
        assert!(text.contains("priority 10"));
        assert!(text.contains("tcp dport { 443 }"));
        assert!(text.contains("accept comment \"snb-rule-allow-web\""));
        assert!(text.contains("drop comment \"snb-rule-drop-other\""));
        assert!(!text.contains("test"));
        assert!(!text.contains("flush ruleset"));
    }

    #[test]
    fn forward_requires_explicit_router_capability() {
        let mut item = rule("forward", 1, RuleAction::Drop);
        item.hook = RuleHook::Forward;
        item.interface = Some("ens18.100".into());
        let policy = PolicyDocument::new(vec![item]).unwrap();
        assert!(nft_batch(&policy, false).is_err());
        let batch = nft_batch_with_forward(&policy, false, true).unwrap();
        assert!(batch.contains("chain forward"));
        assert!(batch.contains("hook forward priority 10; policy accept"));
        assert!(batch.contains("iifname \"ens18.100\""));
        assert!(batch.contains("ip saddr 10.19.2.0/24"));
        assert!(batch.contains("drop comment \"snb-rule-forward\""));
    }

    #[test]
    fn diff_names_changed_rules() {
        let before = PolicyDocument::new(vec![rule("a", 1, RuleAction::Allow)]).unwrap();
        let after = PolicyDocument::new(vec![
            rule("a", 1, RuleAction::Drop),
            rule("b", 2, RuleAction::Allow),
        ])
        .unwrap();
        let diff = diff_policies(Some(&before), &after);
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.added.len(), 1);
        assert!(changed_ids(Some(&before), &after).contains(&"b".to_owned()));
    }

    #[test]
    fn maximum_firewall_draft_fits_wire_limit() {
        let mut rules = Vec::new();
        for index in 1..=MAX_RULES {
            let mut item = rule(&format!("rule-{index}"), index as u32, RuleAction::Allow);
            item.source = "0.0.0.0/0".into();
            item.destination = "0.0.0.0/0".into();
            item.interface = None;
            item.comment = "x".repeat(512);
            rules.push(item);
        }
        let policy = PolicyDocument::new(rules).unwrap();
        let request = WireRequest {
            protocol: PROTOCOL_VERSION,
            action: "firewall".into(),
            relay: String::new(),
            user: "admin".into(),
            revision: String::new(),
            firewall: Some(FirewallCommand::Preview { draft: policy }),
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        assert!(encoded.len() <= MAX_WIRE_BYTES);
    }

    #[test]
    fn contract_fixture_stays_compatible() {
        let fixture = format!(
            "{{\"protocol\":{PROTOCOL_VERSION},\"action\":\"firewall\",\"relay\":\"\",\"user\":\"admin\",\"revision\":\"\",\"firewall\":{{\"kind\":\"confirm\",\"operation_id\":\"op-1\",\"revision\":\"rev-1\",\"draft_revision\":\"rev-1\"}}}}"
        );
        let request: WireRequest = serde_json::from_str(&fixture).unwrap();
        assert!(matches!(
            request.firewall,
            Some(FirewallCommand::Confirm { .. })
        ));
        let encoded = serde_json::to_string(&request).unwrap();
        let again: WireRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(again.protocol, PROTOCOL_VERSION);
    }

    #[test]
    fn apply_is_bound_to_preview() {
        let policy = PolicyDocument::new(vec![rule("web", 1, RuleAction::Allow)]).unwrap();
        let command = FirewallCommand::Apply {
            request_id: "op-1".into(),
            expected_revision: "none".into(),
            draft_revision: policy.revision.clone(),
            draft: policy,
        };
        let encoded = serde_json::to_string(&command).unwrap();
        assert!(encoded.contains("request_id"));
        assert!(encoded.contains("draft_revision"));
    }

    #[test]
    fn ipv6_udp_and_port_range_are_generated() {
        let mut item = rule("dns", 1, RuleAction::Allow);
        item.family = RuleFamily::Ipv6;
        item.protocol = RuleProtocol::Udp;
        item.source = "2001:db8::/32".into();
        item.destination = "2001:db8:1::/48".into();
        item.destination_port = PortRange { start: 53, end: 53 };
        item.comment = "dns; flush ruleset".into();
        let text = nft_batch(&PolicyDocument::new(vec![item]).unwrap(), false).unwrap();
        assert!(text.contains("ip6 saddr 2001:db8::/32"));
        assert!(text.contains("udp dport { 53 }"));
        assert!(!text.contains("flush ruleset"));
        assert!(!text.contains("dns;"));
    }

    #[test]
    fn connection_state_and_multiport_are_generated_exactly() {
        let mut item = rule("established-web", 1, RuleAction::Allow);
        item.connection_states = vec![ConnectionState::Established, ConnectionState::Related];
        item.destination_port = PortRange { start: 80, end: 80 };
        item.additional_destination_ports = vec![PortRange {
            start: 443,
            end: 443,
        }];
        item.source_ports = vec![PortRange {
            start: 8080,
            end: 8085,
        }];
        let text = nft_batch(&PolicyDocument::new(vec![item]).unwrap(), false).unwrap();
        assert!(text.contains("ct state { established,related }"));
        assert!(text.contains("tcp dport { 80, 443 }"));
        assert!(text.contains("tcp sport { 8080-8085 }"));
    }

    #[test]
    fn icmp_and_reject_are_generated_without_widening() {
        let mut item = rule("icmp-deny", 1, RuleAction::Reject);
        item.protocol = RuleProtocol::Icmp;
        item.icmp_type = Some("echo-request".into());
        item.reject_with = Some("icmp-port-unreachable".into());
        let text = nft_batch(&PolicyDocument::new(vec![item]).unwrap(), false).unwrap();
        assert!(text.contains("icmp type echo-request"));
        assert!(
            text.contains(
                "counter reject with icmp-port-unreachable comment \"snb-rule-icmp-deny\""
            )
        );
        assert_eq!(text.matches("reject with").count(), 1);
    }

    #[test]
    fn icmp_connection_state_is_generated() {
        let mut item = rule("icmp-established", 1, RuleAction::Allow);
        item.protocol = RuleProtocol::Icmp;
        item.connection_states = vec![ConnectionState::Established];
        let text = nft_batch(&PolicyDocument::new(vec![item]).unwrap(), false).unwrap();
        assert!(text.contains("ct state { established }"));
        assert!(text.contains("counter accept comment \"snb-rule-icmp-established\""));
    }

    #[test]
    fn policy_without_new_optional_fields_loads_with_defaults() {
        let policy: PolicyDocument = serde_json::from_str(
            r#"{
                "schema_version": 1,
                "revision": "r1",
                "rules": [{
                    "id": "legacy",
                    "enabled": true,
                    "order": 1,
                    "hook": "input",
                    "family": "ipv4",
                    "protocol": "tcp",
                    "source": "10.19.2.0/24",
                    "destination": "10.0.100.8/32",
                    "destination_port": { "start": 443, "end": 443 },
                    "action": "allow"
                }]
            }"#,
        )
        .unwrap();
        assert!(policy.rules[0].additional_destination_ports.is_empty());
        assert!(policy.rules[0].source_ports.is_empty());
        assert!(policy.rules[0].connection_states.is_empty());
        assert!(policy.rules[0].comment.is_empty());
    }

    #[test]
    fn wonky_tags_keep_all_source_ports_without_side_effects() {
        let rule = &rule("safe", 1, RuleAction::Allow);
        let item = FirewallRule {
            destination_port: PortRange {
                start: 1,
                end: 65535,
            },
            source_ports: vec![PortRange {
                start: 1812,
                end: 1812,
            }],
            protocol: RuleProtocol::Udp,
            ..rule.clone()
        };
        let text = nft_batch(&PolicyDocument::new(vec![item]).unwrap(), false).unwrap();
        assert!(text.contains("udp dport { 1-65535 } udp sport { 1812 }"));
    }
}
