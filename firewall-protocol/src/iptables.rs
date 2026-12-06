use crate::{
    AddressCondition, ConnectionState, FirewallRule, PortRange, RuleAction, RuleFamily, RuleHook,
    RuleProtocol, RuleSourceTable,
};
use anyhow::{Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_IPTABLES_INPUT: usize = 512 * 1024;
const MAX_REPORT_RULES: usize = 20_000;
const ANY_PORT: PortRange = PortRange {
    start: 1,
    end: 65535,
};

#[derive(Debug, Clone)]
pub struct IptablesIssue {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IptablesAuditStatus {
    Converted,
    Unsupported,
    Diagnostic,
}

#[derive(Debug, Clone)]
pub struct IptablesAuditRecord {
    pub line: usize,
    pub chain: String,
    pub source: String,
    pub status: IptablesAuditStatus,
    pub reason: String,
    pub output_ids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct IptablesImportReport {
    pub rules: Vec<FirewallRule>,
    pub issues: Vec<IptablesIssue>,
    pub audit: Vec<IptablesAuditRecord>,
    pub input_rules: usize,
    pub converted_input_rules: usize,
    pub skipped_input_rules: usize,
    pub expanded_user_chain_rules: usize,
}

#[derive(Debug, Clone)]
struct ParsedMatcher {
    source: Option<IpNet>,
    destination: Option<IpNet>,
    additional_sources: Vec<(IpNet, bool)>,
    additional_destinations: Vec<(IpNet, bool)>,
    protocol: RuleProtocol,
    destination_ports: Vec<PortRange>,
    source_ports: Vec<PortRange>,
    destination_ports_negated: bool,
    source_ports_negated: bool,
    connection_states: Vec<ConnectionState>,
    icmp_type: Option<String>,
    interface: Option<String>,
    interface_negated: bool,
    output_interface: Option<String>,
    output_interface_negated: bool,
    tcp_flags: Option<String>,
    reject_with: Option<String>,
    source_negated: bool,
    destination_negated: bool,
    owner_uid: Option<String>,
    match_expressions: Vec<String>,
    issue: Option<String>,
    comment: String,
}

impl Default for ParsedMatcher {
    fn default() -> Self {
        Self {
            source: None,
            destination: None,
            additional_sources: Vec::new(),
            additional_destinations: Vec::new(),
            protocol: RuleProtocol::Any,
            destination_ports: Vec::new(),
            source_ports: Vec::new(),
            destination_ports_negated: false,
            source_ports_negated: false,
            connection_states: Vec::new(),
            icmp_type: None,
            interface: None,
            interface_negated: false,
            output_interface: None,
            output_interface_negated: false,
            tcp_flags: None,
            reject_with: None,
            source_negated: false,
            destination_negated: false,
            owner_uid: None,
            match_expressions: Vec::new(),
            issue: None,
            comment: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
enum ParsedTarget {
    Log,
    Action(RuleAction),
    NftAction {
        action: String,
        args: Option<String>,
        log_prefix: Option<String>,
        log_level: Option<String>,
    },
    Chain(String),
}

#[derive(Debug, Clone)]
struct ChainRule {
    line: usize,
    source: String,
    matcher: ParsedMatcher,
    target: ParsedTarget,
    issue: Option<String>,
}

/// Convert supported rules from all IPv4 iptables-save tables. nft base-chain
/// policies are ACCEPT; source base-chain policies are not emitted as rules.
/// Explicit verdicts and translation targets remain explicit. Interface
/// selectors are removed while address and network selectors are retained.
pub fn convert_iptables_save(
    input: &str,
    family: RuleFamily,
    first_order: u32,
) -> Result<IptablesImportReport> {
    if input.len() > MAX_IPTABLES_INPUT {
        bail!(
            "ввод iptables-save больше {} KiB",
            MAX_IPTABLES_INPUT / 1024
        );
    }
    let filter_input = retain_table(input, "filter");
    let mut report = convert_filter_table(&filter_input, family, first_order)?;
    let mut next_order = first_order.saturating_add(report.rules.len() as u32);
    for source_table in [
        RuleSourceTable::Raw,
        RuleSourceTable::Mangle,
        RuleSourceTable::Nat,
    ] {
        let converted = convert_aux_table(input, family, source_table, next_order)?;
        next_order = next_order.saturating_add(converted.rules.len() as u32);
        report.rules.extend(converted.rules);
        report.issues.extend(converted.issues);
        report.audit.extend(converted.audit);
        report.input_rules += converted.input_rules;
        report.converted_input_rules += converted.converted_input_rules;
        report.skipped_input_rules += converted.skipped_input_rules;
        report.expanded_user_chain_rules += converted.expanded_user_chain_rules;
    }
    report.audit.sort_by_key(|record| record.line);
    if report.rules.len() > MAX_REPORT_RULES {
        bail!("после объединения таблиц получено больше {MAX_REPORT_RULES} правил");
    }
    Ok(report)
}

fn retain_table(input: &str, selected: &str) -> String {
    let mut table = String::new();
    let mut keep = false;
    let mut lines = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_prefix('*') {
            table = name.trim().to_owned();
            keep = table == selected;
        }
        lines.push(if keep { line } else { "" });
        if trimmed == "COMMIT" {
            keep = false;
        }
    }
    lines.join("\n")
}

/// Parse the filter rules separately so the rule order and direct user-chain
/// expansion retain the iptables behavior within that table.
fn convert_filter_table(
    input: &str,
    family: RuleFamily,
    first_order: u32,
) -> Result<IptablesImportReport> {
    if input.len() > MAX_IPTABLES_INPUT {
        bail!(
            "ввод iptables-save больше {} KiB",
            MAX_IPTABLES_INPUT / 1024
        );
    }
    let mut report = IptablesImportReport::default();
    let mut chains: HashMap<String, Vec<ChainRule>> = HashMap::new();
    let mut incomplete_user_chains: HashSet<String> = HashSet::new();
    let mut chain_declarations: HashMap<String, usize> = HashMap::new();
    let mut table = String::new();
    let mut in_filter = false;

    for (idx, raw) in input.lines().enumerate() {
        let line = idx + 1;
        let text = raw.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        if let Some(name) = text.strip_prefix('*') {
            table = name.trim().to_owned();
            in_filter = table == "filter";
            continue;
        }
        if text == "COMMIT" {
            in_filter = false;
            continue;
        }
        if let Some(def) = text.strip_prefix(':') {
            if !in_filter {
                continue;
            }
            let fields: Vec<_> = def.split_whitespace().collect();
            if fields.len() >= 2 && fields[0] != "COMMIT" {
                chains.entry(fields[0].to_owned()).or_default();
                chain_declarations.insert(fields[0].to_owned(), line);
            }
            continue;
        }
        if !text.starts_with('-') {
            continue;
        }
        if !in_filter {
            let message = format!("таблица {:?} не импортируется", short(&table, 80));
            report.issues.push(IptablesIssue {
                line,
                message: message.clone(),
            });
            report.audit.push(IptablesAuditRecord {
                line,
                chain: String::new(),
                source: text.to_owned(),
                status: IptablesAuditStatus::Unsupported,
                reason: message,
                output_ids: Vec::new(),
            });
            continue;
        }
        let tokens = match shell_words(text) {
            Ok(tokens) => tokens,
            Err(reason) => {
                report.issues.push(IptablesIssue {
                    line,
                    message: reason,
                });
                continue;
            }
        };
        if !tokens
            .first()
            .is_some_and(|token| token == "-A" || token == "--append")
        {
            continue;
        }
        report.input_rules += 1;
        let Some(chain) = tokens.get(1).cloned() else {
            let reason = "нет имени chain".to_owned();
            report.issues.push(IptablesIssue {
                line,
                message: reason.clone(),
            });
            report.audit.push(IptablesAuditRecord {
                line,
                chain: String::new(),
                source: text.to_owned(),
                status: IptablesAuditStatus::Unsupported,
                reason,
                output_ids: Vec::new(),
            });
            report.skipped_input_rules += 1;
            continue;
        };
        match parse_chain_rule(&tokens, line, family) {
            Ok(rule) => {
                let issue = rule.issue.clone();
                chains.entry(chain.clone()).or_default().push(ChainRule {
                    source: text.to_owned(),
                    ..rule
                });
                if let Some(issue) = issue {
                    report.issues.push(IptablesIssue {
                        line,
                        message: format!("chain {chain}: {issue}"),
                    });
                } else {
                    report.converted_input_rules += 1;
                }
            }
            Err(reason) => {
                if !matches!(chain.as_str(), "INPUT" | "OUTPUT" | "FORWARD") {
                    incomplete_user_chains.insert(chain.clone());
                }
                report.issues.push(IptablesIssue {
                    line,
                    message: format!("chain {chain}: {reason}"),
                });
                report.audit.push(IptablesAuditRecord {
                    line,
                    chain,
                    source: text.to_owned(),
                    status: IptablesAuditStatus::Unsupported,
                    reason,
                    output_ids: Vec::new(),
                });
                report.skipped_input_rules += 1;
            }
        }
    }

    let user_chains: HashSet<_> = chains
        .keys()
        .filter(|chain| !matches!(chain.as_str(), "INPUT" | "OUTPUT" | "FORWARD"))
        .cloned()
        .collect();
    if !user_chains.is_empty()
        && let Err(reason) = validate_user_chains(&chains, &user_chains)
    {
        report.issues.push(IptablesIssue {
            line: 0,
            message: reason,
        });
        return Ok(report);
    }

    // iptables evaluates built-in chains in their append order. The importer
    // therefore must not regroup INPUT/OUTPUT/FORWARD or place an empty source
    // chain ahead of an INPUT rule that jumps to it later in the same dump.
    let mut chain_order: Vec<_> = chains
        .iter()
        .filter(|(chain, _)| matches!(chain.as_str(), "INPUT" | "OUTPUT" | "FORWARD"))
        .filter_map(|(chain, rules)| {
            let declaration = chain_declarations.get(chain).copied().unwrap_or(0);
            rules
                .iter()
                .map(|rule| (declaration, rule.line, chain))
                .min()
        })
        .collect();
    chain_order.sort_by_key(|(declaration, line, _)| (*declaration, *line));

    let mut order = first_order;
    let mut output = Vec::new();
    for (_, _, chain) in &chain_order {
        let hook = match chain.as_str() {
            "INPUT" => RuleHook::Input,
            "OUTPUT" => RuleHook::Output,
            "FORWARD" => RuleHook::Forward,
            _ => unreachable!("built-in chain filter"),
        };
        let Some(rules) = chains.get(chain.as_str()) else {
            continue;
        };
        for rule in rules {
            let before = output.len();
            let diagnostic_count = report.issues.len();
            let expanded_count = report.expanded_user_chain_rules;
            if let Err(reason) = expand_chain_rule(
                rule,
                RuleSourceTable::Filter,
                hook,
                family,
                &chains,
                &user_chains,
                &incomplete_user_chains,
                &mut Vec::new(),
                &mut output,
                &mut report,
                &mut order,
            ) {
                report.issues.push(IptablesIssue {
                    line: rule.line,
                    message: reason.clone(),
                });
                report.audit.push(IptablesAuditRecord {
                    line: rule.line,
                    chain: (*chain).clone(),
                    source: rule.source.clone(),
                    status: IptablesAuditStatus::Unsupported,
                    reason,
                    output_ids: Vec::new(),
                });
                report.skipped_input_rules += 1;
            } else {
                let output_ids = output[before..]
                    .iter()
                    .map(|item| item.id.clone())
                    .collect::<Vec<_>>();
                let diagnostics = report.issues[diagnostic_count..]
                    .iter()
                    .map(|issue| issue.message.clone())
                    .collect::<Vec<_>>();
                let (status, reason) = if !output_ids.is_empty() {
                    (
                        IptablesAuditStatus::Converted,
                        if diagnostics.is_empty() {
                            "converted".to_owned()
                        } else {
                            diagnostics.join("; ")
                        },
                    )
                } else if report.expanded_user_chain_rules != expanded_count
                    || matches!(rule.target, ParsedTarget::Log)
                {
                    (IptablesAuditStatus::Diagnostic, diagnostics.join("; "))
                } else {
                    (
                        IptablesAuditStatus::Unsupported,
                        if diagnostics.is_empty() {
                            "правило не дало активного вывода".to_owned()
                        } else {
                            diagnostics.join("; ")
                        },
                    )
                };
                report.audit.push(IptablesAuditRecord {
                    line: rule.line,
                    chain: (*chain).clone(),
                    source: rule.source.clone(),
                    status,
                    reason,
                    output_ids,
                });
            }
        }
    }
    if output.len() > MAX_REPORT_RULES {
        bail!("после развёртывания получено больше {MAX_REPORT_RULES} правил");
    }
    report.rules = output;

    report.audit.sort_by_key(|record| record.line);
    Ok(report)
}

fn convert_aux_table(
    input: &str,
    family: RuleFamily,
    source_table: RuleSourceTable,
    first_order: u32,
) -> Result<IptablesImportReport> {
    let table_name = match source_table {
        RuleSourceTable::Raw => "raw",
        RuleSourceTable::Mangle => "mangle",
        RuleSourceTable::Nat => "nat",
        RuleSourceTable::Filter => return Ok(IptablesImportReport::default()),
    };
    let selected_input = retain_table(input, table_name);
    let builtins: &[&str] = match source_table {
        RuleSourceTable::Raw => &["PREROUTING", "OUTPUT"],
        RuleSourceTable::Mangle => &["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
        RuleSourceTable::Nat => &["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"],
        RuleSourceTable::Filter => unreachable!(),
    };
    let mut report = IptablesImportReport::default();
    let mut chains: HashMap<String, Vec<ChainRule>> = HashMap::new();
    let mut incomplete_user_chains = HashSet::new();
    let mut chain_declarations = HashMap::new();

    for (index, raw) in selected_input.lines().enumerate() {
        let line = index + 1;
        let text = raw.trim();
        if let Some(definition) = text.strip_prefix(':') {
            let fields: Vec<_> = definition.split_whitespace().collect();
            if let Some(name) = fields.first() {
                chains.entry((*name).to_owned()).or_default();
                chain_declarations.insert((*name).to_string(), line);
            }
            continue;
        }
        if !text.starts_with('-') {
            continue;
        }
        let tokens = match shell_words(text) {
            Ok(tokens) => tokens,
            Err(reason) => {
                report.issues.push(IptablesIssue {
                    line,
                    message: reason,
                });
                continue;
            }
        };
        if !tokens
            .first()
            .is_some_and(|token| token == "-A" || token == "--append")
        {
            continue;
        }
        report.input_rules += 1;
        let Some(chain) = tokens.get(1).cloned() else {
            let reason = "нет имени chain".to_owned();
            report.issues.push(IptablesIssue {
                line,
                message: reason.clone(),
            });
            report.audit.push(IptablesAuditRecord {
                line,
                chain: String::new(),
                source: text.to_owned(),
                status: IptablesAuditStatus::Unsupported,
                reason,
                output_ids: Vec::new(),
            });
            report.skipped_input_rules += 1;
            continue;
        };
        match parse_chain_rule(&tokens, line, family) {
            Ok(mut rule) => {
                // This migration targets a different network-device layout.
                // Clear all old interface selectors before chain expansion.
                rule.matcher.interface = None;
                rule.matcher.interface_negated = false;
                rule.matcher.output_interface = None;
                rule.matcher.output_interface_negated = false;
                let issue = rule.issue.clone();
                chains.entry(chain.clone()).or_default().push(ChainRule {
                    source: text.to_owned(),
                    ..rule
                });
                if let Some(issue) = issue {
                    report.issues.push(IptablesIssue {
                        line,
                        message: format!("{table_name}/{chain}: {issue}"),
                    });
                } else {
                    report.converted_input_rules += 1;
                }
            }
            Err(reason) => {
                if !builtins.contains(&chain.as_str()) {
                    incomplete_user_chains.insert(chain.clone());
                }
                report.issues.push(IptablesIssue {
                    line,
                    message: format!("{table_name}/{chain}: {reason}"),
                });
                report.audit.push(IptablesAuditRecord {
                    line,
                    chain,
                    source: text.to_owned(),
                    status: IptablesAuditStatus::Unsupported,
                    reason,
                    output_ids: Vec::new(),
                });
                report.skipped_input_rules += 1;
            }
        }
    }

    let user_chains: HashSet<_> = chains
        .keys()
        .filter(|chain| !builtins.contains(&chain.as_str()))
        .cloned()
        .collect();
    if !user_chains.is_empty()
        && let Err(reason) = validate_user_chains(&chains, &user_chains)
    {
        report.issues.push(IptablesIssue {
            line: 0,
            message: reason,
        });
        return Ok(report);
    }
    let referenced: HashSet<_> = chains
        .iter()
        .filter(|(chain, _)| builtins.contains(&chain.as_str()))
        .flat_map(|(_, rules)| rules)
        .filter_map(|rule| match &rule.target {
            ParsedTarget::Chain(chain) => Some(chain.clone()),
            _ => None,
        })
        .collect();
    for chain in user_chains.difference(&referenced) {
        for rule in chains.get(chain).into_iter().flatten() {
            report.issues.push(IptablesIssue {
                line: rule.line,
                message: format!("пользовательская chain {chain} не вызывается из базовых цепочек и не влияет на трафик"),
            });
            report.audit.push(IptablesAuditRecord {
                line: rule.line,
                chain: chain.clone(),
                source: rule.source.clone(),
                status: IptablesAuditStatus::Diagnostic,
                reason: "невызванная пользовательская chain; не влияет на трафик".into(),
                output_ids: Vec::new(),
            });
        }
    }

    let mut chain_order: Vec<_> = chains
        .iter()
        .filter(|(chain, _)| builtins.contains(&chain.as_str()))
        .filter_map(|(chain, rules)| {
            let declaration = chain_declarations.get(chain).copied().unwrap_or(0);
            rules
                .iter()
                .map(|rule| (declaration, rule.line, chain))
                .min()
        })
        .collect();
    chain_order.sort_by_key(|(declaration, line, _)| (*declaration, *line));

    let mut order = first_order;
    let mut output = Vec::new();
    for (_, _, chain) in &chain_order {
        let hook = match chain.as_str() {
            "PREROUTING" => RuleHook::Prerouting,
            "INPUT" => RuleHook::Input,
            "FORWARD" => RuleHook::Forward,
            "OUTPUT" => RuleHook::Output,
            "POSTROUTING" => RuleHook::Postrouting,
            _ => continue,
        };
        for rule in chains.get(chain.as_str()).into_iter().flatten() {
            let before = output.len();
            let diagnostics_before = report.issues.len();
            if let Err(reason) = expand_chain_rule(
                rule,
                source_table,
                hook,
                family,
                &chains,
                &user_chains,
                &incomplete_user_chains,
                &mut Vec::new(),
                &mut output,
                &mut report,
                &mut order,
            ) {
                report.issues.push(IptablesIssue {
                    line: rule.line,
                    message: reason.clone(),
                });
                report.audit.push(IptablesAuditRecord {
                    line: rule.line,
                    chain: (*chain).clone(),
                    source: rule.source.clone(),
                    status: IptablesAuditStatus::Unsupported,
                    reason,
                    output_ids: Vec::new(),
                });
                report.skipped_input_rules += 1;
                continue;
            }
            let output_ids = output[before..]
                .iter()
                .map(|item| item.id.clone())
                .collect::<Vec<_>>();
            let status = if output_ids.is_empty() {
                IptablesAuditStatus::Diagnostic
            } else {
                IptablesAuditStatus::Converted
            };
            let reason = report.issues[diagnostics_before..]
                .iter()
                .map(|issue| issue.message.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            report.audit.push(IptablesAuditRecord {
                line: rule.line,
                chain: (*chain).clone(),
                source: rule.source.clone(),
                status,
                reason: if reason.is_empty() {
                    "converted".into()
                } else {
                    reason
                },
                output_ids,
            });
        }
    }
    report.rules = output;
    report.audit.sort_by_key(|record| record.line);
    Ok(report)
}

/// Remove source-interface constraints before importing a policy onto a host
/// whose interface names may differ. Address and network selectors are kept.
pub fn strip_iptables_interfaces(rules: &mut [FirewallRule]) {
    for rule in rules {
        rule.interface = None;
        rule.interface_negated = false;
        rule.input_interface = None;
        rule.input_interface_negated = false;
        rule.output_interface = None;
        rule.output_interface_negated = false;
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_chain_rule(
    rule: &ChainRule,
    source_table: RuleSourceTable,
    hook: RuleHook,
    family: RuleFamily,
    chains: &HashMap<String, Vec<ChainRule>>,
    user_chains: &HashSet<String>,
    incomplete_user_chains: &HashSet<String>,
    stack: &mut Vec<String>,
    output: &mut Vec<FirewallRule>,
    report: &mut IptablesImportReport,
    order: &mut u32,
) -> std::result::Result<(), String> {
    match &rule.target {
        ParsedTarget::Log => report.issues.push(IptablesIssue {
            line: rule.line,
            message: "LOG продолжает проверку в iptables и не меняет решение; в nft не переносится"
                .into(),
        }),
        ParsedTarget::Action(action) => {
            if let Some(issue) = &rule.issue {
                return Err(issue.clone());
            }
            let rules = materialize(rule, source_table, hook, family, *action, None)?;
            for mut item in rules {
                *order += 1;
                item.order = *order;
                item.id = format!("ipt-{}", output.len() + 1);
                output.push(item);
            }
        }
        ParsedTarget::NftAction {
            action,
            args,
            log_prefix,
            log_level,
        } => {
            if let Some(issue) = &rule.issue {
                return Err(issue.clone());
            }
            let rules = materialize(
                rule,
                source_table,
                hook,
                family,
                RuleAction::Allow,
                Some((action, args, log_prefix, log_level)),
            )?;
            for mut item in rules {
                *order += 1;
                item.order = *order;
                item.id = format!("ipt-{}", output.len() + 1);
                output.push(item);
            }
        }
        ParsedTarget::Chain(chain) => {
            if !user_chains.contains(chain) {
                report.issues.push(IptablesIssue {
                    line: rule.line,
                    message: format!("цель {chain:?} не является пользовательской chain"),
                });
                return Ok(());
            }
            if incomplete_user_chains.contains(chain) {
                return Err(format!(
                    "пользовательская chain {chain} содержит неимпортированные правила; переход не разворачивается"
                ));
            }
            if stack.iter().any(|item| item == chain) {
                report.issues.push(IptablesIssue {
                    line: rule.line,
                    message: format!("циклический переход в chain {chain}"),
                });
                return Ok(());
            }
            stack.push(chain.clone());
            for nested in chains.get(chain).into_iter().flatten() {
                let merged = ChainRule {
                    line: rule.line,
                    source: rule.source.clone(),
                    matcher: merge(&rule.matcher, &nested.matcher)?,
                    target: nested.target.clone(),
                    issue: rule.issue.clone().or_else(|| nested.issue.clone()),
                };
                expand_chain_rule(
                    &merged,
                    source_table,
                    hook,
                    family,
                    chains,
                    user_chains,
                    incomplete_user_chains,
                    stack,
                    output,
                    report,
                    order,
                )?;
            }
            stack.pop();
            report.expanded_user_chain_rules += 1;
        }
    }
    Ok(())
}

fn materialize(
    rule: &ChainRule,
    source_table: RuleSourceTable,
    hook: RuleHook,
    family: RuleFamily,
    action: RuleAction,
    nft_action: Option<(&String, &Option<String>, &Option<String>, &Option<String>)>,
) -> std::result::Result<Vec<FirewallRule>, String> {
    let matcher = &rule.matcher;
    if matcher.protocol == RuleProtocol::Any
        && (!matcher.destination_ports.is_empty() || !matcher.source_ports.is_empty())
    {
        return Err("порт задан без TCP/UDP".into());
    }
    let destination_ports = if matcher.destination_ports.is_empty() {
        vec![ANY_PORT]
    } else {
        matcher.destination_ports.clone()
    };
    if destination_ports.len() > 15 {
        return Err("multiport содержит больше 15 портов".into());
    }
    let mut destination_ports = destination_ports.into_iter();
    let destination_port = destination_ports
        .next()
        .expect("materialize always supplies a destination port");
    Ok(vec![FirewallRule {
        id: String::new(),
        enabled: true,
        order: 0,
        source_table,
        hook,
        family,
        protocol: matcher.protocol,
        source: matcher
            .source
            .map_or_else(String::new, |network| network.to_string()),
        additional_sources: matcher
            .additional_sources
            .iter()
            .map(|(network, negated)| AddressCondition {
                network: network.to_string(),
                negated: *negated,
            })
            .collect(),
        destination: matcher
            .destination
            .map_or_else(String::new, |network| network.to_string()),
        additional_destinations: matcher
            .additional_destinations
            .iter()
            .map(|(network, negated)| AddressCondition {
                network: network.to_string(),
                negated: *negated,
            })
            .collect(),
        destination_port,
        additional_destination_ports: destination_ports.collect(),
        source_ports: matcher.source_ports.clone(),
        source_ports_negated: matcher.source_ports_negated,
        destination_ports_negated: matcher.destination_ports_negated,
        connection_states: matcher.connection_states.clone(),
        icmp_type: matcher.icmp_type.clone(),
        source_negated: matcher.source_negated,
        destination_negated: matcher.destination_negated,
        tcp_flags: matcher.tcp_flags.clone(),
        interface: matcher.interface.clone(),
        interface_negated: matcher.interface_negated,
        input_interface: (hook == RuleHook::Forward)
            .then(|| matcher.interface.clone())
            .flatten(),
        input_interface_negated: hook == RuleHook::Forward && matcher.interface_negated,
        output_interface: matcher.output_interface.clone(),
        output_interface_negated: matcher.output_interface_negated,
        reject_with: matcher.reject_with.clone(),
        owner_uid: matcher.owner_uid.clone(),
        owner_uid_negated: false,
        log_prefix: nft_action.and_then(|(_, _, prefix, _)| prefix.clone()),
        log_level: nft_action.and_then(|(_, _, _, level)| level.clone()),
        action,
        comment: matcher.comment.clone(),
        match_expressions: matcher.match_expressions.clone(),
        nft_action: nft_action.map(|(action, _, _, _)| action.clone()),
        nft_action_args: nft_action.and_then(|(_, args, _, _)| args.clone()),
    }])
}

fn merge(
    parent: &ParsedMatcher,
    child: &ParsedMatcher,
) -> std::result::Result<ParsedMatcher, String> {
    let collect_networks =
        |outer: Option<IpNet>,
         outer_negated: bool,
         outer_extra: &[(IpNet, bool)],
         inner: Option<IpNet>,
         inner_negated: bool,
         inner_extra: &[(IpNet, bool)]|
         -> std::result::Result<(Option<IpNet>, bool, Vec<(IpNet, bool)>), String> {
            let mut all = Vec::new();
            all.extend(outer.map(|network| (network, outer_negated)));
            all.extend_from_slice(outer_extra);
            all.extend(inner.map(|network| (network, inner_negated)));
            all.extend_from_slice(inner_extra);
            if let Some((first, _)) = all.first()
                && all
                    .iter()
                    .any(|(network, _)| network.addr().is_ipv4() != first.addr().is_ipv4())
            {
                return Err("семейства адресов не совпадают".into());
            }
            let base = if all.is_empty() {
                None
            } else {
                Some(all.remove(0))
            };
            let (network, negated) =
                base.map_or((None, false), |(network, negated)| (Some(network), negated));
            Ok((network, negated, all))
        };
    let (source, source_negated, additional_sources) = collect_networks(
        parent.source,
        parent.source_negated,
        &parent.additional_sources,
        child.source,
        child.source_negated,
        &child.additional_sources,
    )?;
    let (destination, destination_negated, additional_destinations) = collect_networks(
        parent.destination,
        parent.destination_negated,
        &parent.additional_destinations,
        child.destination,
        child.destination_negated,
        &child.additional_destinations,
    )?;
    let protocol = if parent.protocol == RuleProtocol::Any {
        child.protocol
    } else if child.protocol == RuleProtocol::Any || parent.protocol == child.protocol {
        parent.protocol
    } else {
        return Err("пересечение разных протоколов не моделируется".into());
    };
    let merge_dimension = |label: &str,
                           outer: &[PortRange],
                           inner: &[PortRange]|
     -> std::result::Result<Vec<PortRange>, String> {
        if outer.is_empty() {
            Ok(inner.to_vec())
        } else if inner.is_empty() || outer == inner {
            Ok(outer.to_vec())
        } else {
            Err(format!(
                "пересечение разных значений {label} не моделируется"
            ))
        }
    };
    if !parent.connection_states.is_empty()
        && !child.connection_states.is_empty()
        && parent.connection_states != child.connection_states
    {
        return Err("пересечение разных conntrack states не моделируется".into());
    }
    for (label, outer, inner) in [
        (
            "ICMP type",
            parent.icmp_type.as_deref(),
            child.icmp_type.as_deref(),
        ),
        (
            "reject-with",
            parent.reject_with.as_deref(),
            child.reject_with.as_deref(),
        ),
    ] {
        if outer.is_some() && inner.is_some() && outer != inner {
            return Err(format!(
                "пересечение разных значений {label} не моделируется"
            ));
        }
    }
    let (interface, interface_negated) = (None, false);
    let (output_interface, output_interface_negated) = (None, false);
    let tcp_flags = match (&parent.tcp_flags, &child.tcp_flags) {
        (None, value) | (value, None) => value.clone(),
        (Some(outer), Some(inner)) if outer == inner => Some(outer.clone()),
        _ => return Err("пересечение разных TCP flags не моделируется".into()),
    };
    let owner_uid = match (&parent.owner_uid, &child.owner_uid) {
        (Some(outer), Some(inner)) if outer != inner => {
            return Err("пересечение разных owner UID не моделируется".into());
        }
        (Some(value), _) | (_, Some(value)) => Some(value.clone()),
        _ => None,
    };
    if parent.source_ports_negated != child.source_ports_negated
        && !parent.source_ports.is_empty()
        && !child.source_ports.is_empty()
    {
        return Err("пересечение разных отрицаний портов источника не моделируется".into());
    }
    if parent.destination_ports_negated != child.destination_ports_negated
        && !parent.destination_ports.is_empty()
        && !child.destination_ports.is_empty()
    {
        return Err("пересечение разных отрицаний портов назначения не моделируется".into());
    }
    let mut match_expressions = parent.match_expressions.clone();
    match_expressions.extend(child.match_expressions.iter().cloned());
    Ok(ParsedMatcher {
        source,
        destination,
        additional_sources,
        additional_destinations,
        protocol,
        destination_ports: merge_dimension(
            "destination ports",
            &parent.destination_ports,
            &child.destination_ports,
        )?,
        source_ports: merge_dimension("source ports", &parent.source_ports, &child.source_ports)?,
        source_ports_negated: parent.source_ports_negated || child.source_ports_negated,
        destination_ports_negated: parent.destination_ports_negated
            || child.destination_ports_negated,
        connection_states: if parent.connection_states.is_empty() {
            child.connection_states.clone()
        } else {
            parent.connection_states.clone()
        },
        icmp_type: parent.icmp_type.clone().or_else(|| child.icmp_type.clone()),
        interface,
        interface_negated,
        output_interface,
        output_interface_negated,
        tcp_flags,
        reject_with: parent
            .reject_with
            .clone()
            .or_else(|| child.reject_with.clone()),
        source_negated,
        destination_negated,
        owner_uid,
        match_expressions,
        issue: parent.issue.clone().or_else(|| child.issue.clone()),
        comment: if parent.comment.is_empty() {
            child.comment.clone()
        } else {
            parent.comment.clone()
        },
    })
}

fn validate_user_chains(
    chains: &HashMap<String, Vec<ChainRule>>,
    user_chains: &HashSet<String>,
) -> std::result::Result<(), String> {
    for chain in user_chains {
        for rule in chains.get(chain).into_iter().flatten() {
            if let ParsedTarget::Chain(child) = &rule.target
                && !user_chains.contains(child)
            {
                return Err(format!(
                    "строка {}: пользовательская chain {chain} вызывает неизвестную {child}",
                    rule.line
                ));
            }
        }
    }
    Ok(())
}

fn parse_chain_rule(
    tokens: &[String],
    line: usize,
    family: RuleFamily,
) -> std::result::Result<ChainRule, String> {
    let mut matcher = ParsedMatcher {
        ..ParsedMatcher::default()
    };
    let mut cursor = 2;
    let mut target = None;
    let mut reject_with = None;
    let mut log_prefix = None;
    let mut log_level = None;
    while cursor < tokens.len() {
        let arg = tokens[cursor].as_str();
        cursor += 1;
        let value = |cursor: &mut usize| {
            take(tokens, cursor).ok_or_else(|| format!("{arg}: отсутствует значение"))
        };
        match arg {
            "!" => {
                let next = value(&mut cursor)?;
                match next {
                    "-s" | "--source" => {
                        let candidate = value(&mut cursor)?;
                        matcher.source = Some(parse_network(candidate, family)?);
                        matcher.source_negated = true;
                    }
                    "-d" | "--destination" => {
                        let candidate = value(&mut cursor)?;
                        matcher.destination = Some(parse_network(candidate, family)?);
                        matcher.destination_negated = true;
                    }
                    "--sports" | "--source-ports" | "--sport" => {
                        let _ = value(&mut cursor)?;
                        return Err("отрицание порта источника не моделируется".into());
                    }
                    other => return Err(format!("отрицание {other:?} не поддерживается")),
                }
            }
            "-s" | "--source" => {
                let candidate = value(&mut cursor)?;
                if candidate == "!" {
                    let network = value(&mut cursor)?;
                    matcher.source = Some(parse_network(network, family)?);
                    matcher.source_negated = true;
                } else {
                    matcher.source = Some(parse_network(candidate, family)?);
                }
            }
            "-d" | "--destination" => {
                let candidate = value(&mut cursor)?;
                if candidate == "!" {
                    let network = value(&mut cursor)?;
                    matcher.destination = Some(parse_network(network, family)?);
                    matcher.destination_negated = true;
                } else {
                    matcher.destination = Some(parse_network(candidate, family)?);
                }
            }
            "-i" | "--in-interface" => {
                let candidate = value(&mut cursor)?;
                if candidate == "!" {
                    let interface = value(&mut cursor)?;
                    matcher.interface = Some(parse_interface(interface)?);
                    matcher.interface_negated = true;
                } else {
                    matcher.interface = Some(parse_interface(candidate)?)
                }
            }
            "-o" | "--out-interface" => {
                let candidate = value(&mut cursor)?;
                if candidate == "!" {
                    let interface = value(&mut cursor)?;
                    matcher.output_interface = Some(parse_interface(interface)?);
                    matcher.output_interface_negated = true;
                } else {
                    matcher.output_interface = Some(parse_interface(candidate)?)
                }
            }
            "-p" | "--protocol" => {
                matcher.protocol = match value(&mut cursor)?.to_ascii_lowercase().as_str() {
                    "tcp" => RuleProtocol::Tcp,
                    "udp" => RuleProtocol::Udp,
                    "icmp" => RuleProtocol::Icmp,
                    "ipv6-icmp" | "icmpv6" => RuleProtocol::Icmpv6,
                    "all" | "0" => RuleProtocol::Any,
                    other => return Err(format!("протокол {other:?} не поддерживается")),
                }
            }
            "--dport" | "--destination-port" => matcher.destination_ports.push(parse_port_option(
                value(&mut cursor)?,
                tokens,
                &mut cursor,
            )?),
            "--dports" | "--destination-ports" => matcher.destination_ports.extend(
                parse_port_list_option(value(&mut cursor)?, tokens, &mut cursor)?,
            ),
            "--sport" | "--source-port" => matcher.source_ports.push(parse_port_option(
                value(&mut cursor)?,
                tokens,
                &mut cursor,
            )?),
            "--sports" | "--source-ports" => matcher.source_ports.extend(parse_port_list_option(
                value(&mut cursor)?,
                tokens,
                &mut cursor,
            )?),
            "--state" | "--ctstate" => {
                for state in value(&mut cursor)?.split(',') {
                    matcher.connection_states.push(parse_state(state)?);
                }
            }
            "--icmp-type" => matcher.icmp_type = Some(parse_token_value(value(&mut cursor)?)?),
            "--src-type" => {
                let value = value(&mut cursor)?;
                if value.eq_ignore_ascii_case("local") {
                    matcher.issue = Some(
                        "старое ограничение addrtype src-type LOCAL требует отдельного rp_filter/anti-spoofing правила"
                            .into(),
                    );
                } else {
                    return Err(format!("addrtype src-type {value:?} не моделируется"));
                }
            }
            "--dst-type" => {
                let value = value(&mut cursor)?;
                matcher.issue = Some(format!(
                    "addrtype dst-type {value:?} не моделируется отдельным условием"
                ));
            }
            "-m" | "--match" => {
                let module = value(&mut cursor)?;
                if module == "owner" {
                    // The panel is not bound to the old proxy's local UIDs/GIDs.
                    // Accept and skip the concrete owner condition while all
                    // other matches and the original verdict remain intact.
                    let option = value(&mut cursor)?;
                    if !matches!(
                        option,
                        "--uid-owner" | "--gid-owner" | "--socket-exists" | "--suppl-groups"
                    ) {
                        return Err(format!("owner: параметр {option:?} не поддерживается"));
                    }
                    if option != "--socket-exists" && option != "--suppl-groups" {
                        let _ = value(&mut cursor)?;
                    }
                    continue;
                }
                if !matches!(
                    module,
                    "tcp"
                        | "udp"
                        | "comment"
                        | "state"
                        | "conntrack"
                        | "multiport"
                        | "icmp"
                        | "icmp6"
                        | "icmpv6"
                        | "addrtype"
                ) {
                    return Err(format!("модуль {module:?} не моделируется"));
                }
            }
            "--comment" => matcher.comment = parse_comment(value(&mut cursor)?),
            "--reject-with" => reject_with = Some(parse_token_value(value(&mut cursor)?)?),
            "--log-prefix" => {
                log_prefix = Some(
                    value(&mut cursor)?
                        .chars()
                        .filter(|ch| !ch.is_control())
                        .take(64)
                        .collect::<String>(),
                )
            }
            "--log-level" => log_level = Some(value(&mut cursor)?.to_owned()),
            "-j" | "--jump" => target = Some(value(&mut cursor)?.to_ascii_uppercase()),
            "-g" | "--goto" => return Err("goto не поддерживается".into()),
            "--tcp-flags" => {
                let mask = value(&mut cursor)?;
                let flags = value(&mut cursor)?;
                matcher.tcp_flags = Some(format!(
                    "tcp flags {} / {}",
                    flags.to_ascii_lowercase(),
                    mask.to_ascii_lowercase()
                ));
            }
            other => return Err(format!("параметр {other:?} не моделируется")),
        }
    }
    let target = target.ok_or("нет -j/--jump")?;
    if target != "LOG" && (log_prefix.is_some() || log_level.is_some()) {
        return Err("параметры LOG заданы для другого target".into());
    }
    matcher.reject_with = reject_with;
    let target = match target.as_str() {
        "ACCEPT" => ParsedTarget::Action(RuleAction::Allow),
        "DROP" => ParsedTarget::Action(RuleAction::Drop),
        "REJECT" => ParsedTarget::Action(RuleAction::Reject),
        "LOG" => ParsedTarget::Log,
        other
            if other
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')) =>
        {
            ParsedTarget::Chain(other.to_owned())
        }
        other => return Err(format!("цель {other:?} не поддерживается")),
    };
    if matcher.reject_with.is_some() && !matches!(target, ParsedTarget::Action(RuleAction::Reject))
    {
        return Err("reject-with задан без REJECT".into());
    }
    let issue = matcher.issue.clone();
    Ok(ChainRule {
        line,
        source: String::new(),
        matcher,
        target,
        issue,
    })
}

fn parse_network(text: &str, family: RuleFamily) -> std::result::Result<IpNet, String> {
    let (address, prefix) = text
        .split_once('/')
        .map_or((text, None), |(address, prefix)| (address, Some(prefix)));
    match family {
        RuleFamily::Ipv4 => {
            let address: Ipv4Addr = address
                .parse()
                .map_err(|_| format!("некорректный IPv4-адрес {address:?}"))?;
            let prefix = match prefix {
                None => 32,
                Some(mask) if mask.contains('.') => {
                    let mask: Ipv4Addr = mask
                        .parse()
                        .map_err(|_| format!("некорректная IPv4-маска {mask:?}"))?;
                    ipv4_prefix(mask).ok_or_else(|| format!("маска {mask:?} не непрерывна"))?
                }
                Some(value) => value
                    .parse::<u8>()
                    .map_err(|_| format!("некорректный IPv4-префикс {value:?}"))?,
            };
            Ok(IpNet::V4(
                Ipv4Net::new(address, prefix)
                    .map_err(|_| format!("некорректный IPv4 CIDR {text:?}"))?
                    .trunc(),
            ))
        }
        RuleFamily::Ipv6 => {
            let address: Ipv6Addr = address
                .parse()
                .map_err(|_| format!("некорректный IPv6-адрес {address:?}"))?;
            let prefix = match prefix {
                None => 128,
                Some(mask) if mask.contains(':') => {
                    let mask: Ipv6Addr = mask
                        .parse()
                        .map_err(|_| format!("некорректная IPv6-маска {mask:?}"))?;
                    ipv6_prefix(mask).ok_or_else(|| format!("маска {mask:?} не непрерывна"))?
                }
                Some(value) => value
                    .parse::<u8>()
                    .map_err(|_| format!("некорректный IPv6-префикс {value:?}"))?,
            };
            Ok(IpNet::V6(
                Ipv6Net::new(address, prefix)
                    .map_err(|_| format!("некорректный IPv6 CIDR {text:?}"))?
                    .trunc(),
            ))
        }
    }
}

fn ipv4_prefix(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let prefix = bits.leading_ones() as u8;
    (bits << prefix == 0).then_some(prefix)
}

fn ipv6_prefix(mask: Ipv6Addr) -> Option<u8> {
    let bits = u128::from(mask);
    let prefix = bits.leading_ones() as u8;
    (bits << prefix == 0).then_some(prefix)
}

fn parse_interface(text: &str) -> std::result::Result<String, String> {
    if text.contains('+') {
        return Err(format!("wildcard-интерфейс {text:?} не моделируется"));
    }
    if text.is_empty()
        || text.len() > 15
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@'))
    {
        return Err(format!("некорректный интерфейс {text:?}"));
    }
    Ok(text.to_owned())
}

fn parse_state(text: &str) -> std::result::Result<ConnectionState, String> {
    match text.trim().to_ascii_uppercase().as_str() {
        "NEW" => Ok(ConnectionState::New),
        "ESTABLISHED" => Ok(ConnectionState::Established),
        "RELATED" => Ok(ConnectionState::Related),
        "INVALID" => Ok(ConnectionState::Invalid),
        "UNTRACKED" => Ok(ConnectionState::Untracked),
        value => Err(format!("состояние {value:?} не поддерживается")),
    }
}

fn parse_token_value(text: &str) -> std::result::Result<String, String> {
    let value = text.trim().to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!("некорректное значение {text:?}"));
    }
    Ok(value)
}

fn parse_comment(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(512).collect()
}

fn parse_port(text: &str) -> std::result::Result<PortRange, String> {
    let (start, end) = text
        .split_once(':')
        .or_else(|| text.split_once('-'))
        .map_or((text, None), |(start, end)| (start, Some(end)));
    let start = start
        .parse::<u16>()
        .map_err(|_| format!("порт {text:?} некорректен"))?;
    let end = end
        .map(|value| value.parse::<u16>())
        .transpose()
        .map_err(|_| format!("порт {text:?} некорректен"))?
        .unwrap_or(start);
    if start == 0 || end == 0 || start > end {
        return Err(format!("порт {text:?} вне 1..65535"));
    }
    Ok(PortRange { start, end })
}

fn parse_port_list(text: &str) -> std::result::Result<Vec<PortRange>, String> {
    text.split(',').map(parse_port).collect()
}

fn parse_port_option(
    value: &str,
    tokens: &[String],
    cursor: &mut usize,
) -> std::result::Result<PortRange, String> {
    if value == "!" {
        return Err("отрицание порта не моделируется".into());
    }
    let _ = tokens;
    let _ = cursor;
    parse_port(value)
}

fn parse_port_list_option(
    value: &str,
    tokens: &[String],
    cursor: &mut usize,
) -> std::result::Result<Vec<PortRange>, String> {
    if value == "!" {
        return Err("отрицание списка портов не моделируется".into());
    }
    let _ = tokens;
    let _ = cursor;
    parse_port_list(value)
}

fn take<'a>(tokens: &'a [String], cursor: &mut usize) -> Option<&'a str> {
    let out = tokens.get(*cursor).map(String::as_str);
    *cursor += usize::from(out.is_some());
    out
}

fn short(value: &str, max: usize) -> String {
    let mut result: String = value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max)
        .collect();
    if value.chars().count() > max {
        result.push('…');
    }
    result
}

fn shell_words(line: &str) -> std::result::Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut active = false;
    for ch in line.chars() {
        if escaped {
            word.push(ch);
            escaped = false;
            active = true;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            active = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                word.push(ch);
            }
            active = true;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            active = true;
        } else if ch.is_whitespace() {
            if active {
                out.push(std::mem::take(&mut word));
                active = false;
            }
        } else {
            word.push(ch);
            active = true;
        }
    }
    if escaped || quote.is_some() {
        return Err("незакрытая кавычка или escape".into());
    }
    if active {
        out.push(word);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_RULES, PolicyDocument};

    fn input_with_rules(count: usize) -> String {
        let mut input = String::from("*filter\n:INPUT ACCEPT [0:0]\n");
        for _ in 0..count {
            input.push_str("-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n");
        }
        input.push_str("COMMIT\n");
        input
    }

    #[test]
    fn conversion_accepts_policy_limit_and_rejects_next_rule() {
        let accepted = convert_iptables_save(&input_with_rules(MAX_RULES), RuleFamily::Ipv4, 0)
            .expect("ровно MAX_RULES должны импортироваться");
        assert_eq!(accepted.rules.len(), MAX_RULES);
        PolicyDocument::new(accepted.rules).expect("предельная политика должна проходить проверку");
        let report = convert_iptables_save(&input_with_rules(MAX_RULES + 1), RuleFamily::Ipv4, 0)
            .expect("отчёт должен сохранить полный результат");
        assert_eq!(report.rules.len(), MAX_RULES + 1);
        assert!(PolicyDocument::new(report.rules).is_err());
    }

    #[test]
    fn preserves_addresses_interfaces_states_and_multiport() {
        let text = concat!(
            "*filter\n:INPUT DROP [0:0]\n",
            "-A INPUT -s 10.19.2.83 -d 10.0.100.8 -i ens18.100 -p tcp -m state --state NEW,ESTABLISHED -m multiport --sports 80,443 -m tcp --dport 22 -j ACCEPT\n",
            "-A INPUT -p tcp --dport 80 -m string --string axios --algo bm -j DROP\n",
            "-A INPUT -p icmp --icmp-type echo-request -j ACCEPT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert_eq!(report.rules.len(), 3);
        assert_eq!(report.skipped_input_rules, 1);
        assert_eq!(report.rules[0].source, "10.19.2.83/32");
        assert_eq!(report.rules[0].destination, "10.0.100.8/32");
        assert_eq!(report.rules[0].interface.as_deref(), Some("ens18.100"));
        assert_eq!(report.rules[0].source_ports.len(), 2);
        assert_eq!(report.rules[0].connection_states.len(), 2);
        assert_eq!(report.rules[1].protocol, RuleProtocol::Icmp);
        assert_eq!(report.rules[2].action, RuleAction::Drop);
    }

    #[test]
    fn normalizes_dotted_masks_and_keeps_multiport_order() {
        let text = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n",
            "-A INPUT -s 192.168.0.0/255.255.254.0 -p tcp -m multiport --dports 20,21,222,4020:4025 -j ACCEPT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert_eq!(report.rules.len(), 1);
        assert_eq!(report.rules[0].source, "192.168.0.0/23");
        assert_eq!(report.rules[0].destination_port.start, 20);
        assert_eq!(report.rules[0].additional_destination_ports.len(), 3);
        assert_eq!(report.rules[0].additional_destination_ports[2].end, 4025);
        PolicyDocument::new(report.rules).unwrap();
    }

    #[test]
    fn port_without_a_source_port_does_not_gain_an_artificial_match() {
        let text = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n",
            "-A INPUT -p tcp --dport 22 -j ACCEPT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert_eq!(report.rules.len(), 1);
        assert!(report.rules[0].source_ports.is_empty());
    }

    #[test]
    fn supported_expansion_is_kept_only_when_the_whole_user_chain_is_known() {
        let incomplete = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n:CHECK - [0:0]\n",
            "-A INPUT -s 10.0.0.0/8 -j CHECK\n",
            "-A CHECK -d 192.168.0.0/16 -p tcp --dport 443 -j ACCEPT\n",
            "-A CHECK -p tcp --dport 80 -m string --string axios --algo bm -j DROP\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(incomplete, RuleFamily::Ipv4, 0).unwrap();
        assert!(report.rules.is_empty());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.message.contains("содержит неимпортированные правила"))
        );

        let complete = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n:CHECK - [0:0]\n",
            "-A INPUT -s 10.0.0.0/8 -j CHECK\n",
            "-A CHECK -d 192.168.0.0/16 -p tcp --dport 443 -j ACCEPT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(complete, RuleFamily::Ipv4, 0).unwrap();
        assert_eq!(report.rules.len(), 1);
    }

    #[test]
    fn conflicting_parent_and_child_matches_are_not_merged() {
        let text = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n:CHECK - [0:0]\n",
            "-A INPUT -p tcp --dport 443 -j CHECK\n",
            "-A CHECK --dport 80 -j ACCEPT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert!(report.rules.is_empty());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.message.contains("пересечение разных значений"))
        );
    }

    #[test]
    fn expands_direct_user_chain_and_rejects_nested_unsupported() {
        let text = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:CHECK - [0:0]\n:UNSUPPORTED - [0:0]\n",
            "-A FORWARD -s 10.0.0.0/8 -j CHECK\n",
            "-A CHECK -d 192.168.0.0/16 -p tcp --dport 443 -j ACCEPT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert_eq!(report.rules.len(), 1);
        assert_eq!(report.rules[0].hook, RuleHook::Forward);
        assert_eq!(report.rules[0].source, "10.0.0.0/8");
        assert_eq!(report.rules[0].destination, "192.168.0.0/16");
        assert_eq!(report.expanded_user_chain_rules, 1);
    }

    #[test]
    fn negated_address_is_preserved() {
        let text = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n",
            "-A INPUT -s ! 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert_eq!(report.rules.len(), 1);
        assert_eq!(report.rules[0].source, "10.0.0.0/8");
        assert!(report.rules[0].source_negated);
        assert_eq!(report.skipped_input_rules, 0);
    }

    #[test]
    fn old_style_negation_is_preserved_with_its_policy() {
        let text = concat!(
            "*filter\n:INPUT DROP [0:0]\n",
            "-A INPUT -s ! 192.168.0.0/255.255.254.0 -i bond0 -j REJECT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert_eq!(report.rules.len(), 2);
        assert_eq!(report.rules[0].source, "192.168.0.0/23");
        assert!(report.rules[0].source_negated);
        assert_eq!(report.rules[1].id, "ipt-input-policy");
        assert_eq!(report.skipped_input_rules, 0);
    }

    #[test]
    fn addrtype_is_not_reported_as_converted() {
        let text = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n",
            "-A INPUT -d 10.0.0.1 -i tap0 -m addrtype --src-type LOCAL -j DROP\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert!(report.rules.is_empty());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.message.contains("addrtype src-type LOCAL"))
        );
    }

    #[test]
    fn built_in_declaration_order_controls_shared_policy_order() {
        let text = concat!(
            "*filter\n:OUTPUT ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:CHECK - [0:0]\n",
            "-A OUTPUT -s 10.0.0.1 -p tcp --dport 443 -j ACCEPT\n",
            "-A INPUT -s 10.0.0.2 -j CHECK\n",
            "-A CHECK -p tcp --dport 22 -j ACCEPT\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 7).unwrap();
        assert_eq!(report.rules.len(), 2);
        assert_eq!(report.rules[0].hook, RuleHook::Output);
        assert_eq!(report.rules[0].order, 8);
        assert_eq!(report.rules[1].hook, RuleHook::Input);
        assert_eq!(report.rules[1].order, 9);
        assert_eq!(report.expanded_user_chain_rules, 1);
    }

    #[test]
    fn audit_links_converted_unsupported_and_diagnostic_lines() {
        let text = concat!(
            "*filter\n:INPUT ACCEPT [0:0]\n",
            "-A INPUT -s 10.0.0.1 -p tcp --dport 443 -j ACCEPT\n",
            "-A INPUT -p tcp --dport 80 -m string --string axios --algo bm -j DROP\n",
            "-A INPUT -p tcp --dport 53 -j LOG --log-prefix test\n",
            "COMMIT\n"
        );
        let report = convert_iptables_save(text, RuleFamily::Ipv4, 0).unwrap();
        assert_eq!(report.audit.len(), 3);
        assert_eq!(report.audit[0].status, IptablesAuditStatus::Converted);
        assert_eq!(report.audit[0].output_ids, vec!["ipt-1"]);
        assert_eq!(report.audit[1].status, IptablesAuditStatus::Unsupported);
        assert_eq!(report.audit[2].status, IptablesAuditStatus::Diagnostic);
    }
}
