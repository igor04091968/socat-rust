use anyhow::{Context, Result};
use firewall_protocol::{
    IptablesAuditRecord, IptablesAuditStatus, IptablesImportReport, PolicyDocument, RuleFamily,
    convert_iptables_save, strip_iptables_interfaces,
};
use std::collections::BTreeMap;
use std::env;
use std::fs;

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let input_path = args
        .next()
        .context("использование: iptables_report INPUT [JSON] [AUDIT_TSV] [--strip-interfaces]")?;
    let json_path = args.next();
    let audit_path = args.next();
    let options: Vec<_> = args.collect();
    let strip_interfaces = options.iter().any(|arg| arg == "--strip-interfaces");
    let input =
        fs::read_to_string(&input_path).with_context(|| format!("прочитать {input_path}"))?;
    let mut report = convert_iptables_save(&input, RuleFamily::Ipv4, 0)?;
    if strip_interfaces {
        strip_iptables_interfaces(&mut report.rules);
    }
    if let Some(path) = json_path.as_deref() {
        match PolicyDocument::new(report.rules.clone()) {
            Ok(policy) => {
                fs::write(path, serde_json::to_vec_pretty(&policy)?)
                    .with_context(|| format!("записать {path}"))?;
                println!("policy={path} revision={}", policy.revision);
            }
            Err(error) => println!("policy_error={error:#}"),
        }
    }
    if let Some(path) = audit_path.as_deref() {
        let mut output = String::from("line\tchain\tstatus\treason\toutput_ids\tsource\n");
        for record in &report.audit {
            output.push_str(&audit_row(record));
        }
        fs::write(path, output).with_context(|| format!("записать {path}"))?;
        println!("audit={path}");
    }
    print_report(&report);
    Ok(())
}

fn audit_row(record: &IptablesAuditRecord) -> String {
    let status = match record.status {
        IptablesAuditStatus::Converted => "converted",
        IptablesAuditStatus::Unsupported => "unsupported",
        IptablesAuditStatus::Diagnostic => "diagnostic",
    };
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\n",
        record.line,
        tsv(&record.chain),
        status,
        tsv(&record.reason),
        record.output_ids.join(","),
        tsv(&record.source)
    )
}

fn tsv(value: &str) -> String {
    value.replace('\t', " ").replace(['\r', '\n'], " ")
}

fn print_report(report: &IptablesImportReport) {
    println!("nft_base_chain_policy=accept");
    println!("input_rules={}", report.input_rules);
    println!("converted_input_rules={}", report.converted_input_rules);
    println!("policy_rules={}", report.rules.len());
    println!("skipped_input_rules={}", report.skipped_input_rules);
    println!(
        "expanded_user_chain_rules={}",
        report.expanded_user_chain_rules
    );
    println!("diagnostics={}", report.issues.len());
    let mut reasons = BTreeMap::<String, usize>::new();
    for issue in &report.issues {
        let reason = issue
            .message
            .split_once(": ")
            .map_or_else(|| issue.message.as_str(), |(_, reason)| reason);
        *reasons.entry(reason.to_owned()).or_default() += 1;
    }
    println!("reason_groups={}", reasons.len());
    for (reason, count) in reasons {
        println!("reason count={count} message={reason}");
    }
    for issue in &report.issues {
        println!("line={} {}", issue.line, issue.message);
    }
}
