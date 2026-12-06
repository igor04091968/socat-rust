use anyhow::{Context, Result};
use firewall_protocol::{PolicyDocument, nft_batch_with_forward};
use std::env;
use std::fs;

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let policy_path = args
        .next()
        .context("использование: nft_batch POLICY JSON")?;
    let output_path = args.next().context("не указан путь для nft batch")?;
    let policy: PolicyDocument = serde_json::from_slice(
        &fs::read(&policy_path).with_context(|| format!("прочитать {policy_path}"))?,
    )
    .with_context(|| format!("разобрать {policy_path}"))?;
    let batch = nft_batch_with_forward(&policy, false, true)?;
    fs::write(&output_path, batch).with_context(|| format!("записать {output_path}"))?;
    Ok(())
}
