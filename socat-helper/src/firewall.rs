use crate::nft_source::{NftSourceConfig, NftSourceManager};
use anyhow::{Context, Result, bail};
use firewall_protocol::{
    AuditRecord, FirewallCommand, FirewallResult, FirewallStatus, PendingOperation, PolicyDocument,
    Preview, RuleFamily, RuleHook, changed_ids, diff_policies, nft_batch_with_forward,
    validate_interface_exists,
};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const MAX_NFT_INPUT: usize = 1_048_576;
const MAX_COMMAND_OUTPUT: usize = 1_048_576;
const MAX_AUDIT_ENTRIES: usize = 100;

#[derive(Debug, Clone)]
pub struct FirewallConfig {
    pub state_dir: PathBuf,
    pub nft: PathBuf,
    pub timer_unit: String,
    pub confirm_seconds: i64,
    pub priority: i32,
    pub forward_enabled: bool,
    pub forward_ipv6_enabled: bool,
    pub nft_source: NftSourceConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    schema_version: u16,
    confirmed: Option<PolicyDocument>,
    confirmed_operation: Option<String>,
    observed_hash: Option<String>,
    last_operation: Option<AuditRecord>,
    emergency: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackPlan {
    had_table: bool,
    revision: Option<String>,
    batch: Option<String>,
}

struct LockFile(File);

#[derive(Debug, Clone, Copy)]
pub enum PeerIdentity {
    Panel,
}

impl LockFile {
    fn acquire(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("создать {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("права на {}", dir.display()))?;
        let path = dir.join("writer.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("открыть {}", path.display()))?;
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            bail!("изменение firewall уже выполняется другим процессом");
        }
        Ok(Self(file))
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[derive(Clone)]
pub struct FirewallManager {
    config: FirewallConfig,
    source: NftSourceManager,
}

impl FirewallManager {
    pub fn new(config: FirewallConfig) -> Result<Self> {
        if !config.nft.is_absolute() {
            bail!("nft: нужен абсолютный путь");
        }
        if !(30..=600).contains(&config.confirm_seconds) {
            bail!("confirm_seconds должен быть 30..600");
        }
        if config.priority == firewall_protocol::BASE_PRIORITY {
            bail!("firewall priority должен отличаться от преимущественного приоритета KESL");
        }
        if config.forward_ipv6_enabled && !config.forward_enabled {
            bail!("IPv6 FORWARD нельзя включить без hook FORWARD");
        }
        std::fs::create_dir_all(&config.state_dir)
            .with_context(|| format!("создать {}", config.state_dir.display()))?;
        std::fs::set_permissions(&config.state_dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("права на {}", config.state_dir.display()))?;
        let source = NftSourceManager::new(config.nft_source.clone())?;
        Ok(Self { config, source })
    }

    pub async fn handle(
        &self,
        command: FirewallCommand,
        user: &str,
        peer: PeerIdentity,
    ) -> FirewallResult {
        if matches!(peer, PeerIdentity::Panel) && matches!(command, FirewallCommand::Recover) {
            return FirewallResult {
                ok: false,
                message: "восстановление после старта доступно только планировщику".into(),
                status: self.status().await,
            };
        }
        if !matches!(peer, PeerIdentity::Panel)
            && !matches!(command, FirewallCommand::Expire | FirewallCommand::Recover)
        {
            return FirewallResult {
                ok: false,
                message: "недостаточно прав для операции firewall".into(),
                status: self.status().await,
            };
        }
        if matches!(
            &command,
            FirewallCommand::Preview { .. }
                | FirewallCommand::Apply { .. }
                | FirewallCommand::Confirm { .. }
                | FirewallCommand::Rollback { .. }
        ) {
            return FirewallResult {
                ok: false,
                message: "редактор отдельной inet snb отключён; используйте исходный файл /etc/nftables/snb.nft".into(),
                status: self.status().await,
            };
        }
        let result = match command {
            FirewallCommand::Status => Ok("состояние firewall прочитано".into()),
            FirewallCommand::SourcePreview {
                expected_revision,
                contents,
            } => self.source.preview(&expected_revision, &contents).await,
            FirewallCommand::SourceApply {
                expected_revision,
                preview_revision,
                contents,
                auto_rollback,
            } => {
                self.source
                    .apply(
                        &expected_revision,
                        &preview_revision,
                        &contents,
                        auto_rollback,
                    )
                    .await
            }
            FirewallCommand::SourceConfirm { revision } => self.source.confirm(&revision).await,
            FirewallCommand::SourceRollback { revision } => self.source.rollback(&revision).await,
            FirewallCommand::Preview { mut draft } => {
                draft.refresh_revision();
                self.preview(draft).await
            }
            FirewallCommand::Apply {
                request_id,
                expected_revision,
                draft_revision,
                draft,
            } => {
                self.apply(request_id, expected_revision, draft_revision, draft, user)
                    .await
            }
            FirewallCommand::Confirm {
                operation_id,
                revision,
                draft_revision,
            } => {
                self.confirm(operation_id, revision, draft_revision, user)
                    .await
            }
            FirewallCommand::Rollback {
                operation_id,
                revision,
            } => self.rollback(operation_id, revision, user).await,
            FirewallCommand::Expire => self.expire_from_timer().await.map_err(anyhow::Error::msg),
            FirewallCommand::Recover => self.recover_on_start().await,
        };
        match result {
            Ok(message) => FirewallResult {
                ok: true,
                message,
                status: self.status().await,
            },
            Err(error) => FirewallResult {
                ok: false,
                message: format!("{error:#}"),
                status: self.status().await,
            },
        }
    }

    pub async fn recover_on_start(&self) -> Result<String> {
        let _lock = LockFile::acquire(&self.config.state_dir)?;
        let mut state = self.read_state()?;
        let mut message = "незавершённых изменений нет".to_owned();
        if let Some(pending) = self.read_json::<PendingOperation>("pending.json")? {
            if state.confirmed_operation.as_deref() == Some(pending.id.as_str()) {
                self.remove_pending()?;
                message = "операция уже подтверждена".into();
            } else {
                self.rollback_pending(
                    &pending,
                    &mut state,
                    "восстановление после перезапуска",
                    true,
                )
                .await?;
                message = "восстановлена подтверждённая политика".into();
            }
        }
        if self.restore_confirmed_if_missing(&mut state).await? {
            message.push_str("; подтверждённая политика восстановлена в nft");
        }
        let source_message = self.source.recover().await?;
        message.push_str("; ");
        message.push_str(&source_message);
        Ok(message)
    }

    pub async fn expire_from_timer(&self) -> Result<String> {
        self.expire(true).await
    }

    pub async fn expire_nft_source(&self) -> Result<String> {
        self.source.expire().await
    }

    async fn restore_confirmed_if_missing(&self, state: &mut StateFile) -> Result<bool> {
        let exists = self.table_exists().await?;
        if exists {
            self.check_current(
                state.confirmed.as_ref(),
                state.observed_hash.as_deref(),
                true,
            )
            .await?;
            return Ok(false);
        }
        let Some(policy) = state.confirmed.as_ref() else {
            return Ok(false);
        };
        let batch = nft_batch_with_priority(
            policy,
            false,
            self.config.priority,
            self.config.forward_enabled,
        )?;
        self.nft_check(&batch).await?;
        self.apply_batch(&batch).await?;
        let observed = self.read_table_required().await?;
        verify_table(&observed, policy)?;

        let audit = AuditRecord {
            operation_id: format!("restore-{}", policy.revision),
            time: now_rfc3339(),
            author: "helper-recovery".into(),
            operation: "restore".into(),
            previous_revision: Some(policy.revision.clone()),
            new_revision: Some(policy.revision.clone()),
            changed_ids: Vec::new(),
            result: "подтверждённая политика восстановлена после перезапуска".into(),
            confirmed: true,
            reason: String::new(),
        };
        state.observed_hash = Some(normalize_nft(&observed));
        state.last_operation = Some(audit.clone());
        state.emergency = None;
        self.append_audit(&audit)?;
        self.atomic_json("state.json", state)?;
        Ok(true)
    }

    async fn preview(&self, mut draft: PolicyDocument) -> Result<String> {
        let _lock = LockFile::acquire(&self.config.state_dir)?;
        let mut state = self.read_state()?;
        if let Some(pending) = self.read_json::<PendingOperation>("pending.json")? {
            bail!("есть незавершённая операция {}", pending.id);
        }
        validate_draft(
            &draft,
            self.config.forward_enabled,
            self.config.forward_ipv6_enabled,
        )
        .await?;
        let exists = self.table_exists().await?;
        self.check_current(
            state.confirmed.as_ref(),
            state.observed_hash.as_deref(),
            exists,
        )
        .await?;
        let batch = nft_batch_with_priority(
            &draft,
            exists,
            self.config.priority,
            self.config.forward_enabled,
        )?;
        self.nft_check(&batch).await?;
        let mut notes = warnings(&draft);
        if draft.rules.iter().any(|rule| !rule.enabled) {
            notes.push("Выключенные правила сохраняются в черновике, но не попадают в nft.".into());
        }
        notes.push("Запрет SNB действует на каждый подходящий пакет, включая уже установленные соединения. Состояние established автоматически не разрешается.".into());
        draft.refresh_revision();
        let preview = Preview {
            request_id: new_request_id(),
            draft_revision: draft.revision.clone(),
            nft: batch,
            warnings: notes,
            diff: diff_policies(state.confirmed.as_ref(), &draft),
        };
        self.atomic_json("draft.json", &draft)?;
        self.atomic_json("preview.json", &preview)?;
        state.emergency = None;
        self.atomic_json("state.json", &state)?;
        Ok("предварительная проверка пройдена".into())
    }

    async fn apply(
        &self,
        request_id: String,
        expected_revision: String,
        draft_revision: String,
        mut draft: PolicyDocument,
        user: &str,
    ) -> Result<String> {
        let _lock = LockFile::acquire(&self.config.state_dir)?;
        let mut state = self.read_state()?;
        let prior = self
            .recent_audit()?
            .into_iter()
            .find(|entry| entry.operation_id == request_id);
        if let Some(prior) = prior {
            if prior.operation == "apply"
                && prior.author == user
                && prior.new_revision.as_deref() == Some(draft_revision.as_str())
            {
                return Ok(match prior.result.as_str() {
                    "применено, ждёт подтверждения" => {
                        format!("запрос уже выполнен: операция {request_id} ждёт подтверждения")
                    }
                    _ => format!("запрос уже выполнен: {}", prior.result),
                });
            }
            bail!("ID запроса уже использован другой операцией");
        }
        if let Some(pending) = self.read_json::<PendingOperation>("pending.json")? {
            bail!("есть незавершённая операция {}", pending.id);
        }
        let actual_revision = state
            .confirmed
            .as_ref()
            .map(|policy| policy.revision.as_str())
            .unwrap_or("none");
        if expected_revision != actual_revision {
            bail!(
                "конфликт ревизий: ожидалась {expected_revision}, подтверждена {actual_revision}"
            );
        }
        draft.refresh_revision();
        if draft_revision != draft.revision {
            bail!("ревизия черновика не совпадает с переданным содержимым");
        }
        validate_draft(
            &draft,
            self.config.forward_enabled,
            self.config.forward_ipv6_enabled,
        )
        .await?;
        let preview = self
            .read_json::<Preview>("preview.json")?
            .context("сначала выполните предварительную проверку")?;
        if preview.request_id != request_id {
            bail!("ID запроса не совпадает с предварительной проверкой");
        }
        if preview.draft_revision != draft.revision {
            bail!("черновик изменился после предварительной проверки");
        }
        let exists = self.table_exists().await?;
        self.check_current(
            state.confirmed.as_ref(),
            state.observed_hash.as_deref(),
            exists,
        )
        .await?;
        let batch = nft_batch_with_priority(
            &draft,
            exists,
            self.config.priority,
            self.config.forward_enabled,
        )?;
        if batch != preview.nft {
            bail!("nft-пакет не совпадает с проверенным предварительным просмотром");
        }
        self.nft_check(&batch).await?;

        let rollback = match &state.confirmed {
            Some(confirmed) => RollbackPlan {
                had_table: true,
                revision: Some(confirmed.revision.clone()),
                batch: Some(nft_batch_with_priority(
                    confirmed,
                    true,
                    self.config.priority,
                    self.config.forward_enabled,
                )?),
            },
            None => RollbackPlan {
                had_table: false,
                revision: None,
                batch: None,
            },
        };
        self.atomic_json("rollback-plan.json", &rollback)?;
        let start = AuditRecord {
            operation_id: request_id.clone(),
            time: now_rfc3339(),
            author: user.to_owned(),
            operation: "apply".into(),
            previous_revision: state
                .confirmed
                .as_ref()
                .map(|policy| policy.revision.clone()),
            new_revision: Some(draft.revision.clone()),
            changed_ids: changed_ids(state.confirmed.as_ref(), &draft),
            result: "начато".into(),
            confirmed: false,
            reason: String::new(),
        };
        self.append_audit(&start)?;
        let now = unix_now();
        let mut pending = PendingOperation {
            id: request_id,
            operation: "apply".into(),
            author: user.to_owned(),
            previous_revision: start.previous_revision.clone(),
            candidate_revision: draft.revision.clone(),
            candidate: draft.clone(),
            started_unix: now,
            deadline_unix: now + self.config.confirm_seconds,
            observed_hash: String::new(),
        };
        self.atomic_json("pending.json", &pending)?;
        if let Err(error) = self.timer("start").await {
            let failure = failure_from(&start, format!("таймер отката: {error:#}"));
            let _ = self.append_audit(&failure);
            state.last_operation = Some(failure);
            self.atomic_json("state.json", &state)?;
            self.delete_pending_files()?;
            bail!("откат не подготовлен, применение отменено: {error:#}");
        }
        if let Err(error) = self.apply_batch(&batch).await {
            let rollback = self.rollback_live(&rollback).await;
            let reason = match rollback {
                Ok(()) => format!("применение: {error:#}"),
                Err(rollback) => {
                    state.emergency = Some(format!("откат после сбоя применения: {rollback:#}"));
                    format!("применение: {error:#}; откат: {rollback:#}")
                }
            };
            let failure = failure_from(&start, reason.clone());
            self.append_audit(&failure)?;
            state.last_operation = Some(failure);
            self.atomic_json("state.json", &state)?;
            self.delete_pending_files()?;
            bail!("{reason}");
        }
        let observed = self.read_table_required().await?;
        verify_table(&observed, &draft)?;
        pending.observed_hash = normalize_nft(&observed);
        self.atomic_json("pending.json", &pending)?;
        let finished = AuditRecord {
            result: "применено, ждёт подтверждения".into(),
            ..start
        };
        self.append_audit(&finished)?;
        state.last_operation = Some(finished);
        state.emergency = None;
        self.atomic_json("state.json", &state)?;
        Ok(format!(
            "политика применена; подтвердите до {}",
            format_unix(pending.deadline_unix)
        ))
    }

    async fn confirm(
        &self,
        operation_id: String,
        revision: String,
        draft_revision: String,
        user: &str,
    ) -> Result<String> {
        let _lock = LockFile::acquire(&self.config.state_dir)?;
        let mut state = self.read_state()?;
        let Some(pending) = self.read_json::<PendingOperation>("pending.json")? else {
            if state.confirmed_operation.as_deref() == Some(operation_id.as_str()) {
                return Ok("операция уже подтверждена".into());
            }
            bail!("нет ожидающей операции");
        };
        if pending.id != operation_id || revision != pending.candidate_revision {
            bail!("ID операции или ревизия не совпадает");
        }
        if pending.candidate_revision != draft_revision {
            bail!("ревизия подтверждения не совпадает с кандидатом");
        }
        if unix_now() >= pending.deadline_unix {
            self.rollback_pending(&pending, &mut state, "срок подтверждения истёк", true)
                .await?;
            bail!("срок подтверждения истёк, политика возвращена");
        }
        let observed = self.read_table_required().await?;
        verify_table(&observed, &pending.candidate)?;
        if normalize_nft(&observed) != pending.observed_hash {
            self.rollback_pending(
                &pending,
                &mut state,
                "ядро изменилось до подтверждения",
                true,
            )
            .await?;
            bail!("ядро изменилось до подтверждения, выполнен откат");
        }
        let audit = AuditRecord {
            operation_id: pending.id.clone(),
            time: now_rfc3339(),
            author: user.to_owned(),
            operation: "confirm".into(),
            previous_revision: pending.previous_revision.clone(),
            new_revision: Some(pending.candidate_revision.clone()),
            changed_ids: changed_ids(state.confirmed.as_ref(), &pending.candidate),
            result: "подтверждено".into(),
            confirmed: true,
            reason: String::new(),
        };
        state.confirmed = Some(pending.candidate.clone());
        state.confirmed_operation = Some(pending.id.clone());
        state.observed_hash = Some(pending.observed_hash.clone());
        state.last_operation = Some(audit.clone());
        state.emergency = None;
        self.append_audit(&audit)?;
        self.atomic_json("state.json", &state)?;
        self.remove_pending()?;
        match self.timer("stop").await {
            Ok(()) => Ok("изменение подтверждено".into()),
            Err(error) => Ok(format!("подтверждено; таймер не остановлен: {error:#}")),
        }
    }

    async fn rollback(&self, operation_id: String, revision: String, user: &str) -> Result<String> {
        let _lock = LockFile::acquire(&self.config.state_dir)?;
        let mut state = self.read_state()?;
        let Some(pending) = self.read_json::<PendingOperation>("pending.json")? else {
            if state.last_operation.as_ref().is_some_and(|last| {
                last.operation == "rollback" && last.operation_id == operation_id
            }) {
                return Ok("ручной откат уже выполнен".into());
            }
            bail!("нет ожидающей операции для отката");
        };
        if pending.id != operation_id || revision != pending.candidate_revision {
            bail!("ID операции или ревизия не совпадает");
        }
        self.rollback_pending(
            &pending,
            &mut state,
            &format!("ручной откат: {user}"),
            false,
        )
        .await?;
        Ok("политика возвращена к подтверждённой".into())
    }

    async fn expire(&self, from_timer: bool) -> Result<String> {
        let _lock = match LockFile::acquire(&self.config.state_dir) {
            Ok(lock) => lock,
            Err(error) if from_timer => {
                return Ok(format!("изменение уже обрабатывается: {error:#}"));
            }
            Err(error) => return Err(error),
        };
        let mut state = self.read_state()?;
        let Some(pending) = self.read_json::<PendingOperation>("pending.json")? else {
            return Ok("ожидающих операций нет".into());
        };
        if unix_now() < pending.deadline_unix {
            return Ok("срок подтверждения ещё не истёк".into());
        }
        self.rollback_pending(&pending, &mut state, "истёк срок подтверждения", true)
            .await?;
        Ok("выполнен автоматический откат".into())
    }

    async fn rollback_pending(
        &self,
        pending: &PendingOperation,
        state: &mut StateFile,
        reason: &str,
        from_timer: bool,
    ) -> Result<()> {
        let plan = self
            .read_json::<RollbackPlan>("rollback-plan.json")?
            .context("нет подтверждённого плана отката")?;
        if self.table_exists().await? {
            let observed = self.read_table_required().await?;
            if !is_owned_table(&observed) {
                state.emergency = Some(format!(
                    "откат остановлен: table inet snb не принадлежит web-socat ({reason})"
                ));
                self.atomic_json("state.json", state)?;
                bail!("{}", state.emergency.as_deref().unwrap_or_default());
            }
        }
        self.rollback_live(&plan).await?;
        let audit = AuditRecord {
            operation_id: pending.id.clone(),
            time: now_rfc3339(),
            author: if from_timer { "helper-timer" } else { "helper" }.into(),
            operation: "rollback".into(),
            previous_revision: pending.previous_revision.clone(),
            new_revision: Some(pending.candidate_revision.clone()),
            changed_ids: Vec::new(),
            result: "откат выполнен".into(),
            confirmed: false,
            reason: reason.into(),
        };
        state.last_operation = Some(audit.clone());
        state.emergency = None;
        self.append_audit(&audit)?;
        self.atomic_json("state.json", state)?;
        self.delete_pending_files()?;
        let _ = self.timer("stop").await;
        Ok(())
    }

    async fn check_current(
        &self,
        confirmed: Option<&PolicyDocument>,
        observed_hash: Option<&str>,
        exists: bool,
    ) -> Result<()> {
        if !exists {
            if confirmed.is_some() {
                bail!(
                    "table inet snb отсутствует, хотя должна соответствовать подтверждённой модели"
                );
            }
            return Ok(());
        }
        let observed = self.read_table_required().await?;
        if !is_owned_table(&observed) {
            bail!("table inet snb занята таблицей другого владельца");
        }
        let Some(confirmed) = confirmed else {
            bail!("table inet snb существует без подтверждённой модели");
        };
        verify_table(&observed, confirmed)?;
        if let Some(expected) = observed_hash
            && normalize_nft(&observed) != expected
        {
            bail!("содержимое table inet snb изменилось вне web-socat; запись остановлена");
        }
        Ok(())
    }

    async fn rollback_live(&self, plan: &RollbackPlan) -> Result<()> {
        if !plan.had_table {
            if self.table_exists().await? {
                let observed = self.read_table_required().await?;
                if !is_owned_table(&observed) {
                    bail!("не удалять чужую table inet snb");
                }
                self.nft(["delete", "table", "inet", "snb"]).await?;
            }
            return Ok(());
        }
        let batch = plan.batch.as_deref().context("нет nft-пакета отката")?;
        let expected = plan.revision.as_deref().context("нет ревизии отката")?;
        self.nft_check(batch).await?;
        self.apply_batch(batch).await?;
        let observed = self.read_table_required().await?;
        if !is_owned_table(&observed) {
            bail!("после отката table inet snb не принадлежит web-socat");
        }
        if !observed.contains(&format!("rev:{expected}")) {
            bail!("после отката не найдена ревизия {expected}");
        }
        Ok(())
    }

    pub async fn status_public(&self) -> FirewallStatus {
        self.status().await
    }

    async fn status(&self) -> FirewallStatus {
        let state = self.read_state().unwrap_or_default();
        let draft = self
            .read_json::<PolicyDocument>("draft.json")
            .ok()
            .flatten()
            .or_else(|| state.confirmed.clone())
            .unwrap_or_default();
        let preview = self.read_json::<Preview>("preview.json").ok().flatten();
        let pending = self
            .read_json::<PendingOperation>("pending.json")
            .ok()
            .flatten();
        let audit = self.recent_audit().unwrap_or_default();
        let nft_version = self
            .nft_output(["--version"])
            .await
            .ok()
            .map(|text| text.trim().to_owned())
            .unwrap_or_else(|| "nft недоступен".into());
        let table = self.read_table().await;
        let drift = match &table {
            Ok(found) => self
                .check_current(
                    state.confirmed.as_ref(),
                    state.observed_hash.as_deref(),
                    found.is_some(),
                )
                .await
                .err()
                .map(|error| format!("рассинхронизация firewall: {error:#}")),
            Err(error) => Some(format!("состояние firewall не прочитано: {error:#}")),
        };
        let (compatible, _legacy_writable, emergency) = match table {
            Ok(found) => {
                let owned = found.as_deref().map(is_owned_table).unwrap_or(true);
                let permission = std::fs::metadata(&self.config.nft)
                    .map(|meta| meta.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false);
                let writable = permission
                    && owned
                    && state.emergency.is_none()
                    && drift.is_none()
                    && compatible_nft(&nft_version);
                (
                    self.config.nft.is_file() && compatible_nft(&nft_version),
                    writable,
                    state.emergency.clone().or_else(|| drift.clone()),
                )
            }
            Err(error) => (
                false,
                false,
                state
                    .emergency
                    .clone()
                    .or_else(|| Some(format!("{error:#}")))
                    .or_else(|| drift.clone()),
            ),
        };
        let nft_source = self.source.status().await;
        let source_writable = nft_source.revision.is_some()
            && nft_source.active_revision.is_some()
            && nft_source.error.is_none()
            && compatible_nft(&nft_version);
        FirewallStatus {
            compatible,
            writable: source_writable,
            nft_path: self.config.nft.display().to_string(),
            nft_version,
            table: "ip snb (/etc/nftables/snb.nft)".into(),
            scope: if self.config.forward_enabled {
                if self.config.forward_ipv6_enabled {
                    "INPUT/OUTPUT, IPv4 и IPv6; FORWARD, IPv4 и IPv6".into()
                } else {
                    "INPUT/OUTPUT, IPv4 и IPv6; FORWARD только IPv4".into()
                }
            } else {
                "INPUT/OUTPUT, IPv4 и IPv6; FORWARD отключён".into()
            },
            priority: self.config.priority,
            supported_hooks: if self.config.forward_enabled {
                vec!["input".into(), "output".into(), "forward".into()]
            } else {
                vec!["input".into(), "output".into()]
            },
            confirmed_revision: state
                .confirmed
                .as_ref()
                .map(|policy| policy.revision.clone()),
            confirmed: state.confirmed,
            draft,
            pending,
            preview,
            last_operation: state.last_operation,
            emergency,
            kesl_status: "не проверен".into(),
            capability_note: "Рабочий источник правил — /etc/nftables/snb.nft; активное состояние читается из ip snb. Запись выполняет helper."
                .into(),
            recent_audit: audit,
            nft_source,
        }
    }

    async fn table_exists(&self) -> Result<bool> {
        let tables = self.nft(["list", "tables"]).await?;
        Ok(tables.lines().any(|line| line.trim() == "table inet snb"))
    }

    async fn read_table(&self) -> Result<Option<String>> {
        let tables = self.nft(["list", "tables"]).await?;
        if !tables.lines().any(|line| line.trim() == "table inet snb") {
            return Ok(None);
        }
        self.nft(["list", "table", "inet", "snb"]).await.map(Some)
    }

    async fn read_table_required(&self) -> Result<String> {
        self.read_table()
            .await?
            .context("table inet snb не найдена")
    }

    async fn nft_check(&self, batch: &str) -> Result<()> {
        self.nft_stdin(["-c", "-f", "-"], batch).await
    }

    async fn apply_batch(&self, batch: &str) -> Result<()> {
        self.nft_stdin(["-f", "-"], batch).await
    }

    async fn nft<const N: usize>(&self, args: [&str; N]) -> Result<String> {
        self.nft_output(args).await
    }

    async fn nft_output<const N: usize>(&self, args: [&str; N]) -> Result<String> {
        let output = tokio::time::timeout(
            Duration::from_secs(15),
            Command::new(&self.config.nft).args(args).output(),
        )
        .await
        .context("nft не ответил вовремя")?
        .context("запустить nft")?;
        if output.stdout.len() > MAX_COMMAND_OUTPUT || output.stderr.len() > MAX_COMMAND_OUTPUT {
            bail!("nft вывел больше 1 MiB");
        }
        if !output.status.success() {
            bail!(
                "nft завершился с кодом {}: {}",
                output.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn nft_stdin<const N: usize>(&self, args: [&str; N], input: &str) -> Result<()> {
        if input.len() > MAX_NFT_INPUT {
            bail!("nft-пакет больше 1 MiB");
        }
        let mut child = Command::new(&self.config.nft)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("запустить nft")?;
        let mut stdin = child.stdin.take().context("nft stdin недоступен")?;
        stdin.write_all(input.as_bytes()).await?;
        drop(stdin);
        let output = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output())
            .await
            .context("nft не ответил вовремя")?
            .context("дождаться nft")?;
        if output.stdout.len() > MAX_COMMAND_OUTPUT || output.stderr.len() > MAX_COMMAND_OUTPUT {
            bail!("nft вывел больше 1 MiB");
        }
        if !output.status.success() {
            bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
        }
        Ok(())
    }

    async fn timer(&self, action: &str) -> Result<()> {
        let output = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new("systemctl")
                .args([action, &self.config.timer_unit])
                .output(),
        )
        .await
        .context("systemctl не ответил вовремя")?
        .context("запустить systemctl")?;
        if !output.status.success() {
            bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
        }
        Ok(())
    }

    fn read_state(&self) -> Result<StateFile> {
        let state = self
            .read_json::<StateFile>("state.json")?
            .unwrap_or_else(|| StateFile {
                schema_version: 1,
                ..StateFile::default()
            });
        if state.schema_version != 1 {
            bail!("неподдерживаемая версия state.json");
        }
        Ok(state)
    }

    fn recent_audit(&self) -> Result<Vec<AuditRecord>> {
        let mut text = String::new();
        if let Ok(mut file) = File::open(self.config.state_dir.join("audit.jsonl")) {
            use std::io::Read;
            file.read_to_string(&mut text)?;
        }
        let mut entries: Vec<_> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<AuditRecord>(line).ok())
            .collect();
        if entries.len() > MAX_AUDIT_ENTRIES {
            entries.drain(..entries.len() - MAX_AUDIT_ENTRIES);
        }
        entries.reverse();
        Ok(entries)
    }

    fn read_json<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<Option<T>> {
        let path = self.config.state_dir.join(name);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("прочитать {}", path.display()));
            }
        };
        serde_json::from_slice(&bytes)
            .with_context(|| format!("разобрать {}", path.display()))
            .map(Some)
    }

    fn atomic_json<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(value)?;
        atomic_write(&self.config.state_dir, name, &bytes)
    }

    fn append_audit(&self, record: &AuditRecord) -> Result<()> {
        let path = self.config.state_dir.join("audit.jsonl");
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("открыть {}", path.display()))?;
        let line = serde_json::to_string(record)?;
        file.write_all(format!("{line}\n").as_bytes())?;
        file.sync_all()?;
        sync_dir(&self.config.state_dir)?;
        Ok(())
    }

    fn remove_pending(&self) -> Result<()> {
        for name in ["pending.json", "rollback-plan.json", "preview.json"] {
            let path = self.config.state_dir.join(name);
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(error).with_context(|| format!("удалить {}", path.display()));
            }
        }
        sync_dir(&self.config.state_dir)
    }

    fn delete_pending_files(&self) -> Result<()> {
        self.remove_pending()
    }
}

async fn validate_draft(
    draft: &PolicyDocument,
    forward_enabled: bool,
    forward_ipv6_enabled: bool,
) -> Result<()> {
    draft.validate_draft_with_forward(forward_enabled)?;
    if !forward_ipv6_enabled
        && draft
            .rules
            .iter()
            .any(|rule| rule.hook == RuleHook::Forward && rule.family == RuleFamily::Ipv6)
    {
        bail!("IPv6 FORWARD недоступен: пересылка IPv6 отключена на этом хосте");
    }
    for rule in draft.rules.iter().filter(|rule| rule.enabled) {
        if let Some(interface) = &rule.interface {
            validate_interface_exists(interface)?;
        }
    }
    Ok(())
}

fn nft_batch_with_priority(
    policy: &PolicyDocument,
    table_exists: bool,
    priority: i32,
    forward_enabled: bool,
) -> Result<String> {
    let mut text = nft_batch_with_forward(policy, table_exists, forward_enabled)?;
    text = text.replace(
        &format!("priority {}", firewall_protocol::BASE_PRIORITY),
        &format!("priority {priority}"),
    );
    Ok(text)
}

fn warnings(draft: &PolicyDocument) -> Vec<String> {
    const MAX_MANAGEMENT_WARNINGS: usize = 100;
    const MAX_OVERLAP_WARNINGS: usize = 100;
    let rules: Vec<_> = draft.enabled_rules().collect();
    let mut notes = Vec::new();
    let mut management = 0;
    let mut overlaps = 0;
    for (index, rule) in rules.iter().enumerate() {
        if (rule.destination_port.start <= 443 && rule.destination_port.end >= 443
            || rule.destination_port.start <= 22 && rule.destination_port.end >= 22)
            && management < MAX_MANAGEMENT_WARNINGS
        {
            management += 1;
            notes.push(format!(
                "Правило {} затрагивает порт 22 или 443; проверьте отдельный доступ управления.",
                rule.id
            ));
        }
        if let Some(earlier) = rules[..index].iter().find(|earlier| {
            earlier.hook == rule.hook
                && earlier.protocol == rule.protocol
                && earlier.destination_port.start <= rule.destination_port.start
                && earlier.destination_port.end >= rule.destination_port.end
                && earlier.interface == rule.interface
                && network_contains(&earlier.source, &rule.source)
        }) && overlaps < MAX_OVERLAP_WARNINGS
        {
            overlaps += 1;
            notes.push(format!(
                "Правило {} может быть затенено более ранним {}.",
                rule.id, earlier.id
            ));
        }
    }
    if rules.is_empty() {
        notes.push("Пустая политика ничего не запрещает и не заменяет правила KESL.".into());
    }
    if !draft.rules.iter().any(|rule| rule.hook == RuleHook::Output) {
        notes.push(
            "Правил OUTPUT нет: исходящее плечо ретранслятора сейчас определяется только KESL."
                .into(),
        );
    }
    notes.sort();
    notes.dedup();
    notes
}

fn network_contains(outer: &str, inner: &str) -> bool {
    let Ok(outer) = outer.trim().parse::<ipnet::IpNet>() else {
        return false;
    };
    let Ok(inner) = inner.trim().parse::<ipnet::IpNet>() else {
        return false;
    };
    if outer.addr().is_ipv4() != inner.addr().is_ipv4() {
        return false;
    }
    outer.prefix_len() <= inner.prefix_len() && outer.contains(&inner.network())
}

fn is_owned_table(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .any(|line| line.starts_with("table inet snb "))
        && text.contains("snb-web-socat-v1")
}

fn verify_table(text: &str, policy: &PolicyDocument) -> Result<()> {
    if !is_owned_table(text) {
        bail!("table inet snb не содержит маркер владельца web-socat");
    }
    for rule in policy.enabled_rules() {
        let marker = format!("snb-rule-{}", rule.id);
        if !text.contains(&marker) {
            bail!("в table inet snb нет правила {}", rule.id);
        }
    }
    if text.matches("snb-rule-").count() != policy.enabled_rules().count() {
        bail!("число правил nft не совпадает с подтверждённой моделью");
    }
    Ok(())
}

fn normalize_nft(text: &str) -> String {
    let mut output = String::new();
    for line in text.lines() {
        let mut line = line.trim().to_owned();
        if let Some(index) = line.find("counter packets ") {
            let suffix = line[index + "counter packets ".len()..]
                .split_once(" bytes ")
                .and_then(|(_, tail)| tail.split_once(' ').map(|(_, tail)| tail))
                .unwrap_or_default();
            line = format!("{}counter {suffix}", &line[..index]);
        }
        line = line.replace(" packets 0 bytes 0", "");
        if line.contains("counter   accept") {
            line = line.replace("counter   accept", "counter accept");
        }
        if line.starts_with("# handle") {
            continue;
        }
        output.push_str(line.trim());
        output.push('\n');
    }
    firewall_protocol::sha256_hex(output.as_bytes())
}

fn compatible_nft(version: &str) -> bool {
    version.contains("v1.0.")
}

fn failure_from(start: &AuditRecord, reason: String) -> AuditRecord {
    AuditRecord {
        result: "сбой".into(),
        reason,
        ..start.clone()
    }
}

fn new_request_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut id = String::from("op-");
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn format_unix(value: i64) -> String {
    chrono::DateTime::from_timestamp(value, 0)
        .map(|date| date.with_timezone(&chrono::Local).to_rfc3339())
        .unwrap_or_else(|| value.to_string())
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let target = dir.join(name);
    let temp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)
        .with_context(|| format!("создать {}", temp.display()))?;
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    std::fs::rename(&temp, &target).with_context(|| format!("заменить {}", target.display()))?;
    sync_dir(dir)
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use firewall_protocol::RuleSourceTable;
    use firewall_protocol::{FirewallRule, PortRange, RuleAction, RuleFamily, RuleProtocol};
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::MutexGuard;

    static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct TestEnvironment {
        root: PathBuf,
        previous_path: Option<OsString>,
        _lock: MutexGuard<'static, ()>,
    }

    impl TestEnvironment {
        fn new() -> Self {
            let lock = TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "socat-firewall-test-{}-{unique}",
                std::process::id()
            ));
            std::fs::create_dir_all(root.join("bin")).unwrap();
            let old_path = std::env::var_os("PATH");
            let path = match &old_path {
                Some(old) => format!("{}:{}", root.join("bin").display(), old.to_string_lossy()),
                None => root.join("bin").display().to_string(),
            };
            // This test owns its process environment and runs no competing test
            // that spawns systemctl in this test binary.
            unsafe { std::env::set_var("PATH", path) };
            Self {
                root,
                previous_path: old_path,
                _lock: lock,
            }
        }

        fn executable(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.root.join("bin").join(name);
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        }
    }

    impl Drop for TestEnvironment {
        fn drop(&mut self) {
            match self.previous_path.take() {
                Some(path) => unsafe { std::env::set_var("PATH", path) },
                None => unsafe { std::env::remove_var("PATH") },
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn rule(id: &str, action: RuleAction) -> FirewallRule {
        FirewallRule {
            id: id.into(),
            enabled: true,
            order: 1,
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
            interface: None,
            interface_negated: false,
            input_interface: None,
            input_interface_negated: false,
            output_interface: None,
            output_interface_negated: false,
            reject_with: None,
            action,
            comment: String::new(),
            match_expressions: Vec::new(),
            nft_action: None,
            nft_action_args: None,
        }
    }

    #[test]
    fn owner_and_model_are_checked() {
        let policy = PolicyDocument::new(vec![rule("web", RuleAction::Allow)]).unwrap();
        let text = firewall_protocol::nft_batch(&policy, false).unwrap();
        let kernel = text.replace("policy accept;", "; policy accept;");
        assert!(is_owned_table(&kernel), "{}", text);
        assert!(verify_table(&kernel, &policy).is_ok());
        assert!(verify_table(&kernel.replace("snb-web-socat-v1", "other"), &policy).is_err());
    }

    #[test]
    fn warnings_flag_management_and_overlap() {
        let mut first = rule("drop-all-web", RuleAction::Drop);
        first.source = "0.0.0.0/0".into();
        first.hook = RuleHook::Forward;
        let mut second = rule("allow-one", RuleAction::Allow);
        second.order = 2;
        second.source = "10.19.2.0/24".into();
        second.hook = RuleHook::Forward;
        let policy = PolicyDocument::new(vec![first, second]).unwrap();
        let notes = warnings(&policy);
        assert!(notes.iter().any(|note| note.contains("443")));
        assert!(notes.iter().any(|note| note.contains("затенено")));
        assert_eq!(
            notes
                .iter()
                .filter(|note| note.contains("затенено"))
                .count(),
            1
        );
    }

    #[test]
    fn warning_output_is_bounded_for_large_policies() {
        let mut rules = Vec::new();
        for index in 1..=1000 {
            let mut item = rule(&format!("rule-{index}"), RuleAction::Allow);
            item.order = index;
            item.source = "0.0.0.0/0".into();
            item.destination = "0.0.0.0/0".into();
            item.interface = None;
            item.comment = String::new();
            rules.push(item);
        }
        let notes = warnings(&PolicyDocument::new(rules).unwrap());
        assert_eq!(
            notes
                .iter()
                .filter(|note| note.contains("может быть затенено"))
                .count(),
            100
        );
        assert_eq!(
            notes
                .iter()
                .filter(|note| note.contains("порт 22 или 443"))
                .count(),
            100
        );
    }

    #[test]
    fn normalization_removes_counters() {
        let one = "ip saddr 1 counter packets 1 bytes 2 accept";
        let two = "ip saddr 1 counter packets 99 bytes 100 accept";
        assert_eq!(normalize_nft(one), normalize_nft(two));
    }

    #[test]
    fn supported_nft_version_is_explicit() {
        assert!(compatible_nft("nftables v1.0.6 (Lester Gooch #5)"));
        assert!(!compatible_nft("nft недоступен"));
    }

    #[tokio::test]
    async fn ipv6_forward_is_rejected_when_host_forwarding_is_disabled() {
        let mut item = rule("v6-forward", RuleAction::Allow);
        item.hook = RuleHook::Forward;
        item.family = RuleFamily::Ipv6;
        item.source = "2001:db8::/32".into();
        item.destination = "2001:db8::8/128".into();
        let policy = PolicyDocument::new(vec![item]).unwrap();
        let error = validate_draft(&policy, true, false).await.unwrap_err();
        assert!(error.to_string().contains("пересылка IPv6 отключена"));
    }

    #[tokio::test]
    async fn startup_restores_missing_confirmed_policy_and_status_reports_drift() {
        let env = TestEnvironment::new();
        let table = env.root.join("table.nft");
        let nft = env.executable(
            "nft",
            &format!(
                "#!/bin/sh\nSTATE='{}'\n\
if [ \"$1\" = \"--version\" ]; then echo 'nftables v1.0.6'; exit 0; fi\n\
if [ \"$1\" = \"list\" ] && [ \"$2\" = \"tables\" ]; then [ ! -f \"$STATE\" ] || echo 'table inet snb'; exit 0; fi\n\
if [ \"$1\" = \"list\" ] && [ \"$2\" = \"table\" ]; then [ -f \"$STATE\" ] || exit 1; cat \"$STATE\"; exit 0; fi\n\
if [ \"$1\" = \"-c\" ]; then cat >/dev/null; exit 0; fi\n\
if [ \"$1\" = \"-f\" ]; then cat > \"$STATE\"; exit 0; fi\n\
exit 2\n",
                table.display()
            ),
        );
        env.executable("systemctl", "#!/bin/sh\nexit 0\n");
        let manager = FirewallManager::new(FirewallConfig {
            state_dir: env.root.join("state"),
            nft: nft.clone(),
            nft_source: NftSourceConfig {
                path: env.root.join("source.nft"),
                state_dir: env.root.join("source-state"),
                apply_unit: "test-snb-nft.service".into(),
                timer_unit: "test-nft-source.timer".into(),
                external_timer_unit: "test-old-nft.timer".into(),
                external_service_unit: "test-old-nft.service".into(),
                confirmed_file: env.root.join("confirmed.nft"),
                nft,
                confirm_seconds: 300,
            },
            timer_unit: "socat-firewall-rollback.timer".into(),
            confirm_seconds: 30,
            priority: 20,
            forward_enabled: true,
            forward_ipv6_enabled: false,
        })
        .unwrap();
        let policy = PolicyDocument::new(Vec::new()).unwrap();
        let state = StateFile {
            schema_version: 1,
            confirmed: Some(policy.clone()),
            confirmed_operation: Some("confirmed-op".into()),
            observed_hash: Some("old-kernel-hash".into()),
            last_operation: None,
            emergency: None,
        };
        manager.atomic_json("state.json", &state).unwrap();

        let drift = manager.status_public().await;
        assert!(!drift.writable);
        assert!(
            drift
                .emergency
                .unwrap()
                .contains("table inet snb отсутствует")
        );

        let message = manager.recover_on_start().await.unwrap();
        assert!(message.contains("политика восстановлена"), "{message}");
        let observed = std::fs::read_to_string(&table).unwrap();
        assert!(is_owned_table(&observed));
        assert!(verify_table(&observed, &policy).is_ok());
        assert!(!observed.contains("chain forward"));
        let restored = manager.status_public().await;
        assert!(restored.writable);
        assert!(restored.emergency.is_none());
        assert_eq!(
            restored.confirmed_revision.as_deref(),
            Some(policy.revision.as_str())
        );
        assert!(restored.supported_hooks.contains(&"forward".into()));
        assert!(restored.scope.contains("FORWARD только IPv4"));
        let audit = manager.recent_audit().unwrap();
        assert!(audit.iter().any(|entry| entry.operation == "restore"));
    }

    #[tokio::test]
    async fn transactions_rollback_confirm_recover_and_refuse_unprepared_apply() {
        let env = TestEnvironment::new();
        let table = env.root.join("table.nft");
        let nft_calls = env.root.join("nft.calls");
        let timer_log = env.root.join("systemctl.log");
        let fail_timer = env.root.join("fail-timer");
        let nft = env.executable(
            "nft",
            &format!(
                "#!/bin/sh\nSTATE='{}'\nCALLS='{}'\nprintf '%s\\n' \"$*\" >> \"$CALLS\"\n\
if [ \"$1\" = \"--version\" ]; then echo 'nftables v1.0.6'; exit 0; fi\n\
if [ \"$1\" = \"list\" ] && [ \"$2\" = \"tables\" ]; then\n\
  [ ! -f \"$STATE\" ] || echo 'table inet snb'\n  exit 0\nfi\n\
if [ \"$1\" = \"list\" ] && [ \"$2\" = \"table\" ]; then\n\
  [ -f \"$STATE\" ] || exit 1\n  cat \"$STATE\"\n  exit 0\nfi\n\
if [ \"$1\" = \"delete\" ]; then rm -f \"$STATE\"; exit 0; fi\n\
if [ \"$1\" = \"-c\" ]; then cat >/dev/null; exit 0; fi\n\
if [ \"$1\" = \"-f\" ]; then\n\
  cat > \"$STATE.in\"\n\
  if [ \"$(head -n 1 \"$STATE.in\")\" = \"delete table inet snb\" ]; then\n\
    tail -n +2 \"$STATE.in\" > \"$STATE\"\n\
    rm -f \"$STATE.in\"\n\
  else mv \"$STATE.in\" \"$STATE\"; fi\n\
  exit 0\n\
fi\n\
echo \"unexpected nft invocation: $*\" >&2\nexit 2\n",
                table.display(),
                nft_calls.display()
            ),
        );
        env.executable(
            "systemctl",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
if [ \"$1\" = \"start\" ] && [ -f '{}' ]; then echo 'simulated timer failure' >&2; exit 1; fi\n\
exit 0\n",
                timer_log.display(),
                fail_timer.display()
            ),
        );
        let manager = FirewallManager::new(FirewallConfig {
            state_dir: env.root.join("state"),
            nft: nft.clone(),
            nft_source: NftSourceConfig {
                path: env.root.join("source.nft"),
                state_dir: env.root.join("source-state"),
                apply_unit: "test-snb-nft.service".into(),
                timer_unit: "test-nft-source.timer".into(),
                external_timer_unit: "test-old-nft.timer".into(),
                external_service_unit: "test-old-nft.service".into(),
                confirmed_file: env.root.join("confirmed.nft"),
                nft,
                confirm_seconds: 300,
            },
            timer_unit: "socat-firewall-rollback.timer".into(),
            confirm_seconds: 30,
            priority: 20,
            forward_enabled: false,
            forward_ipv6_enabled: false,
        })
        .unwrap();

        let first = PolicyDocument::new(vec![rule("first", RuleAction::Allow)]).unwrap();
        let preview = manager
            .handle(
                FirewallCommand::Preview {
                    draft: first.clone(),
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(preview.ok, "{}", preview.message);
        let preview = preview.status.preview.unwrap();
        let applied = manager
            .handle(
                FirewallCommand::Apply {
                    request_id: preview.request_id.clone(),
                    expected_revision: "none".into(),
                    draft_revision: preview.draft_revision.clone(),
                    draft: first.clone(),
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(applied.ok, "{}", applied.message);
        let pending = applied.status.pending.unwrap();
        assert!(table.exists());
        assert!(env.root.join("state/pending.json").exists());
        let rollback_plan = manager
            .read_json::<RollbackPlan>("rollback-plan.json")
            .unwrap()
            .unwrap();
        assert!(
            !rollback_plan.had_table,
            "initial apply must remember absence"
        );

        let rolled_back = manager
            .handle(
                FirewallCommand::Rollback {
                    operation_id: pending.id,
                    revision: pending.candidate_revision,
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(rolled_back.ok, "{}", rolled_back.message);
        assert_eq!(rolled_back.message, "политика возвращена к подтверждённой");
        assert!(
            !table.exists(),
            "first-apply rollback must remove the table; nft calls: {}",
            std::fs::read_to_string(&nft_calls).unwrap_or_default()
        );
        assert!(
            std::fs::read_to_string(&nft_calls)
                .unwrap()
                .lines()
                .any(|call| call == "delete table inet snb")
        );
        assert!(!env.root.join("state/pending.json").exists());

        let preview = manager
            .handle(
                FirewallCommand::Preview {
                    draft: first.clone(),
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(preview.ok, "{}", preview.message);
        let preview = preview.status.preview.unwrap();
        let applied = manager
            .handle(
                FirewallCommand::Apply {
                    request_id: preview.request_id,
                    expected_revision: "none".into(),
                    draft_revision: preview.draft_revision.clone(),
                    draft: first.clone(),
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(applied.ok, "{}", applied.message);
        let pending = applied.status.pending.unwrap();
        let confirmed = manager
            .handle(
                FirewallCommand::Confirm {
                    operation_id: pending.id.clone(),
                    revision: pending.candidate_revision.clone(),
                    draft_revision: pending.candidate_revision.clone(),
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(confirmed.ok, "{}", confirmed.message);
        assert_eq!(
            confirmed.status.confirmed_revision.as_deref(),
            Some(first.revision.as_str())
        );
        assert!(!env.root.join("state/pending.json").exists());

        let second = PolicyDocument::new(vec![rule("second", RuleAction::Drop)]).unwrap();
        let preview = manager
            .handle(
                FirewallCommand::Preview {
                    draft: second.clone(),
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(preview.ok, "{}", preview.message);
        let preview = preview.status.preview.unwrap();
        let applied = manager
            .handle(
                FirewallCommand::Apply {
                    request_id: preview.request_id,
                    expected_revision: first.revision.clone(),
                    draft_revision: preview.draft_revision.clone(),
                    draft: second,
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(applied.ok, "{}", applied.message);
        assert!(table.exists());
        let recovered = manager.recover_on_start().await.unwrap();
        assert!(recovered.contains("восстановлена"), "{recovered}");
        assert!(
            std::fs::read_to_string(&table)
                .unwrap()
                .contains(&first.revision)
        );
        assert!(
            !std::fs::read_to_string(&table)
                .unwrap()
                .contains("snb-rule-second")
        );
        assert_eq!(
            manager.status_public().await.confirmed_revision.as_deref(),
            Some(first.revision.as_str())
        );

        let third = PolicyDocument::new(vec![rule("third", RuleAction::Drop)]).unwrap();
        let preview = manager
            .handle(
                FirewallCommand::Preview {
                    draft: third.clone(),
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(preview.ok, "{}", preview.message);
        let preview = preview.status.preview.unwrap();
        let applied_batches_before = std::fs::read_to_string(&nft_calls)
            .unwrap()
            .lines()
            .filter(|call| *call == "-f -")
            .count();
        std::fs::write(&fail_timer, "fail").unwrap();
        let refused = manager
            .handle(
                FirewallCommand::Apply {
                    request_id: preview.request_id,
                    expected_revision: first.revision.clone(),
                    draft_revision: preview.draft_revision,
                    draft: third,
                },
                "admin",
                PeerIdentity::Panel,
            )
            .await;
        assert!(!refused.ok);
        assert!(refused.message.contains("откат не подготовлен"));
        let live = std::fs::read_to_string(&table).unwrap();
        assert!(live.contains(&first.revision));
        assert!(live.contains("snb-rule-first"));
        assert!(!live.contains("snb-rule-third"));
        assert!(!env.root.join("state/pending.json").exists());
        assert_eq!(
            std::fs::read_to_string(&nft_calls)
                .unwrap()
                .lines()
                .filter(|call| *call == "-f -")
                .count(),
            applied_batches_before,
            "nft must not change when the rollback timer cannot be prepared"
        );
        assert_eq!(
            refused
                .status
                .last_operation
                .as_ref()
                .map(|record| record.result.as_str()),
            Some("сбой")
        );
        let timer_calls = std::fs::read_to_string(timer_log).unwrap();
        assert!(timer_calls.contains("start socat-firewall-rollback.timer"));
        assert!(timer_calls.contains("stop socat-firewall-rollback.timer"));
    }
}
