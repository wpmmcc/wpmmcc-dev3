use chrono::Utc;
use serde_json::Value;
use wpmmcc_env_providers::redact_secrets;
use wpmmcc_protocol::{
    BoardCard, BoardColumn, DecisionCard, IssueRecord, IssueStatus, TemplatePackContent,
};

use crate::{PmError, validate_safe_id};

pub(crate) fn excludes(content: TemplatePackContent, path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let top = lower.split('/').next().unwrap_or_default();
    let file = lower.rsplit('/').next().unwrap_or_default();
    let task_dir = matches!(top, "board" | "issues" | "decisions");
    let docs_config = matches!(
        top,
        "docs" | "specs" | "knowledge" | "changes" | "standards" | ".agents" | "deploy"
    ) || matches!(
        lower.as_str(),
        "agents.md" | "workspace.toml" | "run.json" | "wizard.schema.json"
            | "readme" | "readme.md" | "readme.rst" | "changelog.md" | "contributing.md"
    ) || (file.starts_with(".env.") && (file.ends_with(".example") || file.ends_with(".sample")));
    lower == "wpmmcc.json"
        || (!content.include_docs_config && docs_config)
        || (task_dir && (!content.include_task_data || task_record(path).is_none()))
        || lower.split('/').any(|segment| {
            matches!(segment, ".ssh" | ".aws" | ".kube" | ".docker" | ".gnupg" | ".wpmmcc-dev")
        })
        || matches!(file, ".netrc" | ".npmrc" | ".pypirc" | "id_ed25519" | "id_rsa")
        || [".pem", ".key", ".p12", ".pfx", ".db", ".sqlite", ".sqlite3", ".tplpkg", "-wal", "-shm"]
            .iter()
            .any(|suffix| file.ends_with(suffix))
}

#[derive(Clone, Copy)]
pub(crate) enum TaskRecord<'a> {
    Board(&'a str),
    Issue(&'a str),
    Decision(&'a str),
}

pub(crate) fn task_record(path: &str) -> Option<TaskRecord<'_>> {
    let (dir, file) = path.split_once('/')?;
    let id = file.strip_suffix(".json")?;
    if id.contains('/') {
        return None;
    }
    match dir {
        "board" if id.starts_with("TASK-") || id.starts_with("SYNC-") => Some(TaskRecord::Board(id)),
        "issues" if id.starts_with("ISS-") => Some(TaskRecord::Issue(id)),
        "decisions" if id.starts_with("DEC-") => Some(TaskRecord::Decision(id)),
        _ => None,
    }
}

pub(crate) fn reusable_task(record: TaskRecord<'_>, bytes: &[u8]) -> Result<Vec<u8>, PmError> {
    let id = match record {
        TaskRecord::Board(id) | TaskRecord::Issue(id) | TaskRecord::Decision(id) => id,
    };
    let invalid = || PmError::InvalidParam(format!("模板任务文件 `{id}.json` 格式或 ID 无效"));
    if !validate_safe_id(id, "task_id").is_ok_and(|validated| validated == id) {
        return Err(invalid());
    }
    let now = Utc::now().to_rfc3339();
    let value = match record {
        TaskRecord::Board(_) => {
            let mut card: BoardCard = serde_json::from_slice(bytes).map_err(|_| invalid())?;
            if card.card_id != id {
                return Err(invalid());
            }
            card.column = BoardColumn::Todo;
            card.updated_by = "template".to_string();
            card.created_at = Some(now.clone());
            card.updated_at = now;
            card.claimed_by = None;
            card.owner_session_id = None;
            card.lease_expires_at = None;
            card.baseline_commit = None;
            card.revision = 0;
            card.changed_files.clear();
            card.attributed_files.clear();
            card.heuristic_mtime_files.clear();
            card.unattributed_dirty_files.clear();
            card.unattributed_dirty_count = 0;
            for step in &mut card.checklist {
                step.passed = false;
            }
            serde_json::to_value(card)?
        }
        TaskRecord::Issue(_) => {
            let mut issue: IssueRecord = serde_json::from_slice(bytes).map_err(|_| invalid())?;
            if issue.issue_id != id {
                return Err(invalid());
            }
            issue.status = IssueStatus::Open;
            issue.claimed_by = None;
            issue.claimed_at = None;
            issue.claimed_session_id = None;
            issue.fix_summary_plain = None;
            issue.fix_baseline_commit = None;
            issue.target_id = None;
            issue.target_inputs.clear();
            issue.page_url = None;
            issue.source_card_id = None;
            issue.source_step = None;
            issue.created_at = now.clone();
            issue.updated_at = now;
            serde_json::to_value(issue)?
        }
        TaskRecord::Decision(_) => {
            let mut decision: DecisionCard = serde_json::from_slice(bytes).map_err(|_| invalid())?;
            if decision.decision_id != id {
                return Err(invalid());
            }
            decision.status = "pending".to_string();
            decision.chosen_option_id = None;
            decision.created_at = now;
            serde_json::to_value(decision)?
        }
    };
    if contains_secret(&value) {
        return Err(PmError::SecretDetected(format!(
            "模板任务文件 `{id}.json` 含疑似明文密钥"
        )));
    }
    Ok(serde_json::to_vec_pretty(&value)?)
}

fn contains_secret(value: &Value) -> bool {
    match value {
        Value::String(value) => redact_secrets(value) != *value,
        Value::Array(items) => items.iter().any(contains_secret),
        Value::Object(fields) => fields.values().any(contains_secret),
        _ => false,
    }
}
