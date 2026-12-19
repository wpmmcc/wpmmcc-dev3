use std::collections::{HashMap, HashSet};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde_json::{Value, json};
use tokio::sync::watch;
use uuid::Uuid;
use wpmmcc_protocol::{
    WorkflowDefinition, WorkflowEdge, WorkflowNode, WorkflowNodeKind, WorkflowNodeRunLog,
    WorkflowRunRecord,
};

use crate::dag::{
    evaluate_condition, interpolate_value, is_edge_active_with_siblings, validate_host_placement,
    validate_workflow_dag,
};
use crate::error::WorkflowEngineError;
use crate::http_nodes::{ByoModelRuntimeSpec, redact_workflow_secrets};
use crate::ssrf::validate_workflow_urls;

pub struct NodeExecutionContext<'a> {
    pub run_id: &'a str,
    pub workflow: &'a WorkflowDefinition,
    pub inputs: &'a Value,
    pub node_outputs: &'a HashMap<String, Value>,
    pub byo_models: &'a [ByoModelRuntimeSpec],
}

#[async_trait]
pub trait WorkflowNodeExecutor: Send + Sync {
    async fn execute_node(
        &self,
        node: &WorkflowNode,
        interpolated_config: &Value,
        ctx: &NodeExecutionContext<'_>,
    ) -> Result<Value, WorkflowEngineError>;
}

/// Execute built-in stateless nodes (`TriggerManual`, `TriggerCron`, `TriggerWebhook` pass-through,
/// `Condition`, `N8n`, `NodeRed`, `ByoModelDecision`) that do not depend on local Owner state.
pub async fn execute_builtin_node(
    node: &WorkflowNode,
    interpolated_config: &Value,
    ctx: &NodeExecutionContext<'_>,
) -> Result<Option<Value>, WorkflowEngineError> {
    let timeout_secs = u64::from(node.timeout_secs.unwrap_or(60).clamp(1, 3600));
    match node.kind {
        WorkflowNodeKind::TriggerManual
        | WorkflowNodeKind::TriggerCron
        | WorkflowNodeKind::TriggerWebhook => Ok(Some(json!({
            "triggered": true,
            "inputs": ctx.inputs,
        }))),
        WorkflowNodeKind::Condition => {
            let expr = interpolated_config
                .get("expression")
                .and_then(Value::as_str)
                .unwrap_or("true");
            let true_route = interpolated_config
                .get("true_route")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("true");
            let false_route = interpolated_config
                .get("false_route")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("false");
            let matched = evaluate_condition(expr, ctx.inputs, ctx.node_outputs);
            let route_key = if matched { true_route } else { false_route };
            Ok(Some(json!({
                "matched": matched,
                "route_key": route_key,
            })))
        }
        WorkflowNodeKind::N8n => {
            let raw_url = interpolated_config
                .get("webhook_url")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "n8n node '{}' missing config.webhook_url",
                        node.node_id
                    ))
                })?;
            let method = interpolated_config.get("method").and_then(Value::as_str);
            let headers = interpolated_config.get("headers").and_then(Value::as_object);
            let payload = interpolated_config.get("payload").or(Some(ctx.inputs));
            let res = crate::http_nodes::execute_http_webhook_node(
                raw_url,
                method,
                headers,
                payload,
                None,
                timeout_secs,
            )
            .await?;
            Ok(Some(res))
        }
        WorkflowNodeKind::NodeRed => {
            let raw_url = interpolated_config
                .get("endpoint_url")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "node_red node '{}' missing config.endpoint_url",
                        node.node_id
                    ))
                })?;
            let method = interpolated_config.get("method").and_then(Value::as_str);
            let headers = interpolated_config.get("headers").and_then(Value::as_object);
            let payload = interpolated_config.get("payload").or(Some(ctx.inputs));
            let res = crate::http_nodes::execute_http_webhook_node(
                raw_url,
                method,
                headers,
                payload,
                None,
                timeout_secs,
            )
            .await?;
            Ok(Some(res))
        }
        WorkflowNodeKind::ByoModelDecision => {
            let cfg_id = interpolated_config
                .get("byo_model_config_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "byo_model_decision node '{}' missing config.byo_model_config_id",
                        node.node_id
                    ))
                })?;
            let spec = ctx
                .byo_models
                .iter()
                .find(|m| m.config_id == cfg_id)
                .ok_or_else(|| {
                    WorkflowEngineError::ValidationFailed(format!(
                        "BYO model config '{}' not found (user must configure endpoint and api_key)",
                        cfg_id
                    ))
                })?;
            let system_prompt = interpolated_config
                .get("system_prompt")
                .and_then(Value::as_str);
            let prompt = interpolated_config
                .get("prompt")
                .and_then(Value::as_str)
                .unwrap_or("");
            let output_schema = interpolated_config
                .get("output_schema")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let route_keys: Option<Vec<String>> = interpolated_config
                .get("route_keys")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                });
            let temperature = interpolated_config
                .get("temperature")
                .and_then(Value::as_f64);
            let max_tokens = interpolated_config
                .get("max_tokens")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());

            let out = crate::http_nodes::execute_byo_model_decision(
                spec,
                system_prompt,
                prompt,
                &output_schema,
                route_keys.as_deref(),
                temperature,
                max_tokens,
                timeout_secs,
            )
            .await?;
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

pub async fn execute_workflow(
    def: &WorkflowDefinition,
    run_id_opt: Option<String>,
    inputs: Value,
    trigger_kind: &str,
    executor: &dyn WorkflowNodeExecutor,
    byo_models: &[ByoModelRuntimeSpec],
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<WorkflowRunRecord, WorkflowEngineError> {
    let order = validate_workflow_dag(def)?;
    validate_workflow_urls(def)?;
    validate_host_placement(def)?;

    let run_id = run_id_opt
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("wfrun_{}", Uuid::new_v4().simple()));
    let started_at = Utc::now().to_rfc3339();

    let node_map: HashMap<&str, &WorkflowNode> = def
        .nodes
        .iter()
        .map(|n| (n.node_id.as_str(), n))
        .collect();
    let mut incoming_edges: HashMap<&str, Vec<&WorkflowEdge>> = HashMap::new();
    let mut outgoing_edges: HashMap<&str, Vec<&WorkflowEdge>> = HashMap::new();
    for edge in &def.edges {
        incoming_edges
            .entry(edge.target.as_str())
            .or_default()
            .push(edge);
        outgoing_edges
            .entry(edge.source.as_str())
            .or_default()
            .push(edge);
    }

    let extra_secrets: Vec<&str> = byo_models.iter().map(|m| m.api_key.as_str()).collect();
    let mut node_outputs: HashMap<String, Value> = HashMap::new();
    let mut succeeded_nodes: HashSet<String> = HashSet::new();
    let mut node_logs: Vec<WorkflowNodeRunLog> = Vec::with_capacity(order.len());
    let mut final_output: Option<Value> = None;
    let mut run_status = "succeeded".to_string();
    let mut run_error_code: Option<String> = None;
    let mut run_error_message: Option<String> = None;

    for node_id in order {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            run_status = "cancelled".to_string();
            run_error_code = Some("InternalError".to_string());
            run_error_message = Some("workflow run cancelled before completing".to_string());
            break;
        }

        let Some(node) = node_map.get(node_id.as_str()).copied() else {
            continue;
        };

        // Determine if all incoming edges are inactive (branch skipped).
        if let Some(in_edges) = incoming_edges.get(node_id.as_str())
            && !in_edges.is_empty()
        {
            let any_active = in_edges.iter().any(|edge| {
                if !succeeded_nodes.contains(edge.source.as_str()) {
                    return false;
                }
                let src_out = node_outputs
                    .get(edge.source.as_str())
                    .unwrap_or(&Value::Null);
                let siblings = outgoing_edges
                    .get(edge.source.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                is_edge_active_with_siblings(edge, siblings, src_out, &inputs, &node_outputs)
            });
            if !any_active {
                let ts = Utc::now().to_rfc3339();
                node_logs.push(WorkflowNodeRunLog {
                    node_id: node.node_id.clone(),
                    kind: node.kind,
                    status: "skipped".to_string(),
                    latency_ms: 0,
                    output: Value::Null,
                    redacted_log: String::new(),
                    error_code: None,
                    error_message: None,
                    started_at: ts.clone(),
                    finished_at: Some(ts),
                });
                continue;
            }
        }

        let node_instant = std::time::Instant::now();
        let node_started = Utc::now().to_rfc3339();
        let interpolated_config = interpolate_value(&node.config, &inputs, &node_outputs);
        let timeout_secs = u64::from(node.timeout_secs.unwrap_or(60).clamp(1, 3600));
        let max_attempts = node.retry_count.min(5) + 1;

        let mut last_err: Option<WorkflowEngineError> = None;
        let mut node_res: Option<Value> = None;

        for attempt in 1..=max_attempts {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                last_err = Some(WorkflowEngineError::Cancelled(
                    "workflow run cancelled during execution".to_string(),
                ));
                break;
            }

            let ctx = NodeExecutionContext {
                run_id: &run_id,
                workflow: def,
                inputs: &inputs,
                node_outputs: &node_outputs,
                byo_models,
            };

            let fut = executor.execute_node(node, &interpolated_config, &ctx);
            match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
                Ok(Ok(val)) => {
                    node_res = Some(val);
                    last_err = None;
                    break;
                }
                Ok(Err(err)) => {
                    let retryable = err.is_retryable();
                    last_err = Some(err);
                    if !retryable || attempt >= max_attempts {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt))).await;
                }
                Err(_) => {
                    last_err = Some(WorkflowEngineError::NodeExecutionFailed {
                        code: wpmmcc_protocol::ErrorCode::InternalError,
                        message: format!(
                            "node '{}' timed out after {}s",
                            node.node_id, timeout_secs
                        ),
                    });
                    if attempt >= max_attempts {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt))).await;
                }
            }
        }

        let latency_ms = u64::try_from(node_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        let node_finished = Utc::now().to_rfc3339();
        match node_res {
            Some(output_val) => {
                let redacted_val = redact_json_value(&output_val, &extra_secrets);
                let redacted_log = redact_workflow_secrets(&redacted_val.to_string(), &extra_secrets);
                succeeded_nodes.insert(node.node_id.clone());
                node_outputs.insert(node.node_id.clone(), redacted_val.clone());
                final_output = Some(redacted_val.clone());
                node_logs.push(WorkflowNodeRunLog {
                    node_id: node.node_id.clone(),
                    kind: node.kind,
                    status: "succeeded".to_string(),
                    latency_ms,
                    output: redacted_val,
                    redacted_log,
                    error_code: None,
                    error_message: None,
                    started_at: node_started,
                    finished_at: Some(node_finished),
                });
            }
            None => {
                let err = last_err.unwrap_or_else(|| WorkflowEngineError::NodeExecutionFailed {
                    code: wpmmcc_protocol::ErrorCode::InternalError,
                    message: "node failed with unknown error".to_string(),
                });
                let safe_msg = redact_workflow_secrets(&err.to_string(), &extra_secrets);
                let code_str = format!("{:?}", err.error_code());
                let is_cancel = matches!(err, WorkflowEngineError::Cancelled(_));
                node_logs.push(WorkflowNodeRunLog {
                    node_id: node.node_id.clone(),
                    kind: node.kind,
                    status: if is_cancel {
                        "cancelled".to_string()
                    } else {
                        "failed".to_string()
                    },
                    latency_ms,
                    output: Value::Null,
                    redacted_log: safe_msg.clone(),
                    error_code: Some(code_str.clone()),
                    error_message: Some(safe_msg.clone()),
                    started_at: node_started,
                    finished_at: Some(node_finished),
                });
                run_status = if is_cancel {
                    "cancelled".to_string()
                } else {
                    "failed".to_string()
                };
                run_error_code = Some(code_str);
                run_error_message = Some(safe_msg);
                break;
            }
        }
    }

    Ok(WorkflowRunRecord {
        run_id,
        workflow_id: def.workflow_id.clone(),
        workspace_id: def.workspace_id.clone(),
        trigger_kind: trigger_kind.to_string(),
        target_execution_host: def.target_execution_host.clone(),
        status: run_status,
        node_logs,
        final_output,
        error_code: run_error_code,
        error_message: run_error_message,
        started_at,
        finished_at: Some(Utc::now().to_rfc3339()),
    })
}

fn redact_json_value(val: &Value, extra_secrets: &[&str]) -> Value {
    match val {
        Value::String(s) => Value::String(redact_workflow_secrets(s, extra_secrets)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| redact_json_value(v, extra_secrets))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), redact_json_value(v, extra_secrets)))
                .collect(),
        ),
        other => other.clone(),
    }
}
