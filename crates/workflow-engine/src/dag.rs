use std::collections::{HashMap, HashSet, VecDeque};

use regex::Regex;
use serde_json::Value;
use wpmmcc_protocol::{
    WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowDefinition, WorkflowEdge, WorkflowNode,
    WorkflowNodeKind,
};

use crate::error::WorkflowEngineError;

/// Validate schema version, DAG acyclicity & node/edge integrity and return node IDs in topological order.
pub fn validate_workflow_dag(def: &WorkflowDefinition) -> Result<Vec<String>, WorkflowEngineError> {
    if def.schema_version == 0 || def.schema_version > WORKFLOW_DEFINITION_SCHEMA_VERSION {
        return Err(WorkflowEngineError::ValidationFailed(format!(
            "unsupported workflow schema_version={} (supported: 1..={WORKFLOW_DEFINITION_SCHEMA_VERSION})",
            def.schema_version
        )));
    }
    if def.workflow_id.trim().is_empty() {
        return Err(WorkflowEngineError::ValidationFailed(
            "workflow_id must not be empty".to_string(),
        ));
    }

    let mut seen_nodes = HashSet::with_capacity(def.nodes.len());
    let mut node_order = Vec::with_capacity(def.nodes.len());
    for node in &def.nodes {
        let id = node.node_id.trim();
        if id.is_empty() {
            return Err(WorkflowEngineError::ValidationFailed(
                "node_id must not be empty".to_string(),
            ));
        }
        if !seen_nodes.insert(id.to_string()) {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "duplicate node_id '{id}'"
            )));
        }
        node_order.push(id.to_string());
    }

    let mut in_degree: HashMap<String, usize> =
        node_order.iter().map(|id| (id.clone(), 0)).collect();
    let mut adjacency: HashMap<String, Vec<String>> =
        node_order.iter().map(|id| (id.clone(), Vec::new())).collect();

    for edge in &def.edges {
        let src = edge.source.trim();
        let dst = edge.target.trim();
        if !seen_nodes.contains(src) {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "edge '{}' references unknown source node '{src}'",
                edge.edge_id
            )));
        }
        if !seen_nodes.contains(dst) {
            return Err(WorkflowEngineError::ValidationFailed(format!(
                "edge '{}' references unknown target node '{dst}'",
                edge.edge_id
            )));
        }
        if src == dst {
            return Err(WorkflowEngineError::TopologyCycleDetected(format!(
                "self-loop edge on node '{src}'"
            )));
        }
        adjacency.entry(src.to_string()).or_default().push(dst.to_string());
        if let Some(deg) = in_degree.get_mut(dst) {
            *deg += 1;
        }
    }

    let mut queue = VecDeque::new();
    for id in &node_order {
        if in_degree.get(id).copied().unwrap_or(0) == 0 {
            queue.push_back(id.clone());
        }
    }

    let mut sorted = Vec::with_capacity(node_order.len());
    while let Some(current) = queue.pop_front() {
        sorted.push(current.clone());
        if let Some(neighbors) = adjacency.get(&current) {
            for next in neighbors {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
    }

    if sorted.len() != node_order.len() {
        return Err(WorkflowEngineError::TopologyCycleDetected(format!(
            "workflow '{}' contains a cycle across {} nodes",
            def.workflow_id,
            node_order.len() - sorted.len()
        )));
    }

    Ok(sorted)
}

/// Validate host placement rules before executing a workflow.
/// Remote hosts fail closed with `EnvUnavailable` (`WORKFLOW_NODE_HOST_INCOMPATIBLE`)
/// when the workflow contains local-only nodes (`app_shortcut`, local `agent`, or local `agent_decision`).
pub fn validate_host_placement(def: &WorkflowDefinition) -> Result<(), WorkflowEngineError> {
    let host = def.target_execution_host.trim();
    if host.is_empty() || host == "local" {
        return Ok(());
    }
    for node in &def.nodes {
        if is_local_only_node(node) {
            return Err(WorkflowEngineError::HostIncompatible(format!(
                "node '{}' ({:?}) requires local execution host and cannot run on '{}'",
                node.node_id, node.kind, host
            )));
        }
    }
    Ok(())
}

pub fn is_local_only_node(node: &WorkflowNode) -> bool {
    let remote_capable = node
        .config
        .get("remote_capable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match node.kind {
        WorkflowNodeKind::AppShortcut => true,
        WorkflowNodeKind::Agent | WorkflowNodeKind::AgentDecision => !remote_capable,
        _ => false,
    }
}

pub fn compatible_hosts_for_workflow(def: &WorkflowDefinition) -> Vec<String> {
    if def.nodes.iter().any(is_local_only_node) {
        vec!["local".to_string()]
    } else {
        vec!["local".to_string(), "remote".to_string()]
    }
}

/// Resolve dotted path inside a JSON value (e.g. `a.b.0.c`).
pub fn lookup_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Some(root);
    }
    let mut cur = root;
    for part in trimmed.split('.') {
        if part.is_empty() {
            continue;
        }
        if let Ok(idx) = part.parse::<usize>()
            && let Some(arr) = cur.as_array()
        {
            cur = arr.get(idx)?;
            continue;
        }
        cur = cur.get(part)?;
    }
    Some(cur)
}

fn resolve_placeholder(
    expr: &str,
    inputs: &Value,
    node_outputs: &HashMap<String, Value>,
) -> Option<Value> {
    let key = expr.trim();
    if key == "inputs" {
        return Some(inputs.clone());
    }
    if let Some(subpath) = key.strip_prefix("inputs.") {
        return lookup_json_path(inputs, subpath).cloned();
    }
    if let Some(rest) = key.strip_prefix("nodes.") {
        let mut parts = rest.splitn(2, '.');
        let node_id = parts.next()?.trim();
        let tail = parts.next().unwrap_or("");
        let out = node_outputs.get(node_id)?;
        if tail == "output" || tail.is_empty() {
            return Some(out.clone());
        }
        if let Some(field_path) = tail.strip_prefix("output.") {
            return lookup_json_path(out, field_path).cloned();
        }
        return lookup_json_path(out, tail).cloned();
    }
    None
}

fn value_to_template_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Interpolate `{{nodes.<id>.output.<field>}}` and `{{inputs.<field>}}` templates
/// across strings, arrays, and objects.
pub fn interpolate_value(
    value: &Value,
    inputs: &Value,
    node_outputs: &HashMap<String, Value>,
) -> Value {
    match value {
        Value::String(s) => interpolate_string_or_value(s, inputs, node_outputs),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| interpolate_value(item, inputs, node_outputs))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), interpolate_value(v, inputs, node_outputs)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn interpolate_string_or_value(
    s: &str,
    inputs: &Value,
    node_outputs: &HashMap<String, Value>,
) -> Value {
    let trimmed = s.trim();
    if trimmed.starts_with("{{") && trimmed.ends_with("}}") {
        let inner = &trimmed[2..trimmed.len() - 2];
        if !inner.contains("{{") && !inner.contains("}}") {
            return resolve_placeholder(inner, inputs, node_outputs).unwrap_or(Value::Null);
        }
    }
    Value::String(interpolate_string(s, inputs, node_outputs))
}

pub fn interpolate_string(
    s: &str,
    inputs: &Value,
    node_outputs: &HashMap<String, Value>,
) -> String {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\{\{\s*([^{}]+?)\s*\}\}").expect("valid regex"));
    re.replace_all(s, |caps: &regex::Captures<'_>| {
        let expr = &caps[1];
        resolve_placeholder(expr, inputs, node_outputs)
            .map(|v| value_to_template_string(&v))
            .unwrap_or_default()
    })
    .into_owned()
}

/// Evaluate a boolean condition expression after placeholder interpolation.
pub fn evaluate_condition(
    expr: &str,
    inputs: &Value,
    node_outputs: &HashMap<String, Value>,
) -> bool {
    let raw = expr.trim();
    if raw.is_empty() {
        return false;
    }

    if let Some((lhs, rhs)) = split_logical(raw, "||") {
        return evaluate_condition(lhs, inputs, node_outputs)
            || evaluate_condition(rhs, inputs, node_outputs);
    }
    if let Some((lhs, rhs)) = split_logical(raw, "&&") {
        return evaluate_condition(lhs, inputs, node_outputs)
            && evaluate_condition(rhs, inputs, node_outputs);
    }
    if let Some(inner) = raw.strip_prefix('!') {
        return !evaluate_condition(inner, inputs, node_outputs);
    }

    for op in ["==", "!=", ">=", "<=", ">", "<", " contains "] {
        if let Some((lhs_raw, rhs_raw)) = raw.split_once(op) {
            let lhs = eval_operand(lhs_raw, inputs, node_outputs);
            let rhs = eval_operand(rhs_raw, inputs, node_outputs);
            return match op {
                "==" => values_equal(&lhs, &rhs),
                "!=" => !values_equal(&lhs, &rhs),
                ">" => compare_numbers(&lhs, &rhs).is_some_and(|ord| ord.is_gt()),
                ">=" => compare_numbers(&lhs, &rhs).is_some_and(|ord| !ord.is_lt()),
                "<" => compare_numbers(&lhs, &rhs).is_some_and(|ord| ord.is_lt()),
                "<=" => compare_numbers(&lhs, &rhs).is_some_and(|ord| !ord.is_gt()),
                " contains " => value_to_template_string(&lhs)
                    .contains(&value_to_template_string(&rhs)),
                _ => false,
            };
        }
    }

    let val = eval_operand(raw, inputs, node_outputs);
    is_truthy(&val)
}

fn split_logical<'a>(input: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = input.as_bytes();
    let op_bytes = op.as_bytes();
    let mut i = 0;
    while i + op_bytes.len() <= bytes.len() {
        let ch = bytes[i] as char;
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double && &bytes[i..i + op_bytes.len()] == op_bytes {
            return Some((&input[..i], &input[i + op_bytes.len()..]));
        }
        i += 1;
    }
    None
}

fn eval_operand(raw: &str, inputs: &Value, node_outputs: &HashMap<String, Value>) -> Value {
    let trimmed = raw.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        return Value::String(interpolate_string(inner, inputs, node_outputs));
    }
    if trimmed.starts_with("{{") && trimmed.ends_with("}}") {
        let inner = &trimmed[2..trimmed.len() - 2];
        return resolve_placeholder(inner, inputs, node_outputs).unwrap_or(Value::Null);
    }
    if let Some(resolved) = resolve_placeholder(trimmed, inputs, node_outputs) {
        return resolved;
    }
    match trimmed {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        "null" => Value::Null,
        _ => {
            if let Ok(n) = trimmed.parse::<i64>() {
                Value::Number(n.into())
            } else if let Ok(f) = trimmed.parse::<f64>()
                && let Some(num) = serde_json::Number::from_f64(f)
            {
                Value::Number(num)
            } else {
                Value::String(interpolate_string(trimmed, inputs, node_outputs))
            }
        }
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    if let (Some(na), Some(nb)) = (as_f64_loose(a), as_f64_loose(b)) {
        return (na - nb).abs() < f64::EPSILON;
    }
    value_to_template_string(a) == value_to_template_string(b)
}

fn compare_numbers(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    let fa = as_f64_loose(a)?;
    let fb = as_f64_loose(b)?;
    fa.partial_cmp(&fb)
}

fn as_f64_loose(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => {
            let t = s.trim();
            !t.is_empty() && t != "false" && t != "0"
        }
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn extract_route_key(source_output: &Value) -> Option<String> {
    source_output
        .get("route_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            source_output
                .get("matched")
                .and_then(Value::as_bool)
                .map(|b| if b { "true" } else { "false" }.to_string())
        })
}

/// Determine whether an outgoing edge from `source_output` should activate its target node.
/// - Empty / absent `source_handle` matches unconditionally (subject to `condition_expr`).
/// - `source_handle == "default"` matches whenever the upstream node has no `route_key`
///   (e.g. non-branching React Flow canvas nodes) or explicitly outputs `route_key == "default"`.
pub fn is_edge_active(
    edge: &WorkflowEdge,
    source_output: &Value,
    inputs: &Value,
    node_outputs: &HashMap<String, Value>,
) -> bool {
    if let Some(handle) = edge
        .source_handle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let route_key = extract_route_key(source_output);
        if handle.eq_ignore_ascii_case("default") {
            match route_key.as_deref() {
                None | Some("default") => {}
                Some(_) => return false,
            }
        } else {
            match route_key.as_deref() {
                Some(rk) if rk == handle => {}
                _ => return false,
            }
        }
    }

    if let Some(cond_expr) = edge
        .condition_expr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return evaluate_condition(cond_expr, inputs, node_outputs);
    }

    true
}

/// Sibling-aware variant used by DAG execution: allows a `source_handle == "default"` edge on a
/// branching node (`Condition` / `AgentDecision` / `ByoModelDecision`) to act as a fallback branch
/// when NO sibling outgoing edge from the same source matched the emitted `route_key`.
pub fn is_edge_active_with_siblings(
    edge: &WorkflowEdge,
    sibling_edges_from_source: &[&WorkflowEdge],
    source_output: &Value,
    inputs: &Value,
    node_outputs: &HashMap<String, Value>,
) -> bool {
    if is_edge_active(edge, source_output, inputs, node_outputs) {
        return true;
    }
    let is_default_handle = edge
        .source_handle
        .as_deref()
        .map(str::trim)
        .is_some_and(|h| h.eq_ignore_ascii_case("default"));
    if !is_default_handle {
        return false;
    }
    let any_specific_sibling_matched = sibling_edges_from_source.iter().any(|sib| {
        if sib.edge_id == edge.edge_id {
            return false;
        }
        let sib_is_default = sib
            .source_handle
            .as_deref()
            .map(str::trim)
            .is_some_and(|h| h.is_empty() || h.eq_ignore_ascii_case("default"));
        !sib_is_default && is_edge_active(sib, source_output, inputs, node_outputs)
    });
    if any_specific_sibling_matched {
        return false;
    }
    if let Some(cond_expr) = edge
        .condition_expr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return evaluate_condition(cond_expr, inputs, node_outputs);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn edge_activation_handles_react_flow_default_and_condition_false_branches() {
        let outputs = HashMap::new();
        let inputs = json!({});

        // 1) Non-branching node with React Flow source_handle: "default" activates downstream
        let default_edge = WorkflowEdge {
            edge_id: "e_def".into(),
            source: "trigger".into(),
            target: "next".into(),
            source_handle: Some("default".into()),
            condition_expr: None,
        };
        assert!(is_edge_active(
            &default_edge,
            &json!({ "triggered": true }),
            &inputs,
            &outputs
        ));

        // 2) Condition node false branch: source_handle "false" activates, "true" skips
        let true_edge = WorkflowEdge {
            edge_id: "e_t".into(),
            source: "cond".into(),
            target: "t_node".into(),
            source_handle: Some("true".into()),
            condition_expr: None,
        };
        let false_edge = WorkflowEdge {
            edge_id: "e_f".into(),
            source: "cond".into(),
            target: "f_node".into(),
            source_handle: Some("false".into()),
            condition_expr: None,
        };
        let cond_false_out = json!({ "matched": false, "route_key": "false" });
        assert!(!is_edge_active(&true_edge, &cond_false_out, &inputs, &outputs));
        assert!(is_edge_active(&false_edge, &cond_false_out, &inputs, &outputs));

        // 3) Branching fallback "default" edge activates only when no sibling edge matched route_key
        let fallback_edge = WorkflowEdge {
            edge_id: "e_fb".into(),
            source: "cond".into(),
            target: "fb_node".into(),
            source_handle: Some("default".into()),
            condition_expr: None,
        };
        assert!(!is_edge_active_with_siblings(
            &fallback_edge,
            &[&true_edge, &false_edge, &fallback_edge],
            &cond_false_out,
            &inputs,
            &outputs,
        ));
        assert!(is_edge_active_with_siblings(
            &fallback_edge,
            &[&true_edge, &fallback_edge],
            &cond_false_out,
            &inputs,
            &outputs,
        ));
    }
}
