//! Lightweight pure-Rust DAG workflow execution engine (`unsafe_code = "forbid"`).

pub mod dag;
pub mod error;
pub mod executor;
pub mod http_nodes;
pub mod schema;
pub mod ssrf;

pub use dag::{
    compatible_hosts_for_workflow, evaluate_condition, interpolate_string, interpolate_value,
    is_edge_active, is_local_only_node, lookup_json_path, validate_host_placement,
    validate_workflow_dag,
};
pub use error::WorkflowEngineError;
pub use executor::{
    NodeExecutionContext, WorkflowNodeExecutor, execute_builtin_node, execute_workflow,
};
pub use http_nodes::{
    ByoModelRuntimeSpec, RuntimeDataConnectionSpec, execute_byo_model_decision,
    execute_byo_model_prompt, execute_http_webhook_node, redact_workflow_secrets,
    render_skill_instructions,
};
pub use schema::{parse_and_validate_ai_json, validate_json_against_schema};
pub use ssrf::{UrlPolicy, validate_outbound_url, validate_workflow_urls};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Redirect, Response};
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use wpmmcc_protocol::{
        ErrorCode, WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowDefinition, WorkflowEdge,
        WorkflowNode, WorkflowNodeKind, WorkflowTriggerSpec,
    };

    use super::*;

    struct BuiltinOnlyExecutor;

    #[async_trait]
    impl WorkflowNodeExecutor for BuiltinOnlyExecutor {
        async fn execute_node(
            &self,
            node: &WorkflowNode,
            interpolated_config: &Value,
            ctx: &NodeExecutionContext<'_>,
        ) -> Result<Value, WorkflowEngineError> {
            if let Some(res) = execute_builtin_node(node, interpolated_config, ctx).await? {
                return Ok(res);
            }
            Ok(json!({ "stub_handled": node.node_id, "config": interpolated_config }))
        }
    }

    fn base_def(nodes: Vec<WorkflowNode>, edges: Vec<WorkflowEdge>) -> WorkflowDefinition {
        WorkflowDefinition {
            schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
            workflow_id: "wf_test".into(),
            workspace_id: "ws_test".into(),
            name: "Test Workflow".into(),
            description: String::new(),
            nodes,
            edges,
            triggers: vec![WorkflowTriggerSpec {
                trigger_id: "trig_manual".into(),
                kind: WorkflowNodeKind::TriggerManual,
                enabled: true,
                cron_expr: None,
                webhook_path: None,
                config: json!({}),
            }],
            target_execution_host: "local".into(),
            created_at: "2026-12-19T00:00:00Z".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        }
    }

    fn mk_node(id: &str, kind: WorkflowNodeKind, config: Value) -> WorkflowNode {
        WorkflowNode {
            node_id: id.into(),
            kind,
            label: id.into(),
            position_x: 0.0,
            position_y: 0.0,
            config,
            timeout_secs: Some(15),
            retry_count: 0,
        }
    }

    fn mk_edge(id: &str, src: &str, dst: &str, handle: Option<&str>) -> WorkflowEdge {
        WorkflowEdge {
            edge_id: id.into(),
            source: src.into(),
            target: dst.into(),
            source_handle: handle.map(ToString::to_string),
            condition_expr: None,
        }
    }

    #[test]
    fn dag_rejects_cycles_with_topology_cycle_detected() {
        let def = base_def(
            vec![
                mk_node("a", WorkflowNodeKind::TriggerManual, json!({})),
                mk_node("b", WorkflowNodeKind::Condition, json!({"expression": "true"})),
            ],
            vec![
                mk_edge("e1", "a", "b", None),
                mk_edge("e2", "b", "a", None),
            ],
        );
        let err = validate_workflow_dag(&def).unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::TopologyCycleDetected);
    }

    #[test]
    fn placement_guard_rejects_local_only_nodes_on_remote_host() {
        let mut def = base_def(
            vec![mk_node("s", WorkflowNodeKind::AppShortcut, json!({"shortcut_id": "open"}))],
            vec![],
        );
        def.target_execution_host = "remote-runner-1".into();
        let err = validate_host_placement(&def).unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::EnvUnavailable);
        assert!(err.to_string().contains("WORKFLOW_NODE_HOST_INCOMPATIBLE"));
    }

    #[test]
    fn ssrf_blocks_metadata_link_local_unspecified_and_ipv4_mapped() {
        for blocked in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[fe80::1]/status",
            "http://0.0.0.0:8080/hook",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://224.0.0.1/multicast",
            "file:///etc/passwd",
            "http://example.com/public-unencrypted",
        ] {
            let err = validate_outbound_url(blocked, UrlPolicy::ExplicitLocalOrLanAllowed)
                .unwrap_err();
            assert_eq!(
                err.error_code(),
                ErrorCode::ValidationFailed,
                "url={blocked}"
            );
        }

        // Loopback and explicit RFC1918 LAN http:// endpoints for BYO / n8n / Node-RED must work
        assert!(validate_outbound_url("http://127.0.0.1:5678/webhook/test", UrlPolicy::ExplicitLocalOrLanAllowed).is_ok());
        assert!(validate_outbound_url("http://192.168.10.20:18080/v1", UrlPolicy::ExplicitLocalOrLanAllowed).is_ok());
        assert!(validate_outbound_url("https://api.example.org/v1", UrlPolicy::ExplicitLocalOrLanAllowed).is_ok());
    }

    #[tokio::test]
    async fn condition_branching_interpolates_templates_and_skips_inactive_branch() {
        let def = base_def(
            vec![
                mk_node("t", WorkflowNodeKind::TriggerManual, json!({})),
                mk_node(
                    "cond",
                    WorkflowNodeKind::Condition,
                    json!({
                        "expression": "{{nodes.t.output.inputs.severity}} == \"high\"",
                        "true_route": "high_path",
                        "false_route": "low_path"
                    }),
                ),
                mk_node(
                    "hi",
                    WorkflowNodeKind::AppProjectOutput,
                    json!({ "msg": "urgent:{{inputs.ticket}}" }),
                ),
                mk_node(
                    "lo",
                    WorkflowNodeKind::AppProjectOutput,
                    json!({ "msg": "normal:{{inputs.ticket}}" }),
                ),
            ],
            vec![
                mk_edge("e1", "t", "cond", None),
                mk_edge("e2", "cond", "hi", Some("high_path")),
                mk_edge("e3", "cond", "lo", Some("low_path")),
            ],
        );

        let run = execute_workflow(
            &def,
            None,
            json!({"severity": "high", "ticket": "T-42"}),
            "manual",
            &BuiltinOnlyExecutor,
            &[],
            None,
        )
        .await
        .unwrap();

        assert_eq!(run.status, "succeeded");
        let hi_log = run.node_logs.iter().find(|l| l.node_id == "hi").unwrap();
        assert_eq!(hi_log.status, "succeeded");
        assert_eq!(hi_log.output["config"]["msg"], json!("urgent:T-42"));

        let lo_log = run.node_logs.iter().find(|l| l.node_id == "lo").unwrap();
        assert_eq!(lo_log.status, "skipped");
        assert!(lo_log.output.is_null());
    }

    async fn spawn_mock_server(router: Router) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn n8n_node_red_and_redirect_ssrf_block_work_end_to_end() {
        async fn ok_hook(Json(body): Json<Value>) -> Json<Value> {
            Json(json!({"received": body, "ok": true}))
        }
        async fn redir_to_metadata() -> Response {
            Redirect::temporary("http://169.254.169.254/latest/meta-data/").into_response()
        }

        let app = Router::new()
            .route("/webhook/n8n", post(ok_hook))
            .route("/nodered/flow", post(ok_hook))
            .route("/redirect", post(redir_to_metadata));
        let addr = spawn_mock_server(app).await;

        let def = base_def(
            vec![
                mk_node("t", WorkflowNodeKind::TriggerManual, json!({})),
                mk_node(
                    "n8n_step",
                    WorkflowNodeKind::N8n,
                    json!({
                        "webhook_url": format!("http://127.0.0.1:{}/webhook/n8n", addr.port()),
                        "payload": {"hello": "{{inputs.name}}"}
                    }),
                ),
                mk_node(
                    "nr_step",
                    WorkflowNodeKind::NodeRed,
                    json!({
                        "endpoint_url": format!("http://127.0.0.1:{}/nodered/flow", addr.port()),
                        "payload": {"from_n8n": "{{nodes.n8n_step.output.body.received.hello}}"}
                    }),
                ),
            ],
            vec![
                mk_edge("e1", "t", "n8n_step", None),
                mk_edge("e2", "n8n_step", "nr_step", None),
            ],
        );

        let run = execute_workflow(
            &def,
            None,
            json!({"name": "alice"}),
            "manual",
            &BuiltinOnlyExecutor,
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(run.status, "succeeded");
        let nr_out = run.node_logs.iter().find(|l| l.node_id == "nr_step").unwrap();
        assert_eq!(
            nr_out.output["body"]["received"]["from_n8n"],
            json!("alice")
        );

        // Redirect to 169.254.169.254 MUST fail closed!
        let err = execute_http_webhook_node(
            &format!("http://127.0.0.1:{}/redirect", addr.port()),
            Some("POST"),
            None,
            Some(&json!({})),
            None,
            5,
        )
        .await
        .unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::ValidationFailed);
        assert!(err.to_string().contains("WORKFLOW_SSRF_REDIRECT_BLOCKED"));
    }

    #[tokio::test]
    async fn byo_model_decision_supports_openai_and_anthropic_and_fails_closed_on_invalid_json() {
        #[derive(Clone)]
        struct MockMode(Arc<Mutex<String>>);

        async fn openai_handler(State(mode): State<MockMode>) -> (StatusCode, Json<Value>) {
            let m = mode.0.lock().unwrap().clone();
            let content = if m == "bad_json" {
                "not valid json at all".to_string()
            } else if m == "bad_route" {
                r#"{"route_key":"unknown_branch","confidence":0.9}"#.to_string()
            } else {
                r#"{"route_key":"escalate","confidence":0.95}"#.to_string()
            };
            (
                StatusCode::OK,
                Json(json!({
                    "choices": [{"message": {"content": content}}]
                })),
            )
        }

        async fn anthropic_handler() -> Json<Value> {
            Json(json!({
                "content": [{"type": "text", "text": "{\"route_key\":\"approve\",\"score\":99}"}]
            }))
        }

        let mode = MockMode(Arc::new(Mutex::new("ok".into())));
        let app = Router::new()
            .route("/v1/chat/completions", post(openai_handler))
            .route("/v1/messages", post(anthropic_handler))
            .with_state(mode.clone());
        let addr = spawn_mock_server(app).await;

        let openai_spec = ByoModelRuntimeSpec {
            config_id: "byo_openai".into(),
            provider_kind: "openai".into(),
            base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
            model: "custom-model".into(),
            api_key: "sk-mock-secret-value-123456".into(),
        };
        let anthropic_spec = ByoModelRuntimeSpec {
            config_id: "byo_anthropic".into(),
            provider_kind: "anthropic".into(),
            base_url: format!("http://127.0.0.1:{}", addr.port()),
            model: "custom-claude".into(),
            api_key: "sk-ant-mock-secret-654321".into(),
        };

        let def = base_def(
            vec![
                mk_node("t", WorkflowNodeKind::TriggerManual, json!({})),
                mk_node(
                    "ai_oai",
                    WorkflowNodeKind::ByoModelDecision,
                    json!({
                        "byo_model_config_id": "byo_openai",
                        "prompt": "triage ticket",
                        "output_schema": {
                            "type": "object",
                            "required": ["route_key", "confidence"],
                            "properties": {
                                "route_key": {"type": "string"},
                                "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0}
                            }
                        },
                        "route_keys": ["escalate", "close"]
                    }),
                ),
                mk_node(
                    "ai_ant",
                    WorkflowNodeKind::ByoModelDecision,
                    json!({
                        "byo_model_config_id": "byo_anthropic",
                        "prompt": "verify score",
                        "output_schema": {
                            "type": "object",
                            "required": ["route_key", "score"],
                            "properties": {
                                "route_key": {"type": "string"},
                                "score": {"type": "integer"}
                            }
                        },
                        "route_keys": ["approve", "reject"]
                    }),
                ),
            ],
            vec![
                mk_edge("e1", "t", "ai_oai", None),
                mk_edge("e2", "ai_oai", "ai_ant", Some("escalate")),
            ],
        );

        let specs = vec![openai_spec.clone(), anthropic_spec.clone()];
        let run = execute_workflow(
            &def,
            None,
            json!({}),
            "manual",
            &BuiltinOnlyExecutor,
            &specs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(run.status, "succeeded");
        assert_eq!(
            run.final_output.as_ref().unwrap()["route_key"],
            json!("approve")
        );

        // Malformed JSON must fail closed with ValidationFailed and zero leaked secret
        *mode.0.lock().unwrap() = "bad_json".into();
        let failed = execute_workflow(
            &def,
            None,
            json!({}),
            "manual",
            &BuiltinOnlyExecutor,
            &specs,
            None,
        )
        .await
        .unwrap();
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.error_code.as_deref(), Some("ValidationFailed"));
        assert!(!failed.error_message.as_deref().unwrap().contains("sk-mock-secret"));
    }
}
