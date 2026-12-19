use thiserror::Error;
use wpmmcc_protocol::ErrorCode;

#[derive(Debug, Error, Clone)]
pub enum WorkflowEngineError {
    #[error("workflow DAG contains a cycle or invalid topology: {0}")]
    TopologyCycleDetected(String),

    #[error("workflow validation failed: {0}")]
    ValidationFailed(String),

    #[error("WORKFLOW_NODE_HOST_INCOMPATIBLE: {0}")]
    HostIncompatible(String),

    #[error("workflow execution failed ({code:?}): {message}")]
    NodeExecutionFailed { code: ErrorCode, message: String },

    #[error("workflow run cancelled: {0}")]
    Cancelled(String),
}

impl WorkflowEngineError {
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::TopologyCycleDetected(_) => ErrorCode::TopologyCycleDetected,
            Self::ValidationFailed(_) => ErrorCode::ValidationFailed,
            Self::HostIncompatible(_) => ErrorCode::EnvUnavailable,
            Self::NodeExecutionFailed { code, .. } => *code,
            Self::Cancelled(_) => ErrorCode::InternalError,
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::NodeExecutionFailed {
                code: ErrorCode::InternalError | ErrorCode::EnvUnavailable,
                ..
            }
        )
    }
}
