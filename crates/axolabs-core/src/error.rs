use serde::Serialize;
use thiserror::Error;

/// Unified application error serialized as structured JSON for Tauri IPC.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),

    #[error("YAML parse error: {0}")]
    SerdeYaml(#[from] serde_yaml::Error),

    #[error("Regex error: {0}")]
    Regex(#[from] regex::Error),

    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Redaction policy violation: {0}")]
    RedactionViolation(String),

    #[error("Command safety policy violation: {0}")]
    UnsafeCommand(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Not found: {0}")]
    NotFound(String),
}

#[derive(Serialize)]
struct SerializedError<'a> {
    code: &'static str,
    message: &'a str,
}

impl AppError {
    pub fn code(&self) -> &'static str {
        match self {
            AppError::Database(_) => "DATABASE_ERROR",
            AppError::Io(_) => "IO_ERROR",
            AppError::SerdeJson(_) => "JSON_ERROR",
            AppError::SerdeYaml(_) => "YAML_ERROR",
            AppError::Regex(_) => "REGEX_ERROR",
            AppError::Http(_) => "HTTP_ERROR",
            AppError::RedactionViolation(_) => "REDACTION_VIOLATION",
            AppError::UnsafeCommand(_) => "UNSAFE_COMMAND",
            AppError::Validation(_) => "VALIDATION_ERROR",
            AppError::NotFound(_) => "NOT_FOUND",
        }
    }
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let code = self.code();
        let msg = self.to_string();
        SerializedError {
            code,
            message: &msg,
        }
        .serialize(serializer)
    }
}

pub type AppResult<T> = Result<T, AppError>;
