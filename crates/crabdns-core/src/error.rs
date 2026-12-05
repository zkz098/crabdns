use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("dns protocol error: {0}")]
    Protocol(String),

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// Formats an error together with its `source()` chain so wrapped transport/decode
/// errors (e.g. `reqwest` `Kind::Decode`) retain their underlying cause.
pub fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(source) = current {
        let msg = source.to_string();
        if parts.last().is_none_or(|prev| prev != &msg) {
            parts.push(msg);
        }
        current = source.source();
    }
    parts.join(": ")
}
