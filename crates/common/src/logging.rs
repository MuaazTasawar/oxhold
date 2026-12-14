//! Process-wide structured logging.

use std::env;
use std::io;

use tracing_subscriber::EnvFilter;

use crate::config::{LogFormat, LogLevel};
use crate::error::{Error, Result};

/// Environment variable that overrides the configured level.
pub const LOG_ENV: &str = "OXHOLD_LOG";

/// Installs the global logger. Call once, at process start.
pub fn init(level: LogLevel, format: LogFormat) -> Result<()> {
    let directives = env::var(LOG_ENV).unwrap_or_else(|_| level.as_str().to_owned());
    let filter = EnvFilter::try_new(&directives)
        .map_err(|e| Error::InvalidArgument(format!("invalid log filter {directives:?}: {e}")))?;
    // Logs go to stderr so that stdout stays free for command output.
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr);
    match format {
        LogFormat::Text => builder.try_init(),
        LogFormat::Json => builder.json().try_init(),
    }
    .map_err(|e| Error::Internal(format!("logging setup failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logger_can_only_be_installed_once() {
        init(LogLevel::Info, LogFormat::Json).unwrap();
        assert!(init(LogLevel::Info, LogFormat::Text).is_err());
    }
}
