// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::config::LoggingConfig;
use std::error::Error;
use tracing_appender::non_blocking;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::{EnvFilter, Registry, fmt, layer::SubscriberExt, util::SubscriberInitExt};

/// Determines whether console logging should be enabled based on the configuration.
///
/// Returns `(enable_console, is_fallback)` where:
/// - `enable_console`: whether console logging should be enabled
/// - `is_fallback`: whether this is a fallback due to no logging destination being configured
fn should_enable_console(logging_config: &LoggingConfig) -> (bool, bool) {
    let console_explicitly_disabled = logging_config.console == Some(false);
    let file_configured = logging_config.file.is_some();

    if console_explicitly_disabled && !file_configured {
        // Fallback: enable console to prevent silent operation
        (true, true)
    } else {
        (logging_config.console.unwrap_or(true), false)
    }
}

/// Sets up logging according to the logging configuration.
///
/// If both console logging is disabled and no file logging is configured,
/// console logging is enabled as a fallback to prevent silent operation.
///
/// Returns worker guards that must be held for the lifetime of the process.
/// Dropping a guard flushes and stops its non-blocking writer.
pub fn setup_logging(
    logging_config: &LoggingConfig,
) -> Result<Vec<non_blocking::WorkerGuard>, Box<dyn Error>> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&logging_config.level));

    let (enable_console, is_fallback) = should_enable_console(logging_config);

    if is_fallback {
        eprintln!(
            "Warning: Console logging disabled but no file configured. Enabling console logging as fallback."
        );
    }

    let mut guards = Vec::with_capacity(2);

    let console_layer = if enable_console {
        eprintln!("Console logging enabled");
        let (console_writer, console_guard) = non_blocking(std::io::stderr());
        guards.push(console_guard);
        Some(fmt::layer().with_writer(console_writer).compact())
    } else {
        eprintln!("Console logging disabled");
        None
    };

    let file_layer = if let Some(file_path) = &logging_config.file {
        eprintln!("File logging is enabled, writing to: {file_path}");
        if let Some(parent) = std::path::Path::new(file_path).parent() {
            std::fs::create_dir_all(parent)?;
        }

        let file_path = std::path::Path::new(file_path);
        let directory = file_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."));
        let filename = file_path
            .file_name()
            .unwrap_or_default()
            .to_str()
            .unwrap_or("p2pool.log");

        eprintln!(
            "Logging to directory: {}, filename: {}",
            directory.display(),
            filename
        );

        let file_appender = RollingFileAppender::builder()
            .rotation(Rotation::DAILY)
            .filename_prefix(filename)
            .build(directory)?;
        let (non_blocking_appender, file_guard) = non_blocking(file_appender);
        guards.push(file_guard);
        Some(
            fmt::layer()
                .with_writer(non_blocking_appender)
                .with_ansi(false)
                .compact(),
        )
    } else {
        None
    };

    Registry::default()
        .with(filter)
        .with(console_layer)
        .with(file_layer)
        .init();

    Ok(guards)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_appender::rolling::InitError;

    fn config_with(console: Option<bool>, file: Option<&str>) -> LoggingConfig {
        LoggingConfig {
            console,
            file: file.map(String::from),
            level: "info".to_string(),
            stats_dir: "./logs/stats".to_string(),
        }
    }

    #[test]
    fn test_console_enabled_by_default_when_not_specified() {
        let config = config_with(None, None);
        let (enable_console, is_fallback) = should_enable_console(&config);

        assert!(enable_console, "Console should be enabled by default");
        assert!(!is_fallback, "Should not be a fallback when using default");
    }

    #[test]
    fn test_console_enabled_when_explicitly_true() {
        let config = config_with(Some(true), None);
        let (enable_console, is_fallback) = should_enable_console(&config);

        assert!(
            enable_console,
            "Console should be enabled when explicitly set to true"
        );
        assert!(
            !is_fallback,
            "Should not be a fallback when explicitly enabled"
        );
    }

    #[test]
    fn test_console_disabled_when_file_configured() {
        let config = config_with(Some(false), Some("./logs/test.log"));
        let (enable_console, is_fallback) = should_enable_console(&config);

        assert!(
            !enable_console,
            "Console should be disabled when file is configured"
        );
        assert!(
            !is_fallback,
            "Should not be a fallback when file is configured"
        );
    }

    #[test]
    fn test_console_fallback_when_disabled_without_file() {
        let config = config_with(Some(false), None);
        let (enable_console, is_fallback) = should_enable_console(&config);

        assert!(enable_console, "Console should be enabled as fallback");
        assert!(is_fallback, "Should indicate this is a fallback");
    }

    #[test]
    fn test_console_enabled_with_file_configured() {
        let config = config_with(Some(true), Some("./logs/test.log"));
        let (enable_console, is_fallback) = should_enable_console(&config);

        assert!(
            enable_console,
            "Console should be enabled alongside file logging"
        );
        assert!(
            !is_fallback,
            "Should not be a fallback when explicitly enabled"
        );
    }

    #[test]
    fn test_console_default_with_file_configured() {
        let config = config_with(None, Some("./logs/test.log"));
        let (enable_console, is_fallback) = should_enable_console(&config);

        assert!(
            enable_console,
            "Console should be enabled by default even with file"
        );
        assert!(!is_fallback, "Should not be a fallback when using default");
    }

    /// A log file that cannot be opened is reported as an error instead of a
    /// panic. A NUL byte makes the open fail for every user; a read only
    /// directory would not fail when the tests run as root.
    #[test]
    fn test_setup_logging_returns_error_when_log_file_cannot_be_opened() {
        let log_dir = tempfile::tempdir().unwrap();
        let file_path = format!("{}/p2\0pool.log", log_dir.path().display());
        let config = config_with(Some(false), Some(&file_path));

        let error = setup_logging(&config).expect_err("an invalid log file name must be rejected");
        assert!(error.downcast_ref::<InitError>().is_some());
        let source = error
            .source()
            .and_then(|source| source.downcast_ref::<std::io::Error>())
            .expect("the initialization error must contain an I/O error");
        assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput);
    }
}
