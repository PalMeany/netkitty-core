//! What happened while connecting and setting up a session, for the user to read. Entries
//! never hold secrets: no passwords, keys, passphrases or environment values.

use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    /// Something the user asked for did not happen, and the connection went on without it.
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub level: LogLevel,
    pub message: String,
}

/// Shared by the connect and the session, so that later steps such as opening a shell can
/// add to it.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConnectionLog(Arc<Mutex<Vec<LogEntry>>>);

impl ConnectionLog {
    fn push(&self, level: LogLevel, message: String) {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(LogEntry { level, message });
    }

    pub(crate) fn info(&self, message: impl Into<String>) {
        self.push(LogLevel::Info, message.into());
    }

    pub(crate) fn warn(&self, message: impl Into<String>) {
        self.push(LogLevel::Warning, message.into());
    }

    pub(crate) fn entries(&self) -> Vec<LogEntry> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}
