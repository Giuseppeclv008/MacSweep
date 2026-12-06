//! JSON-lines cleanup audit log sink writing daily files (`cleanup-YYYY-MM-DD.log`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use macsweep_domain::models::AuditLogEntry;
use macsweep_domain::ports::AuditLogSink;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::OffsetDateTime;

const DATE_FORMAT: &[time::format_description::FormatItem<'_>] =
    format_description!("[year]-[month]-[day]");

/// Appends structured JSON-lines cleanup records to `cleanup-YYYY-MM-DD.log` inside `log_dir`.
#[derive(Debug)]
pub struct JsonlAuditLogSink {
    log_dir: PathBuf,
    last_log_path: Mutex<Option<PathBuf>>,
}

impl JsonlAuditLogSink {
    /// Constructs an audit sink storing daily log files inside `log_dir`.
    pub fn new(log_dir: PathBuf) -> Self {
        Self {
            log_dir,
            last_log_path: Mutex::new(None),
        }
    }

    /// Builds the daily audit log file path (`cleanup-YYYY-MM-DD.log`) for `now`.
    fn daily_log_path(&self, now: OffsetDateTime) -> Result<PathBuf, String> {
        let date_str = now
            .format(DATE_FORMAT)
            .map_err(|err| format!("failed to format audit log date: {err}"))?;
        Ok(self.log_dir.join(format!("cleanup-{date_str}.log")))
    }
}

impl AuditLogSink for JsonlAuditLogSink {
    /// Serializes `entry` as JSONL and appends it atomically to today's audit log file.
    fn record(&self, entry: &AuditLogEntry) -> Result<(), String> {
        let now = OffsetDateTime::now_utc();
        let enriched;
        let to_serialize = if entry.timestamp.is_some() {
            entry
        } else {
            let ts_dt = i64::try_from(entry.timestamp_epoch_s)
                .ok()
                .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
                .unwrap_or(now);
            let ts_str = ts_dt
                .format(&Rfc3339)
                .map_err(|err| format!("failed to format audit timestamp: {err}"))?;
            enriched = AuditLogEntry {
                timestamp: Some(ts_str),
                ..entry.clone()
            };
            &enriched
        };

        let line = serde_json::to_string(to_serialize)
            .map_err(|err| format!("failed to serialize audit log entry: {err}"))?;

        let mut last_path = self
            .last_log_path
            .lock()
            .map_err(|_| "audit log mutex poisoned".to_string())?;

        fs::create_dir_all(&self.log_dir)
            .map_err(|err| format!("failed to create audit log directory: {err}"))?;

        let path = self.daily_log_path(now)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|err| format!("failed to open audit log file {}: {err}", path.display()))?;

        writeln!(file, "{line}")
            .map_err(|err| format!("failed to write audit log entry: {err}"))?;
        file.flush()
            .map_err(|err| format!("failed to flush audit log file: {err}"))?;

        *last_path = Some(path);
        Ok(())
    }

    /// Returns the most recently written log file path or computes today's expected log path.
    fn current_log_path(&self) -> Option<String> {
        if let Ok(guard) = self.last_log_path.lock() {
            if let Some(path) = guard.as_ref() {
                return Some(path.to_string_lossy().into_owned());
            }
        }
        self.daily_log_path(OffsetDateTime::now_utc())
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
}
