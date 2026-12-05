//! Adaptive telemetry collection orchestrator.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::models::TelemetrySnapshot;
use crate::ports::TelemetryCollector;

/// Collects system telemetry from registered [`TelemetryCollector`] ports.
pub struct TelemetryUseCase {
    collectors: Vec<Box<dyn TelemetryCollector>>,
}

impl TelemetryUseCase {
    /// Creates a telemetry orchestrator with the supplied collector implementations.
    pub fn new(collectors: Vec<Box<dyn TelemetryCollector>>) -> Self {
        Self { collectors }
    }

    /// Collects a snapshot, skipping heavyweight collectors (`!is_lightweight()`)
    /// when `include_devices` is `false`.
    pub fn collect(&self, include_devices: bool) -> TelemetrySnapshot {
        let mut snapshot = TelemetrySnapshot {
            timestamp_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            ..TelemetrySnapshot::default()
        };

        for collector in &self.collectors {
            if !include_devices && !collector.is_lightweight() {
                continue;
            }
            collector.collect(&mut snapshot);
        }

        snapshot
    }
}
