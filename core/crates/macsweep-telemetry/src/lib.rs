//! macOS hardware and system telemetry collectors for MacSweep.
//!
//! Implements single-responsibility [`TelemetryCollector`] adapters using
//! Mach (`host_processor_info`, `host_statistics64`), BSD (`sysctl`, `statvfs`,
//! `getifaddrs`, `getfsstat`), IOKit (`IOPSCopyPowerSourcesInfo`,
//! `AppleSmartBattery`, `IOUSBHostDevice`), and dynamically resolved Apple
//! Silicon `IOHIDEventSystemClient` temperature sensors.

pub mod collectors;

use macsweep_domain::ports::TelemetryCollector;

pub use collectors::{
    ExternalVolumesCollector, IfaddrsNetworkCollector, IoHidThermalCollector,
    IoKitBatteryCollector, IoKitUsbCollector, MachCpuCollector, MachMemoryCollector,
    StatvfsStorageCollector,
};

/// Returns the default MacSweep telemetry collectors ordered from lightweight
/// core metrics to heavier device/interface enumeration collectors.
pub fn default_collectors() -> Vec<Box<dyn TelemetryCollector>> {
    vec![
        Box::new(MachCpuCollector::new()),
        Box::new(MachMemoryCollector),
        Box::new(StatvfsStorageCollector),
        Box::new(IoHidThermalCollector),
        Box::new(IoKitBatteryCollector),
        Box::new(IfaddrsNetworkCollector::new()),
        Box::new(IoKitUsbCollector),
        Box::new(ExternalVolumesCollector),
    ]
}
