use std::collections::HashSet;
use std::time::Duration;

use macsweep_domain::use_cases::TelemetryUseCase;
use macsweep_telemetry::{
    default_collectors, ExternalVolumesCollector, IfaddrsNetworkCollector, IoHidThermalCollector,
    IoKitBatteryCollector, IoKitUsbCollector, MachCpuCollector, MachMemoryCollector,
    StatvfsStorageCollector,
};

#[test]
fn test_minimal_telemetry_skips_heavy_device_collectors() {
    let snap = TelemetryUseCase::new(default_collectors()).collect(false);
    assert!(snap.usb_devices.is_empty());
    assert!(snap.external_volumes.is_empty());
    assert!(snap.network.primary_interface.is_none());
    assert_eq!(snap.network.rx_bytes_per_sec, 0);
    assert_eq!(snap.network.tx_bytes_per_sec, 0);
}

#[test]
fn test_memory_and_storage_return_positive_totals() {
    let snap = TelemetryUseCase::new(default_collectors()).collect(false);
    assert!(snap.timestamp_ms > 0);
    assert!(snap.memory.total_bytes > 0);
    assert!(snap.memory.available_bytes <= snap.memory.total_bytes);
    assert!(snap.memory.active_bytes <= snap.memory.total_bytes);
    assert!(snap.memory.wired_bytes <= snap.memory.total_bytes);
    assert!(snap.memory.compressed_bytes <= snap.memory.total_bytes);
    assert!(snap.memory.app_bytes <= snap.memory.total_bytes);
    assert!(snap.memory.cached_files_bytes <= snap.memory.total_bytes);
    if let Some(pct) = snap.memory.pressure_pct {
        assert!(pct <= 100);
    }
    assert!(snap.memory.swap_used_bytes <= snap.memory.swap_total_bytes);
    assert!(snap.cpu.uptime_seconds > 0);

    assert!(snap.storage.total_bytes > 0);
    assert!(snap.storage.free_bytes <= snap.storage.total_bytes);
    assert!(snap.storage.available_bytes <= snap.storage.total_bytes);
}

#[test]
fn test_thermal_and_battery_graceful_fallback_never_panics() {
    let snap = TelemetryUseCase::new(default_collectors()).collect(false);
    if let Some(t) = snap.cpu.temperature_c {
        assert!((10.0..=120.0).contains(&t));
        assert!(snap.cpu.temp_sensor_count > 0);
    } else {
        assert_eq!(snap.cpu.temp_sensor_count, 0);
    }

    let mut seen_sensor_ids = HashSet::new();
    for sensor in &snap.thermal_sensors {
        assert!(!sensor.id.is_empty());
        assert!(
            seen_sensor_ids.insert(sensor.id.clone()),
            "duplicate thermal sensor id: {}",
            sensor.id
        );
        assert!(!sensor.label.is_empty());
        assert!(!sensor.key.is_empty());
        assert!(sensor.temperature_c.is_finite());
        assert!((10.0..=120.0).contains(&sensor.temperature_c));
    }

    if let Some(b) = snap.battery {
        assert!(b.present);
        assert!((0.0..=100.0).contains(&b.charge_pct));
        if let Some(health) = b.health_pct {
            assert!(health.is_finite() && health > 0.0);
        }
        if let Some(watts) = b.power_watts {
            assert!(watts.is_finite() && watts >= 0.0);
        }
    }
}

#[test]
fn test_cpu_and_network_delta_return_bounded_values() {
    let uc = TelemetryUseCase::new(default_collectors());
    let first = uc.collect(true);
    assert_eq!(first.cpu.total_pct, 0.0);
    assert_eq!(first.cpu.user_pct, 0.0);
    assert_eq!(first.cpu.system_pct, 0.0);
    assert_eq!(first.network.rx_bytes_per_sec, 0);
    assert_eq!(first.network.tx_bytes_per_sec, 0);

    std::thread::sleep(Duration::from_millis(50));
    let snap = uc.collect(true);
    assert!(snap.cpu.total_pct.is_finite());
    assert!(snap.cpu.user_pct.is_finite());
    assert!(snap.cpu.system_pct.is_finite());
    assert!((0.0..=100.0).contains(&snap.cpu.total_pct));
    assert!((0.0..=100.0).contains(&snap.cpu.user_pct));
    assert!((0.0..=100.0).contains(&snap.cpu.system_pct));
}

#[test]
fn test_default_collectors_metadata_and_lightweight_partitioning() {
    let collectors = default_collectors();
    assert_eq!(collectors.len(), 8);

    let ids: HashSet<&'static str> = collectors.iter().map(|c| c.id()).collect();
    assert_eq!(ids.len(), 8);

    let lightweight_count = collectors.iter().filter(|c| c.is_lightweight()).count();
    let heavyweight_count = collectors.iter().filter(|c| !c.is_lightweight()).count();
    assert_eq!(lightweight_count, 5);
    assert_eq!(heavyweight_count, 3);

    // Explicitly verify all 8 concrete collector constructors are exported and Send + Sync.
    fn assert_send_sync<T: Send + Sync>(_: &T) {}
    assert_send_sync(&MachCpuCollector::new());
    assert_send_sync(&MachMemoryCollector);
    assert_send_sync(&StatvfsStorageCollector);
    assert_send_sync(&IoHidThermalCollector);
    assert_send_sync(&IoKitBatteryCollector);
    assert_send_sync(&IfaddrsNetworkCollector::new());
    assert_send_sync(&IoKitUsbCollector);
    assert_send_sync(&ExternalVolumesCollector);
}

#[test]
fn test_full_telemetry_device_and_volume_invariants() {
    let snap = TelemetryUseCase::new(default_collectors()).collect(true);
    for vol in &snap.external_volumes {
        assert!(!vol.name.is_empty());
        assert_ne!(vol.mount_path, "/");
        assert!(
            vol.mount_path.starts_with("/Volumes/"),
            "unexpected non-/Volumes mount path: {}",
            vol.mount_path
        );
        assert!(vol.free_bytes <= vol.total_bytes);
    }

    for dev in &snap.usb_devices {
        assert!(!dev.name.is_empty());
    }
}
