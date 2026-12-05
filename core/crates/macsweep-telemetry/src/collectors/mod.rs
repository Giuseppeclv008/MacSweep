//! Individual single-responsibility telemetry collector implementations.

mod cf;

pub mod battery;
pub mod cpu;
pub mod memory;
pub mod network;
pub mod storage;
pub mod thermal;
pub mod usb;
pub mod volumes;

pub use battery::IoKitBatteryCollector;
pub use cpu::MachCpuCollector;
pub use memory::MachMemoryCollector;
pub use network::IfaddrsNetworkCollector;
pub use storage::StatvfsStorageCollector;
pub use thermal::IoHidThermalCollector;
pub use usb::IoKitUsbCollector;
pub use volumes::ExternalVolumesCollector;
