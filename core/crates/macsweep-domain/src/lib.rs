//! Pure domain models, port traits, and application use cases for MacSweep.
//!
//! This crate intentionally contains zero OS, filesystem, IOKit, or macOS
//! framework dependencies so all business rules can be tested deterministically
//! and outer infrastructure crates depend strictly inward on `macsweep-domain`.

pub mod models;
pub mod ports;
pub mod use_cases;
