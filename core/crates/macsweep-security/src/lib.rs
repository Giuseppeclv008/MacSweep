//! Security audit adapters for MacSweep (LaunchAgents/Daemons, Security.framework,
//! quarantine attributes, local SHA-256 IOC matching, and admin-gated BTM Login Items).

pub mod checks;
pub mod codesign;
pub mod ioc;
pub mod release_signing;

use std::sync::Arc;

use macsweep_domain::ports::{CodeSignatureVerifier, IocRepository, SecurityCheck};

pub use checks::btm_login_items::{
    parse_sfltool_dumpbtm, BtmLoginItemsCheck, CommandOutput, CommandRunner, StdCommandRunner,
};
pub use checks::launch_plists::LaunchPlistCheck;
pub use checks::quarantine::QuarantineCheck;
pub use codesign::AppleSecurityFrameworkVerifier;
pub use ioc::{sha256_capped, JsonIocRepository, BUNDLED_IOC_JSON};

/// Returns the default MacSweep security checks: passwordless persistence + quarantine checks
/// alongside the admin-gated BTM Login Items check (filtered by `requires_admin()` in use cases).
pub fn default_security_checks(
    verifier: Arc<dyn CodeSignatureVerifier>,
    ioc_repo: Arc<dyn IocRepository>,
) -> Vec<Box<dyn SecurityCheck>> {
    vec![
        Box::new(LaunchPlistCheck::new(
            Arc::clone(&verifier),
            Arc::clone(&ioc_repo),
        )),
        Box::new(QuarantineCheck::new(Arc::clone(&ioc_repo))),
        Box::new(BtmLoginItemsCheck::new(verifier, ioc_repo)),
    ]
}
