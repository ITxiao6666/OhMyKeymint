//! Reset one app's System-side keystore entries without reinstalling it.
//!
//! An app added to `scoop` after it created keys keeps those entries on the
//! System backend. OMK answers only its own aliases, so an app that stored its
//! wrapping or attestation key there cannot recreate it on its own and reports
//! `Key not found` forever. Recreating needs the old entry gone, so this
//! maintenance command assumes the app's own UID and lets keystore2 apply the
//! app's normal ownership checks to the list and delete calls.

use anyhow::{bail, Context, Result};

use crate::android::system::keystore2::Domain::Domain;
use crate::plat::utils::get_keystore_service;

/// First UID that belongs to an application (`Process.FIRST_APPLICATION_UID`).
const FIRST_APPLICATION_UID: u32 = 10_000;

/// Deletes every APP-domain entry of `uid` and returns the removed aliases.
pub fn purge(uid: u32) -> Result<Vec<String>> {
    if uid < FIRST_APPLICATION_UID {
        bail!("only application UIDs can be reset");
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("resetting an app's key material requires root");
    }
    assume_app_identity(uid)?;
    // This command owns its process, so nothing has opened the Binder driver
    // yet; the daemon normally does this at startup.
    rsbinder::ProcessState::init_default()
        .map_err(|error| anyhow::anyhow!("cannot initialize Binder: {error}"))?;
    let service = get_keystore_service().context("cannot reach the System keystore service")?;
    let mut deleted = Vec::new();
    let mut past: Option<String> = None;
    loop {
        let batch = service
            .r#listEntriesBatched(Domain::APP, i64::from(uid), past.as_deref())
            .context("cannot list this app's System keys")?;
        if batch.is_empty() {
            break;
        }
        for entry in &batch {
            let Some(alias) = entry.alias.clone() else {
                continue;
            };
            service.r#deleteKey(entry).with_context(|| format!("cannot delete {alias}"))?;
            deleted.push(alias);
        }
        match batch.last().and_then(|entry| entry.alias.clone()) {
            Some(alias) => past = Some(alias),
            // A batch that ends on a blob entry cannot be paginated; every
            // alias in this batch is already deleted, so stop here.
            None => break,
        }
    }
    deleted.sort();
    Ok(deleted)
}

/// Drops every supplementary group and switches the real, effective and saved
/// IDs to `uid`, so keystore2 sees the request as the application itself.
fn assume_app_identity(uid: u32) -> Result<()> {
    let target = uid as libc::uid_t;
    unsafe {
        libc::setgroups(0, std::ptr::null());
        libc::setresgid(target, target, target);
        libc::setresuid(target, target, target);
        if libc::geteuid() != target || libc::getegid() != target {
            bail!("cannot assume the app's identity for the key reset");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_uids_are_rejected_before_any_privilege_change() {
        // Below FIRST_APPLICATION_UID the guard trips before the process
        // identity changes, so this is safe under root too.
        for uid in [0, 1000, 9999] {
            assert!(purge(uid).is_err());
        }
    }
}
