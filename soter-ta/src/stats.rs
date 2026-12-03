//! SOTER call counters published for the WebUI.
//!
//! The root broker answers every SOTER transaction, so it is the only place that
//! sees all of them. It keeps the counters in memory and flushes a small
//! snapshot the module reads back. A flush stores the totals loaded at startup
//! plus this process's own increments, so the published count survives broker
//! restarts instead of resetting with every keymint start.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::identities;

const MAX_FILE: u64 = 64 * 1024;
const FLUSH_INTERVAL_SECS: u64 = 1;
/// Largest per-caller table the snapshot keeps; SOTER callers are few.
const MAX_APPS: usize = 128;

/// Counters the module shows as SOTER calls.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    /// Calls answered through the vendor-HAL contract.
    pub hal: u64,
    /// Calls answered at the service boundary.
    pub service: u64,
    /// Calls either path refused.
    pub refused: u64,
    /// Unix seconds of the last flush; 0 when nothing was ever published.
    pub updated_at: u64,
    /// Calls answered per caller uid, cumulative across broker restarts.
    #[serde(default)]
    pub apps: BTreeMap<u32, u64>,
}

impl Stats {
    /// Calls answered, refused ones included.
    pub fn total(&self) -> u64 {
        self.hal.saturating_add(self.service)
    }
}

static HAL: AtomicU64 = AtomicU64::new(0);
static SERVICE: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static APP_COUNTS: Mutex<BTreeMap<u32, u64>> = Mutex::new(BTreeMap::new());
static LAST_FLUSH: AtomicU64 = AtomicU64::new(0);
static BASELINE: OnceLock<Stats> = OnceLock::new();

fn stats_path() -> PathBuf {
    Path::new(identities::ROOT).join("stats.json")
}

fn baseline() -> Stats {
    BASELINE.get_or_init(load).clone()
}

/// Count one broker-answered call from the vendor-HAL path.
pub fn record_hal(uid: u32, refused: bool) {
    record(&HAL, uid, refused);
}

/// Count one broker-answered call from the service-boundary path.
pub fn record_service(uid: u32, refused: bool) {
    record(&SERVICE, uid, refused);
}

fn record(counter: &AtomicU64, uid: u32, refused: bool) {
    counter.fetch_add(1, Ordering::Relaxed);
    if refused {
        REFUSED.fetch_add(1, Ordering::Relaxed);
    }
    if let Ok(mut counts) = APP_COUNTS.lock() {
        if counts.len() < MAX_APPS || counts.contains_key(&uid) {
            let counter = counts.entry(uid).or_default();
            *counter = counter.saturating_add(1);
        }
    }
    flush_throttled();
}

fn flush_throttled() {
    let now = unix_seconds();
    let last = LAST_FLUSH.load(Ordering::Relaxed);
    if now < last.saturating_add(FLUSH_INTERVAL_SECS) {
        return;
    }
    if LAST_FLUSH.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        return;
    }
    if let Err(error) = write(&stats_path(), &snapshot()) {
        log::warn!("SOTER statistics flush failed: {error}");
    }
}

/// Totals including whatever earlier broker processes published.
pub fn snapshot() -> Stats {
    let baseline = baseline();
    let mut apps = baseline.apps.clone();
    if let Ok(counts) = APP_COUNTS.lock() {
        for (uid, calls) in counts.iter() {
            let total = apps.get(uid).copied().unwrap_or(0);
            apps.insert(*uid, total.saturating_add(*calls));
        }
    }
    trim_apps(&mut apps);
    Stats {
        hal: baseline.hal.saturating_add(HAL.load(Ordering::Relaxed)),
        service: baseline.service.saturating_add(SERVICE.load(Ordering::Relaxed)),
        refused: baseline.refused.saturating_add(REFUSED.load(Ordering::Relaxed)),
        updated_at: unix_seconds(),
        apps,
    }
}

/// Keep the per-caller table bounded by dropping the least active callers.
fn trim_apps(apps: &mut BTreeMap<u32, u64>) {
    if apps.len() <= MAX_APPS {
        return;
    }
    let mut entries: Vec<(u32, u64)> = apps.iter().map(|(uid, calls)| (*uid, *calls)).collect();
    entries.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
    entries.truncate(MAX_APPS);
    *apps = entries.into_iter().collect();
}

/// Publish the current totals.
///
/// The supervisor calls this once when it starts so the WebUI has a snapshot
/// before the first call of this boot; rewriting the loaded totals keeps the
/// counter monotonic.
pub fn publish() {
    if let Err(error) = write(&stats_path(), &snapshot()) {
        log::warn!("SOTER statistics publish failed: {error}");
    }
}

/// Read the published snapshot. An absent or unusable file reads as zero.
pub fn load() -> Stats {
    read(&stats_path()).unwrap_or_default()
}

fn unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}

fn read(path: &Path) -> Option<Stats> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE {
        return None;
    }
    let mut raw = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut raw).ok()?;
    decode(&raw)
}

fn write(path: &Path, stats: &Stats) -> std::io::Result<()> {
    let raw = serde_json::to_vec(stats).map_err(std::io::Error::other)?;
    if raw.len() as u64 > MAX_FILE {
        return Err(std::io::Error::other("SOTER statistics exceed size limit"));
    }
    let Some(parent) = path.parent() else {
        return Err(std::io::Error::other("SOTER statistics path has no parent"));
    };
    // The identity subsystem owns this directory and its owner-only mode. Never
    // create it here: a directory this process made with the default umask would
    // make every later identity write fail its owner-only check.
    match fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(std::io::Error::other("SOTER statistics parent is not a directory"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temporary);
    let result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(&raw)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn decode(raw: &[u8]) -> Option<Stats> {
    if raw.is_empty() || raw.len() as u64 > MAX_FILE {
        return None;
    }
    serde_json::from_slice(raw).ok()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    #[test]
    fn decode_reads_published_counters() {
        let raw = br#"{"hal":4,"service":3,"refused":1,"updated_at":17,"apps":{"10221":9}}"#;
        let stats = decode(raw).expect("published counters should decode");
        assert_eq!(stats.hal, 4);
        assert_eq!(stats.service, 3);
        assert_eq!(stats.refused, 1);
        assert_eq!(stats.updated_at, 17);
        assert_eq!(stats.apps.get(&10221), Some(&9));
    }

    #[test]
    fn decode_accepts_a_snapshot_without_per_caller_counts() {
        let raw = br#"{"hal":1,"service":2,"refused":0,"updated_at":3}"#;
        let stats = decode(raw).expect("older snapshots stay readable");
        assert!(stats.apps.is_empty());
    }

    #[test]
    fn decode_rejects_unknown_or_incomplete_payloads() {
        assert_eq!(decode(br#"{"hal":1,"service":2,"refused":0,"updated_at":3,"extra":1}"#), None);
        assert_eq!(decode(br#"{"hal":1,"service":2}"#), None);
        assert_eq!(decode(b""), None);
        assert_eq!(decode(b"not json"), None);
    }

    #[test]
    fn write_never_creates_the_identity_directory() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("soter").join("stats.json");
        write(&path, &Stats::default()).expect("a missing directory is simply skipped");
        assert!(!root.path().join("soter").exists());
    }

    #[test]
    fn write_and_read_round_trip_inside_an_existing_directory() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("soter");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("stats.json");
        let stats =
            Stats { hal: 2, service: 3, refused: 1, updated_at: 9, apps: [(10221, 2)].into() };
        write(&path, &stats).expect("statistics should publish");
        assert_eq!(read(&path), Some(stats));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o077, 0);
    }

    #[test]
    fn trim_keeps_the_busiest_callers() {
        let mut apps: BTreeMap<u32, u64> =
            (0..(MAX_APPS as u32 + 3)).map(|uid| (uid, uid as u64)).collect();
        trim_apps(&mut apps);
        assert_eq!(apps.len(), MAX_APPS);
        assert!(!apps.contains_key(&0));
        assert!(apps.contains_key(&(MAX_APPS as u32 + 2)));
    }

    #[test]
    fn total_saturates() {
        let stats = Stats { hal: u64::MAX, service: 1, ..Stats::default() };
        assert_eq!(stats.total(), u64::MAX);
    }
}
