//! Root supervisor for the independent native SOTER HAL forwarding role.
use anyhow::{bail, Context, Result};
use nix::unistd::Pid;
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

/// Poll interval while no host is instrumented yet: a client that started the
/// host on demand must not be able to finish a scan before the payload loads.
const FAST_POLL: Duration = Duration::from_millis(250);
const IDLE_POLL: Duration = Duration::from_secs(5);
const SOTER_HOST_SERVICE: &str = "com.tencent.soter.soterserver/.SoterService";
const SOTER_HOST_WHITELIST: &str = "+com.tencent.soter.soterserver";
const PRESTART_ATTEMPTS: u32 = 15;
const PRESTART_RETRY: Duration = Duration::from_secs(2);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
static PRESTART: AtomicBool = AtomicBool::new(false);
/// Set while the prestart thread is still trying, so fast polling stays bounded.
static PRESTART_ACTIVE: AtomicBool = AtomicBool::new(false);

pub(crate) fn identity(pid: i32) -> Option<String> {
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if cmdline.split(|b| *b == 0).next()? != b"com.tencent.soter.soterserver" {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let start = stat.rsplit_once(')')?.1.split_whitespace().nth(19)?;
    Some(format!("{pid}:{start}"))
}

fn socket_context_from_host(context: &str) -> Result<String> {
    let context = context.trim_end_matches(['\0', '\n']);
    let fields: Vec<_> = context.splitn(4, ':').collect();
    if fields.len() != 4
        || fields[0] != "u"
        || fields[1] != "r"
        || !matches!(fields[2], "platform_app" | "system_app")
        || !fields[3].starts_with("s0")
        || (fields[3] != "s0" && !fields[3].starts_with("s0:c"))
        || !fields[3]
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b's' | b'c' | b':' | b',' | b'.'))
    {
        bail!("Unsupported SOTER host security context");
    }
    // Android app MLS categories must match on Unix datagram sendto and on
    // the inherited stream endpoints. Keep the existing system_file type.
    Ok(format!("u:object_r:system_file:{}", fields[3]))
}

pub(crate) fn socket_context(pid: i32) -> Result<String> {
    socket_context_from_host(&fs::read_to_string(format!("/proc/{pid}/attr/current"))?)
}

/// Whether any SOTER host process exists right now.
fn host_running() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
            .is_some_and(|pid| identity(pid).is_some())
    })
}

/// Run one command with a deadline so a stalled helper cannot pin this thread.
fn run_quiet(program: &str, args: &[&str]) -> Option<i32> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + COMMAND_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.code().unwrap_or(-1)),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Err(_) => return None,
        }
    }
}

/// Run one `cmd` invocation, falling back to the `su` domain.
///
/// The module daemon runs in the magisk domain, which servicemanager refuses to
/// hand a binder handle to, so a direct `cmd` returns a failure code there.
fn run_activity_command(args: &[&str]) -> Option<i32> {
    match run_quiet("/system/bin/cmd", args) {
        Some(0) => Some(0),
        direct => {
            let line = format!("/system/bin/cmd {}", args.join(" "));
            for su in ["/system/bin/su", "/data/adb/ksu/bin/su", "/debug_ramdisk/su"] {
                if !Path::new(su).is_file() {
                    continue;
                }
                if run_quiet(su, &["-c", &line]) == Some(0) {
                    return Some(0);
                }
            }
            direct
        }
    }
}

/// Start the SOTER host before a client binds it, once per process.
///
/// The forwarding payload is installed by ptrace, so a host that an application
/// starts through `bindService` is only instrumented after the watcher polls and
/// injects it; the caller's first scan can finish before that. Starting the host
/// here and whitelisting it from background-start restrictions leaves an
/// instrumented host in place before the first client call. Every failure is
/// best effort: without the prestart the watcher still instruments whatever
/// starts the host, exactly as before.
fn prestart_host() {
    if PRESTART.swap(true, Ordering::AcqRel) {
        return;
    }
    PRESTART_ACTIVE.store(true, Ordering::Release);
    std::thread::spawn(|| {
        for attempt in 1..=PRESTART_ATTEMPTS {
            if host_running() {
                log::info!(target: "omk_soter_local", "event=soter path=native_local stage=prestart state=host_running attempt={attempt}");
                PRESTART_ACTIVE.store(false, Ordering::Release);
                return;
            }
            let allow = run_activity_command(&["deviceidle", "whitelist", SOTER_HOST_WHITELIST]);
            let start =
                run_activity_command(&["activity", "start-service", "-n", SOTER_HOST_SERVICE]);
            log::info!(target: "omk_soter_local", "event=soter path=native_local stage=prestart attempt={attempt} allow={allow:?} start={start:?}");
            if start == Some(0) {
                PRESTART_ACTIVE.store(false, Ordering::Release);
                return;
            }
            std::thread::sleep(PRESTART_RETRY);
        }
        log::warn!(target: "omk_soter_local", "event=soter path=native_local stage=prestart state=exhausted attempts={PRESTART_ATTEMPTS}");
        PRESTART_ACTIVE.store(false, Ordering::Release);
    });
}

pub fn run() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("native SOTER supervisor requires root");
    }
    let parent = unsafe { libc::getppid() };
    if parent <= 1 {
        bail!("native SOTER supervisor requires its root helper");
    }
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("cannot bind native supervisor lifetime");
    }
    if unsafe { libc::getppid() } != parent {
        return Ok(());
    }
    // Use the already-existing module binary for the singleton lock. No PID,
    // state, or socket file is created and the settings lock is not held.
    let singleton = fs::File::open(crate::utils::current_exe_path()?)?;
    if unsafe { libc::flock(singleton.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        log::info!(target: "omk_soter_local", "event=soter path=native_local stage=watch state=already_running");
        return Ok(());
    }
    // Refresh the published call counters so the WebUI shows them even before
    // this boot's first SOTER call. The totals loaded from the previous broker
    // are kept, so the counter stays monotonic.
    soter_ta::stats::publish();
    let mut injected = BTreeSet::new();
    let mut last_state = None;
    log::info!(target: "omk_soter_local", "event=soter path=native_local stage=watch state=started");
    loop {
        let mut interval = IDLE_POLL;
        let state = if matches!(soter_ta::bridge::active_config(), Ok(Some(_))) {
            let mut live = BTreeSet::new();
            let mut unsupported = 0;
            for entry in fs::read_dir("/proc")?.flatten() {
                let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok())
                else {
                    continue;
                };
                let Some(id) = identity(pid) else { continue };
                live.insert(id.clone());
                if injected.contains(&id) {
                    continue;
                }
                // The payload is the arm64 binary. Never ptrace a 32-bit app.
                let mut elf = [0; 20];
                if !fs::File::open(format!("/proc/{pid}/exe"))
                    .and_then(|mut f| f.read_exact(&mut elf))
                    .is_ok()
                    || elf[..5] != [0x7f, b'E', b'L', b'F', 2]
                    || u16::from_le_bytes([elf[18], elf[19]]) != 183
                {
                    unsupported += 1;
                    continue;
                }
                let context = socket_context(pid)?;
                let ((auth_root, auth_host), (call_root, call_host)) =
                    kmr_common::selinux::with_sockcreate_con(&context, || {
                        Ok((UnixStream::pair()?, UnixStream::pair()?))
                    })?;
                soter_ta::bridge::serve(auth_root, call_root)?;
                if identity(pid).as_ref() != Some(&id) {
                    log::info!(target: "omk_soter_local", "event=soter path=native_local stage=inject pid={pid} state=host_changed");
                    continue;
                }
                log::info!(target: "omk_soter_local", "event=soter path=native_local stage=inject pid={pid} state=start");
                match crate::inject::inject_soter(
                    Pid::from_raw(pid),
                    [auth_host.as_raw_fd(), call_host.as_raw_fd()],
                ) {
                    Ok(()) => {
                        injected.insert(id);
                        log::info!(target: "omk_soter_local", "event=soter path=native_local stage=inject pid={pid} state=installed");
                    }
                    Err(error) => {
                        log::warn!(target: "omk_soter_local", "event=soter path=native_local stage=inject pid={pid} state=failed error={error:#}")
                    }
                }
            }
            injected.retain(|id| live.contains(id));
            if injected.is_empty() {
                // Poll fast only where the race exists: a host that is already
                // running is instrumented before its first call, and the boot
                // window while the prestart is still starting it stays bounded
                // by the prestart attempts. Everywhere else the idle cadence
                // keeps this loop's /proc scan out of the way.
                if !live.is_empty() || PRESTART_ACTIVE.load(Ordering::Acquire) {
                    interval = FAST_POLL;
                }
                if live.is_empty() {
                    prestart_host();
                }
            }
            if live.is_empty() {
                "waiting_for_soterserver"
            } else if unsupported == live.len() {
                "host_not_arm64_or_unreadable"
            } else if injected.is_empty() {
                "waiting_for_injection"
            } else {
                "host_hooked"
            }
        } else {
            "inactive"
        };
        if last_state != Some(state) {
            log::info!(target: "omk_soter_local", "event=soter path=native_local stage=watch state={state}");
            last_state = Some(state);
        }
        std::thread::sleep(interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_labels_preserve_app_categories() {
        assert_eq!(
            socket_context_from_host("u:r:platform_app:s0:c512,c768\0").unwrap(),
            "u:object_r:system_file:s0:c512,c768"
        );
        assert_eq!(
            socket_context_from_host("u:r:system_app:s0\n").unwrap(),
            "u:object_r:system_file:s0"
        );
        for context in [
            "u:r:untrusted_app:s0:c512,c768",
            "u:r:platform_app",
            "u:r:platform_app:s1",
            "u:r:platform_app:s0\nother",
        ] {
            assert!(socket_context_from_host(context).is_err());
        }
    }
}
