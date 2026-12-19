//! Running a child command with secrets: key narrowing, time limits, and
//! process-group teardown.
//!
//! On Unix, when `enveil run` has to stay alive around the child (`--proxy` or
//! `--for`), the child runs in its own process group. If stdin is a controlling
//! terminal owned by `enveil`, foreground terminal ownership is handed to the
//! child's process group and restored on exit so interactive commands do not
//! hang on `SIGTTIN`. Signals (`SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`) are
//! forwarded to the group, and both normal exit and `--for` expiry tear down
//! every remaining process in the group (`SIGTERM`, then `SIGKILL` after a
//! grace window) before reaping the leader. Waiting with `waitid(..., WNOWAIT)`
//! guarantees the leader's PID — and therefore its process group ID — cannot be
//! recycled before the group is signalled. On non-Unix platforms, `--for`
//! terminates the direct child process only.

use std::collections::BTreeMap;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};

/// Parse `<n>s`, `<n>m` or `<n>h` with `n > 0`.
pub fn parse_duration(input: &str) -> Result<Duration, String> {
    let err = || format!("{input:?} is not <n>s, <n>m or <n>h");
    let input = input.trim();
    let (n, unit) = if let Some(n) = input.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = input.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = input.strip_suffix('h') {
        (n, 3600u64)
    } else {
        return Err(err());
    };
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err());
    }
    let secs = n
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .ok_or_else(err)?;
    if secs == 0 {
        return Err(err());
    }
    Ok(Duration::from_secs(secs))
}

/// Human-readable form of a duration: `10 minutes`, `1 hour`, `90 seconds`.
pub fn spoken(d: Duration) -> String {
    let s = d.as_secs();
    let (n, unit) = if s > 0 && s.is_multiple_of(3600) {
        (s / 3600, "hour")
    } else if s > 0 && s.is_multiple_of(60) {
        (s / 60, "minute")
    } else {
        (s, "second")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// Narrow `available` down to the keys requested in `only`.
///
/// Fails closed if any requested key is absent, naming a case-mismatched key
/// when one exists so a typo is caught before the command runs.
pub fn filter_keys<T>(
    mut available: BTreeMap<String, T>,
    only: &[String],
    where_desc: &str,
) -> Result<BTreeMap<String, T>> {
    let mut selected = BTreeMap::new();
    for raw in only {
        let key = raw.trim();
        if key.is_empty() {
            bail!("--only expects one or more secret key names");
        }
        if selected.contains_key(key) {
            continue;
        }
        if let Some(value) = available.remove(key) {
            selected.insert(key.to_string(), value);
            continue;
        }
        let lower = key.to_ascii_lowercase();
        let hint: Vec<&str> = available
            .keys()
            .filter(|k| k.to_ascii_lowercase() == lower)
            .map(String::as_str)
            .collect();
        match hint.as_slice() {
            [match_key] => bail!(
                "{key} is not in {where_desc} (did you mean {match_key}? key names are case-sensitive)"
            ),
            _ => bail!("{key} is not in {where_desc}"),
        }
    }
    Ok(selected)
}

/// Run `command` inside its own process group (on Unix), enforcing `timeout`
/// and tearing down the whole group when the command exits or times out.
///
/// `after_spawn` runs immediately after the child spawns, so callers can drop
/// plaintext secret buffers from memory before waiting.
///
/// Exit codes:
/// - the child's exit code (or `128 + signal` on Unix)
/// - `123` if tracking the child failed (it may still be running)
/// - `124` if `timeout` elapsed and the command was stopped
/// - `127` if the executable was not found
pub async fn run_supervised(
    command: Command,
    program: String,
    timeout: Option<Duration>,
    after_spawn: impl FnOnce() + Send + 'static,
) -> Result<i32> {
    tokio::task::spawn_blocking(move || run_blocking(command, &program, timeout, after_spawn))
        .await
        .context("waiting for the command")?
}

#[cfg(unix)]
fn run_blocking(
    mut command: Command,
    program: &str,
    timeout: Option<Duration>,
    after_spawn: impl FnOnce(),
) -> Result<i32> {
    use std::os::unix::process::CommandExt;

    command.process_group(0);
    let tty_owner = unix::controlling_tty_owner();
    unix::forward_signals(tty_owner.is_some());
    let child = command.spawn();
    drop(command);
    after_spawn();

    match child {
        Ok(child) => {
            let _tty = tty_owner.and_then(|parent_pgid| {
                unix::TerminalGuard::give_to(child.id() as libc::pid_t, parent_pgid)
            });
            Ok(unix::wait(child, timeout))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("enveil run: {program:?}: no such executable");
            Ok(127)
        }
        Err(e) => Err(e).with_context(|| format!("running {program}")),
    }
}

#[cfg(not(unix))]
fn run_blocking(
    mut command: Command,
    program: &str,
    timeout: Option<Duration>,
    after_spawn: impl FnOnce(),
) -> Result<i32> {
    let child = command.spawn();
    drop(command);
    after_spawn();

    let mut child = match child {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("enveil run: {program:?}: no such executable");
            return Ok(127);
        }
        Err(e) => return Err(e).with_context(|| format!("running {program}")),
    };

    let deadline = timeout.and_then(|d| std::time::Instant::now().checked_add(d));
    loop {
        // Check exit before deadline so a command finishing during the final
        // poll sleep returns its real exit code rather than 124.
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(status
                    .code()
                    .unwrap_or(if status.success() { 0 } else { 1 }));
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("enveil run: lost track of the command, it may still be running: {e}");
                return Ok(123);
            }
        }
        if let Some(d) = deadline
            && std::time::Instant::now() >= d
        {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(t) = timeout {
                eprintln!(
                    "enveil run: time is up ({}): the command was stopped",
                    spoken(t)
                );
            }
            return Ok(124);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
mod unix {
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Child;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::{Duration, Instant};

    use super::spoken;

    #[cfg(not(test))]
    const GRACE: Duration = Duration::from_secs(5);
    #[cfg(test)]
    const GRACE: Duration = Duration::from_secs(1);
    const POLL: Duration = Duration::from_millis(50);

    static PENDING: AtomicI32 = AtomicI32::new(0);

    extern "C" fn on_signal(sig: libc::c_int) {
        PENDING.store(sig, Ordering::Relaxed);
    }

    fn say(message: impl std::fmt::Display) {
        let _ = writeln!(std::io::stderr(), "enveil run: {message}");
    }

    /// If stdin is a TTY whose foreground process group is ours, return our
    /// process group ID so we can hand the foreground terminal to the child
    /// and restore it afterwards.
    pub(super) fn controlling_tty_owner() -> Option<libc::pid_t> {
        // SAFETY: plain POSIX TTY queries on STDIN_FILENO.
        unsafe {
            if libc::isatty(libc::STDIN_FILENO) != 1 {
                return None;
            }
            let fg = libc::tcgetpgrp(libc::STDIN_FILENO);
            let ours = libc::getpgrp();
            (fg > 0 && fg == ours).then_some(ours)
        }
    }

    /// RAII guard that hands foreground TTY ownership to the child's process
    /// group and restores it to `parent_pgid` on drop.
    pub(super) struct TerminalGuard {
        parent_pgid: libc::pid_t,
    }

    impl TerminalGuard {
        pub(super) fn give_to(child_pgid: libc::pid_t, parent_pgid: libc::pid_t) -> Option<Self> {
            // Ignore SIGTTOU/SIGTTIN in the supervisor while switching foreground
            // groups; exec resets signal dispositions to default in the child.
            // SAFETY: standard POSIX terminal group handoff.
            unsafe {
                libc::signal(libc::SIGTTOU, libc::SIG_IGN);
                libc::signal(libc::SIGTTIN, libc::SIG_IGN);
                if libc::tcsetpgrp(libc::STDIN_FILENO, child_pgid) == 0 {
                    Some(Self { parent_pgid })
                } else {
                    None
                }
            }
        }
    }

    impl Drop for TerminalGuard {
        fn drop(&mut self) {
            // SAFETY: restores the original foreground process group.
            unsafe {
                let _ = libc::tcsetpgrp(libc::STDIN_FILENO, self.parent_pgid);
            }
        }
    }

    /// Note `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` so [`wait`] forwards
    /// them to the child's process group instead of leaving the child orphaned.
    /// When the child owns the foreground terminal (`interactive`), Ctrl-C
    /// delivers `SIGINT` directly to the child's group, so the supervisor only
    /// survives it rather than forwarding a second copy.
    pub(super) fn forward_signals(interactive: bool) {
        PENDING.store(0, Ordering::Relaxed);
        let handler = on_signal as *const () as libc::sighandler_t;
        // SAFETY: `on_signal` only writes to an `AtomicI32`.
        unsafe {
            if interactive {
                libc::signal(libc::SIGINT, libc::SIG_IGN);
            } else {
                libc::signal(libc::SIGINT, handler);
            }
            for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
                libc::signal(sig, handler);
            }
        }
    }

    /// Whether `pid` has exited, without reaping it so its PID/PGID cannot be
    /// reused before the rest of its process group is signalled.
    fn exited(pid: libc::pid_t) -> std::io::Result<bool> {
        loop {
            // SAFETY: a zeroed `siginfo_t` is valid; `waitid` fills it.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
            // SAFETY: plain syscall with a valid out pointer.
            if unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) } == 0 {
                // SAFETY: filled by `waitid` (0 when nothing has changed).
                return Ok(unsafe { info.si_pid() } != 0);
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// Signal the process group `-pid`; returns whether any live process was reached.
    fn signal_group(pid: libc::pid_t, sig: libc::c_int) -> bool {
        // SAFETY: `pid` is our unreaped child's process group id.
        unsafe { libc::kill(-pid, sig) == 0 }
    }

    /// Whether any live process other than the unreaped leader `pid` still
    /// belongs to process group `pid`.
    ///
    /// On macOS, `kill(-pid, 0)` already fails with `ESRCH` once only the
    /// zombie leader remains. On Linux, `kill(-pid, 0)` still succeeds for the
    /// zombie leader, so we inspect `/proc` to avoid waiting the full 5-second
    /// grace period after every normal exit.
    fn has_live_descendants(pid: libc::pid_t) -> bool {
        #[cfg(target_os = "linux")]
        {
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    let Ok(other) = entry.file_name().to_string_lossy().parse::<libc::pid_t>()
                    else {
                        continue;
                    };
                    if other == pid {
                        continue;
                    }
                    let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                        continue;
                    };
                    // Format: `<pid> (<comm>) <state> <ppid> <pgrp> ...`
                    let Some((_, rest)) = stat.rsplit_once(')') else {
                        continue;
                    };
                    let mut fields = rest.split_whitespace();
                    let Some(state) = fields.next() else {
                        continue;
                    };
                    let _ppid = fields.next();
                    let Some(pgrp) = fields.next().and_then(|s| s.parse::<libc::pid_t>().ok())
                    else {
                        continue;
                    };
                    if pgrp == pid && state != "Z" {
                        return true;
                    }
                }
                return false;
            }
        }
        signal_group(pid, 0)
    }

    /// Stop the whole process group and the leader itself (`SIGTERM`, then
    /// `SIGKILL` after [`GRACE`] if anything is still alive), reaping last.
    fn stop(child: &mut Child) -> std::io::Result<std::process::ExitStatus> {
        let pid = child.id() as libc::pid_t;
        let send = |sig| {
            signal_group(pid, sig);
            // Also signal the leader directly in case it moved to another group.
            // SAFETY: `pid` is our unreaped child.
            unsafe { libc::kill(pid, sig) };
        };
        let end = Instant::now() + GRACE;
        send(libc::SIGTERM);
        while Instant::now() < end {
            if exited(pid)? && !has_live_descendants(pid) {
                return child.wait();
            }
            std::thread::sleep(POLL);
        }
        send(libc::SIGKILL);
        child.wait()
    }

    pub(super) fn wait(mut child: Child, timeout: Option<Duration>) -> i32 {
        let pid = child.id() as libc::pid_t;
        let lost = |e: std::io::Error| {
            say(format!(
                "lost track of the command, it may still be running: {e}"
            ));
            123
        };
        let deadline = timeout.and_then(|d| Instant::now().checked_add(d));
        loop {
            // Check exit before deadline so a command that finished during the
            // final polling sleep keeps its real exit status instead of 124.
            match exited(pid) {
                Ok(true) => {
                    return match stop(&mut child) {
                        Ok(status) => status
                            .code()
                            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
                        Err(e) => lost(e),
                    };
                }
                Ok(false) => {}
                Err(e) => return lost(e),
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            match PENDING.swap(0, Ordering::Relaxed) {
                0 => {}
                sig => {
                    signal_group(pid, sig);
                }
            }
            let sleep = deadline.map_or(POLL, |d| {
                POLL.min(d.saturating_duration_since(Instant::now()))
            });
            std::thread::sleep(sleep);
        }
        if let Err(e) = stop(&mut child) {
            return lost(e);
        }
        if let Some(limit) = timeout {
            say(format!(
                "time is up ({}): the command was stopped",
                spoken(limit)
            ));
        }
        124
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_positive_durations_and_speaks_them() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("10m"), Ok(Duration::from_secs(600)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_secs(7200)));
        for bad in [
            "",
            "10",
            "m",
            "0s",
            "0m",
            "-5m",
            "+5m",
            "1.5h",
            "10 m",
            "1d",
            "99999999999999999999h",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
        assert_eq!(spoken(Duration::from_secs(600)), "10 minutes");
        assert_eq!(spoken(Duration::from_secs(3600)), "1 hour");
        assert_eq!(spoken(Duration::from_secs(90)), "90 seconds");
    }

    #[test]
    fn filter_keys_selects_only_requested_keys_and_hints_on_case_mismatch() {
        let map = || {
            BTreeMap::from([
                ("STRIPE_KEY".to_string(), "sk_1".to_string()),
                ("DATABASE_URL".to_string(), "postgres://".to_string()),
            ])
        };
        let filtered = filter_keys(map(), &["STRIPE_KEY".into()], "app/dev").unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered["STRIPE_KEY"], "sk_1");

        // Duplicates collapse cleanly.
        let dup = filter_keys(
            map(),
            &["STRIPE_KEY".into(), "STRIPE_KEY".into()],
            "app/dev",
        )
        .unwrap();
        assert_eq!(dup.len(), 1);

        // Missing key with a case-only match gives a hint.
        let err = filter_keys(map(), &["stripe_key".into()], "app/dev").unwrap_err();
        assert!(err.to_string().contains("STRIPE_KEY"), "{err}");

        // Completely absent key fails closed.
        let err = filter_keys(map(), &["NOPE".into()], "app/dev").unwrap_err();
        assert!(err.to_string().contains("NOPE"), "{err}");
    }

    #[cfg(unix)]
    mod unix_tests {
        use super::*;
        use std::path::Path;
        use std::time::Instant;
        use tokio::sync::{Mutex, MutexGuard};

        /// Tests that install signal handlers serialize on one async lock.
        async fn serial() -> MutexGuard<'static, ()> {
            static LOCK: Mutex<()> = Mutex::const_new(());
            LOCK.lock().await
        }

        fn alive(pid: libc::pid_t) -> bool {
            // A killed orphan stays a zombie where PID 1 does not reap, as in
            // containers without an init.
            if std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| s.contains(") Z "))
            {
                return false;
            }
            // SAFETY: signal 0 checks process existence.
            unsafe { libc::kill(pid, 0) == 0 }
        }

        fn gone(pid: libc::pid_t) -> bool {
            let end = Instant::now() + Duration::from_secs(3);
            while alive(pid) && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(25));
            }
            !alive(pid)
        }

        fn read_pid(path: &Path) -> libc::pid_t {
            let end = Instant::now() + Duration::from_secs(3);
            loop {
                if let Ok(s) = std::fs::read_to_string(path)
                    && let Ok(pid) = s.trim().parse()
                {
                    return pid;
                }
                assert!(Instant::now() < end, "pid file never appeared");
                std::thread::sleep(Duration::from_millis(25));
            }
        }

        #[tokio::test]
        async fn propagates_child_exit_code_and_returns_127_for_missing_binary() {
            let _s = serial().await;
            let mut cmd = Command::new("sh");
            cmd.args(["-c", "exit 7"]);
            let code = run_supervised(cmd, "sh".into(), Some(Duration::from_secs(10)), || {})
                .await
                .unwrap();
            assert_eq!(code, 7);

            let missing = Command::new("definitely-not-a-real-enveil-binary");
            let code = run_supervised(
                missing,
                "definitely-not-a-real-enveil-binary".into(),
                None,
                || {},
            )
            .await
            .unwrap();
            assert_eq!(code, 127);
        }

        #[tokio::test]
        async fn timeout_stops_the_whole_process_group_and_exits_124() {
            let _s = serial().await;
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("child.pid");
            let script = format!("sleep 30 & echo $! > {}; wait", pid_file.display());
            let mut cmd = Command::new("sh");
            cmd.args(["-c", &script]);
            let code = run_supervised(cmd, "sh".into(), Some(Duration::from_millis(300)), || {})
                .await
                .unwrap();
            assert_eq!(code, 124);
            let grandchild = read_pid(&pid_file);
            assert!(gone(grandchild), "grandchild {grandchild} survived timeout");
        }

        #[tokio::test]
        async fn exiting_command_tears_down_background_helpers_in_its_group() {
            let _s = serial().await;
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("bg.pid");
            let script = format!("sleep 30 & echo $! > {}; exit 0", pid_file.display());
            let mut cmd = Command::new("sh");
            cmd.args(["-c", &script]);
            let code = run_supervised(cmd, "sh".into(), None, || {}).await.unwrap();
            assert_eq!(code, 0);
            let helper = read_pid(&pid_file);
            assert!(gone(helper), "background helper {helper} survived exit");
        }
    }
}
