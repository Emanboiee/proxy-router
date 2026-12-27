//! Live controller bridge for the dashboard tray.
//!
//! The dashboard previously read a build-time fixture (`include_str!` of
//! `src/status.json`), so its tray could only ever show the preview state and
//! sat on "disconnected" while the router was up.  This module shells out to
//! the real controller with the same pinned interpreter the launchd tray uses
//! and maps the payload onto the four tray states.
//!
//! Issue: Emanboiee/proxy-router#144.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde_json::Value;

#[cfg(target_os = "macos")]
const COMMON_PYTHON_PATHS: &[&str] = &[
    "/opt/homebrew/bin/python3",
    "/usr/local/bin/python3",
    "/opt/local/bin/python3",
    "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
    "/usr/bin/python3",
];
#[cfg(not(target_os = "macos"))]
const COMMON_PYTHON_PATHS: &[&str] = &[];

/// Hide child console windows on Windows GUI builds (`CREATE_NO_WINDOW`).
pub fn hide_window(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}

/// Resolve the installed router first, while retaining explicit overrides and
/// the old source-checkout layout for development.
///
/// Caches resolved existing roots keyed by the relevant environment variables
/// so routine polls do not repeat filesystem probes on every call.
pub fn router_root() -> PathBuf {
    static CACHE: OnceLock<Mutex<Option<(Vec<Option<OsString>>, PathBuf)>>> = OnceLock::new();
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    let local_appdata = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
    } else {
        None
    };
    let override_root = std::env::var_os("PROXY_ROUTER_ROOT");
    let key = vec![home.clone(), local_appdata.clone(), override_root.clone()];

    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((cached_key, cached_root)) = guard.as_ref() {
            if *cached_key == key && controller_path(cached_root).is_file() {
                return cached_root.clone();
            }
        }
    }

    let home_path = home.map(PathBuf::from).unwrap_or_default();
    #[cfg(windows)]
    let resolved = windows_router_root_for(
        &home_path,
        local_appdata.as_deref(),
        override_root.as_deref(),
    );
    #[cfg(not(windows))]
    let resolved = router_root_for(&home_path, override_root.as_deref());

    if controller_path(&resolved).is_file() {
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((key, resolved.clone()));
        }
    }
    resolved
}

fn windows_router_root_for(home: &Path, local_appdata: Option<&OsStr>, override_root: Option<&OsStr>) -> PathBuf {
    if let Some(root) = override_root.filter(|value| !value.to_string_lossy().trim().is_empty()) {
        return PathBuf::from(root);
    }
    let base = local_appdata.filter(|value| !value.to_string_lossy().trim().is_empty())
        .map(PathBuf::from).unwrap_or_else(|| home.join("AppData/Local"));
    let installed = base.join("proxy-router");
    if controller_path(&installed).is_file() { return installed; }
    let development = home.join("proxy-router");
    if controller_path(&development).is_file() { return development; }
    installed
}

#[cfg(windows)]
const PYTHON_NAMES: &[&str] = &["python.exe", "python3.exe"];
#[cfg(not(windows))]
const PYTHON_NAMES: &[&str] = &["python3"];

fn router_root_for(home: &Path, override_root: Option<&OsStr>) -> PathBuf {
    if let Some(root) = override_root {
        if !root.to_string_lossy().trim().is_empty() {
            return PathBuf::from(root);
        }
    }

    let installed = home.join(".local/share/proxy-router");
    if controller_path(&installed).is_file() {
        return installed;
    }

    let development = home.join("proxy-router");
    if controller_path(&development).is_file() {
        return development;
    }

    // Keep the documented install location in the error path so the dashboard
    // points to the expected runtime when it has not been installed yet.
    installed
}

/// Discover Python for packaged GUI launches, where shell startup PATH edits
/// are not inherited. The explicit environment override remains authoritative.
///
/// Caches the resolved executable keyed by `(PROXY_ROUTER_PYTHON, PATH)` so
/// Windows GUI polls do not re-stat dozens of PATH directories per call.
pub fn router_python() -> PathBuf {
    static CACHE: OnceLock<Mutex<Option<(Option<OsString>, Option<OsString>, PathBuf)>>> =
        OnceLock::new();
    let override_python = std::env::var_os("PROXY_ROUTER_PYTHON");
    let search_path = std::env::var_os("PATH");
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((cached_override, cached_path, cached_bin)) = guard.as_ref() {
            if *cached_override == override_python
                && *cached_path == search_path
                && (cached_bin.components().count() == 1 || is_executable_file(cached_bin))
            {
                return cached_bin.clone();
            }
        }
    }
    let resolved = router_python_for(override_python.as_deref(), search_path.as_deref());
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((override_python, search_path, resolved.clone()));
    }
    resolved
}

fn router_python_for(override_python: Option<&OsStr>, search_path: Option<&OsStr>) -> PathBuf {
    router_python_with_paths(override_python, search_path, COMMON_PYTHON_PATHS)
}

fn is_windows_apps_dir(directory: &Path) -> bool {
    let normalized = directory
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    normalized.ends_with("/microsoft/windowsapps") || normalized == "microsoft/windowsapps"
}

#[cfg(windows)]
fn windows_common_python_candidates() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Programs").join("Python"));
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        roots.push(PathBuf::from(pf));
    }
    let mut candidates = Vec::new();
    for base in roots {
        let Ok(entries) = fs::read_dir(base) else {
            continue;
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_dir()
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.to_ascii_lowercase().starts_with("python3"))
            })
            .collect();
        // Prefer the newest Python 3.x installation.
        dirs.sort();
        dirs.reverse();
        for dir in dirs {
            let exe = dir.join("python.exe");
            if is_executable_file(&exe) {
                candidates.push(exe);
            }
        }
    }
    candidates
}

fn router_python_with_paths(
    override_python: Option<&OsStr>,
    search_path: Option<&OsStr>,
    common_paths: &[&str],
) -> PathBuf {
    if let Some(python) = override_python {
        if !python.to_string_lossy().trim().is_empty() {
            return PathBuf::from(python);
        }
    }

    let directories: Vec<PathBuf> = search_path
        .map(std::env::split_paths)
        .into_iter()
        .flatten()
        .collect();

    for directory in directories
        .iter()
        .filter(|directory| !is_system_bin(directory) && !is_windows_apps_dir(directory))
    {
        for name in PYTHON_NAMES {
            let candidate = directory.join(name);
            if is_executable_file(&candidate) {
                return candidate;
            }
        }
    }

    for candidate in common_paths {
        let candidate = Path::new(candidate);
        if is_executable_file(candidate) {
            return candidate.to_path_buf();
        }
    }

    #[cfg(windows)]
    {
        if let Some(candidate) = windows_common_python_candidates().into_iter().next() {
            return candidate;
        }
    }

    for directory in directories
        .iter()
        .filter(|directory| is_system_bin(directory))
    {
        for name in PYTHON_NAMES {
            let candidate = directory.join(name);
            if is_executable_file(&candidate) {
                return candidate;
            }
        }
    }

    // Let Command perform its usual PATH lookup and return its normal spawn
    // error when no Python installation is available.
    PathBuf::from(PYTHON_NAMES[0])
}

fn is_system_bin(directory: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(
            directory.to_str(),
            Some("/usr/bin" | "/bin" | "/usr/sbin" | "/sbin")
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = directory;
        false
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        // Reject 0-byte Windows App Execution Alias stubs even if copied or symlinked.
        metadata.len() > 0
    }
}

pub fn controller_path(root: &Path) -> PathBuf {
    root.join("router.py")
}

/// Run a controller subcommand and return trimmed stdout.
pub fn run_controller(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = run_controller_raw(root, args, CONTROLLER_TIMEOUT)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("controller exited {}", output.status)
        } else {
            format!("controller exited {}: {detail}", output.status)
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Parse `router.py status --json`.
pub fn live_status(root: &Path) -> Result<Value, String> {
    land_status(root, &["status", "--json"])
}

/// Parse `router.py status --json --fast` (no elevation/launchd probes).
///
/// Routine polls use this: the skipped probes spawn `sudo -n` and `launchctl`,
/// they cannot change between healthy polls, and neither the tray state nor
/// the dashboard reads them - so they were pure latency on the poll path.
/// They *can* matter on a down reading (a helper-managed TUN engine is
/// invisible without them), so callers re-verify transitions with
/// [`needs_full_recheck`] and [`live_status`].
pub fn live_status_fast(root: &Path) -> Result<Value, String> {
    land_status(root, &["status", "--json", "--fast"])
}

fn land_status(root: &Path, args: &[&str]) -> Result<Value, String> {
    // `status --json` exits 1 while the engine is down but still prints the
    // full JSON document; the exit code alone must not discard real state.
    let out = run_controller_allow_nonzero(root, args)?;
    serde_json::from_str::<Value>(&out)
        .map_err(|error| format!("invalid controller status: {error}"))
}

/// Run a controller subcommand and return stdout even on a non-zero exit.
///
/// Read-only JSON commands exit non-zero for legitimate states: `status --json`
/// exits 1 while the engine is down and `network-status --json` exits 1 when
/// Wi-Fi is unavailable. Treating those as failures would discard real data.
pub fn run_controller_allow_nonzero(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = run_controller_raw(root, args, CONTROLLER_TIMEOUT)?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Ceiling for one controller invocation. A hung router.py must not wedge the
/// tray poll thread or a Tauri command thread forever; the stateful commands
/// all finish well inside this on a cold laptop.
const CONTROLLER_TIMEOUT: Duration = Duration::from_secs(30);

fn run_controller_raw(
    root: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    run_controller_with_python(root, args, timeout, &router_python())
}

fn run_controller_with_python(
    root: &Path,
    args: &[&str],
    timeout: Duration,
    python: impl AsRef<std::ffi::OsStr>,
) -> Result<std::process::Output, String> {
    let script = controller_path(root);
    if !script.is_file() {
        return Err(format!("controller not found: {}", script.display()));
    }
    let mut command = Command::new(python);
    // Running `python3 router.py` as __main__ skips __pycache__/router.*.pyc
    // and re-parses all ~8K lines from source on every poll (~40ms on macOS,
    // ~150ms on Windows). When the full runtime modules are present, invoke
    // through cached bytecode modules using static -c shims (all args remain
    // OS argv entries, never interpolated into Python source).
    if root.join("config_schema.py").is_file() {
        let is_fast_dashboard = args.len() == 2
            && args[0] == "dashboard"
            && matches!(args[1], "state" | "exit-map" | "geo-lookup")
            && root.join("dashboard_profile_manager.py").is_file();
        let is_fast_network = !args.is_empty()
            && matches!(args[0], "network-status" | "network-preset")
            && root.join("network_control.py").is_file();
        if is_fast_dashboard {
            command
                .args([
                    "-c",
                    "import sys, config_schema, dashboard_profile_manager; from pathlib import Path; from types import SimpleNamespace; raise SystemExit(dashboard_profile_manager.run_cli(config_schema.runtime_root(Path(sys.argv[1]).resolve().parent.resolve()), SimpleNamespace(dashboard_action=sys.argv[3])))",
                ])
                .arg(&script)
                .args(args);
        } else if is_fast_network {
            command
                .args([
                    "-c",
                    "import sys, config_schema, network_control; from pathlib import Path; rc = network_control.run_fast_cli(config_schema.runtime_root(Path(sys.argv[1]).resolve().parent.resolve()), sys.argv[2:]); sys.exit(rc) if rc is not None else None; import router; sys.argv = sys.argv[1:]; raise SystemExit(router.main())",
                ])
                .arg(&script)
                .args(args);
        } else {
            command
                .args([
                    "-c",
                    "import sys, router; sys.argv = sys.argv[1:]; raise SystemExit(router.main())",
                ])
                .arg(&script)
                .args(args);
        }
    } else {
        command.arg(&script).args(args);
    }
    command
        .current_dir(root)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    hide_window(&mut command);
    let mut child = command.spawn()
        .map_err(|error| format!("could not run controller: {error}"))?;
    let stdout_reader = child.stdout.take().map(read_pipe);
    let stderr_reader = child.stderr.take().map(read_pipe);
    let deadline = std::time::Instant::now() + timeout;
    let timed_out = || format!("controller timed out after {}ms: {}",
                               timeout.as_millis(), args.join(" "));
    let result = (|| {
        // Short adaptive backoff keeps fast commands from paying a full
        // 15.6ms Windows timer tick per try_wait() poll.
        let mut poll_ms: u64 = 1;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let stdout = finish_pipe_reader(stdout_reader, deadline)?;
                    let stderr = finish_pipe_reader(stderr_reader, deadline)?;
                    return Ok(std::process::Output { status, stdout, stderr });
                }
                Ok(None) => {}
                Err(error) => return Err(format!("could not run controller: {error}")),
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(timed_out());
            }
            std::thread::sleep(remaining.min(Duration::from_millis(poll_ms)));
            poll_ms = (poll_ms * 2).min(10);
        }
    })();
    if result.is_err() {
        terminate_controller(child);
    }
    result
}

type PipeReader = std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>;

fn read_pipe<R: std::io::Read + Send + 'static>(mut stream: R) -> PipeReader {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut output = Vec::new();
        let result = stream.read_to_end(&mut output).map(|_| output);
        let _ = sender.send(result);
    });
    receiver
}

fn finish_pipe_reader(
    reader: Option<PipeReader>,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, String> {
    let Some(reader) = reader else { return Ok(Vec::new()); };
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    match reader.recv_timeout(remaining) {
        Ok(result) => result.map_err(|error| format!("could not read controller output: {error}")),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) =>
            Err("controller timed out while draining output".to_string()),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) =>
            Err("controller output reader stopped".to_string()),
    }
}

fn terminate_controller(mut child: std::process::Child) {
    // Children inheriting pipes must die too. Reaping never extends the caller's
    // deadline; pipe readers finish independently once the group closes them.
    #[cfg(unix)]
    {
        extern "C" { fn kill(pid: i32, signal: i32) -> i32; }
        unsafe { kill(-(child.id() as i32), 9); }
    }
    #[cfg(windows)]
    {
        // Kill the entire Windows process tree so grandchildren (sing-box, netsh,
        // curl) cannot keep inherited stdout/stderr pipes open after a timeout.
        let pid = child.id().to_string();
        let mut kill_tree = Command::new("taskkill");
        kill_tree
            .args(["/PID", &pid, "/T", "/F"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        hide_window(&mut kill_tree);
        let _ = kill_tree.spawn();
    }
    let _ = child.kill();
    std::thread::spawn(move || { let _ = child.wait(); });
}

/// Parse a read-only JSON subcommand's stdout.
pub fn json_command(root: &Path, args: &[&str]) -> Result<Value, String> {
    let out = run_controller_allow_nonzero(root, args)?;
    serde_json::from_str::<Value>(&out)
        .map_err(|error| format!("invalid JSON from {args:?}: {error}"))
}

/// A nested transport flag that is not explicitly healthy counts as degraded,
/// but an absent/unknown field must not (the CLI omits some paths).
fn flag_needs_attention(status: &Value, key: &str) -> bool {
    match status
        .get(key)
        .and_then(|section| section.get("status"))
        .and_then(Value::as_str)
    {
        Some(value) => !matches!(value, "ok" | "skipped" | "unknown"),
        None => false,
    }
}

/// Map a status payload onto the tray's four visual states.
pub fn connection_state(status: &Value) -> &'static str {
    let error = status
        .get("error")
        .and_then(Value::as_str)
        .map(|text| !text.trim().is_empty())
        .unwrap_or(false);
    if error {
        return "failed";
    }
    let up = status.get("up").and_then(Value::as_bool).unwrap_or(false);
    if !up {
        // A foreign process answering the proxy port is not OUR healthy engine
        // (up stays false), but it is not "disconnected" either — the listener
        // is reachable. Surface the existing "degraded" tray state so the UI
        // stops claiming nothing is there while traffic actually flows.
        let listener = status
            .get("proxy_listener")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return if listener { "degraded" } else { "disconnected" };
    }
    let degraded_lanes = status
        .get("degraded_lanes")
        .and_then(Value::as_array)
        .map(|lanes| !lanes.is_empty())
        .unwrap_or(false);
    if degraded_lanes || flag_needs_attention(status, "system_proxy") {
        return "degraded";
    }
    let network = status.get("network");
    let fresh = network.and_then(|value| value.get("stale")).and_then(Value::as_bool) == Some(false);
    let network_status = network.and_then(|value| value.get("status")).and_then(Value::as_str);
    let proxy_status = status.get("system_proxy").and_then(|value| value.get("status")).and_then(Value::as_str);
    if !fresh || matches!(network_status, None | Some("unknown" | "skipped"))
        || !matches!(proxy_status, Some("ok" | "skipped")) {
        return "stale";
    }
    if flag_needs_attention(status, "network") {
        return "degraded";
    }
    "connected"
}

/// #177: refine an unverified ("stale") verdict to "connecting" while the
/// bounded background network check is in flight, so a fresh connect shows
/// Connecting… instead of "Status is out of date". Every other state is left
/// untouched: a healthy or degraded reading never becomes connecting.
pub fn post_connect_state(base: &'static str, connecting: bool) -> &'static str {
    if connecting && base == "stale" {
        "connecting"
    } else {
        base
    }
}

/// Tray state for a status fetch, so a dead controller is visible as failed
/// rather than silently frozen on the last good value.
pub fn state_for_result(result: &Result<Value, String>) -> &'static str {
    match result {
        Ok(status) => connection_state(status),
        Err(_) => "failed",
    }
}

/// Whether a status payload reports a live, error-free engine.
///
/// This is the value the tray remembers between polls; a payload with a
/// non-empty `error` is never "up" even when it also carries `up: true`.
pub fn seen_up(status: &Value) -> bool {
    let error = status
        .get("error")
        .and_then(Value::as_str)
        .map(|text| !text.trim().is_empty())
        .unwrap_or(false);
    !error && status.get("up").and_then(Value::as_bool).unwrap_or(false)
}

/// Whether a fast reading must be re-verified through the full status.
///
/// `--fast` skips the elevation/launchd probes, so it cannot see a
/// helper-managed TUN engine (its PID lives in the root-owned helper state
/// dir). Mirroring the Python tray, the expensive probe runs on a down/error
/// reading only when the previous reading was up - plus once on the first
/// reading when it is already down, so a helper-managed engine is not
/// misreported at launch. Steady-state down polls stay on the fast path.
///
/// `last_seen_up` is `None` before the first reading.
pub fn needs_full_recheck(status: &Value, last_seen_up: Option<bool>) -> bool {
    !seen_up(status) && last_seen_up != Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestControllerRoot(PathBuf);

    impl TestControllerRoot {
        fn new(script: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock before unix epoch")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "proxy-router-controller-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("create temporary controller root");
            fs::write(root.join("router.py"), script).expect("write temporary controller");
            Self(root)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestControllerRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn captured_status() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/router-status-proxy.json"))
            .expect("captured router status fixture")
    }

    #[test]
    fn captured_real_status_schema_is_connected() {
        let status = captured_status();
        assert_eq!(status["system_proxy"]["status"], "ok");
        assert_eq!(status["network"]["status"], "ok");
        assert_eq!(connection_state(&status), "connected");
    }

    #[test]
    fn nested_system_proxy_mismatch_is_degraded() {
        let mut status = captured_status();
        status["system_proxy"]["status"] = json!("mismatch");
        assert_eq!(connection_state(&status), "degraded");
    }

    #[test]
    fn nested_network_failure_is_degraded() {
        let mut status = captured_status();
        status["network"]["status"] = json!("unavailable");
        assert_eq!(connection_state(&status), "degraded");
    }

    #[test]
    fn parked_lane_is_degraded() {
        let mut status = captured_status();
        status["degraded_lanes"] = json!([{"lane": "school"}]);
        assert_eq!(connection_state(&status), "degraded");
    }

    #[test]
    fn unknown_or_missing_flags_report_unverified_connectivity() {
        let status = json!({
            "up": true,
            "mode": "proxy",
            "degraded_lanes": [],
            "system_proxy": {"status": "unknown"},
            "network": {"status": "unknown"}
        });
        assert_eq!(connection_state(&status), "stale");
        assert_eq!(
            connection_state(&json!({"up": true, "mode": "proxy"})),
            "stale"
        );
    }

    #[test]
    fn tunnel_down_is_disconnected() {
        let status = json!({"up": false, "mode": "proxy", "error": null});
        assert_eq!(connection_state(&status), "disconnected");
    }

    #[test]
    fn listening_foreign_engine_is_degraded_not_disconnected() {
        let status = json!({
            "up": false,
            "mode": "proxy",
            "error": null,
            "proxy_listener": true,
            "state": "proxy listener answering on 127.0.0.1:2080 (not our engine)"
        });
        assert_eq!(connection_state(&status), "degraded");
    }

    #[test]
    fn connecting_only_refines_an_unverified_reading() {
        assert_eq!(post_connect_state("stale", true), "connecting");
        assert_eq!(post_connect_state("stale", false), "stale");
        assert_eq!(post_connect_state("connected", true), "connected");
        assert_eq!(post_connect_state("degraded", true), "degraded");
        assert_eq!(post_connect_state("disconnected", true), "disconnected");
    }

    #[test]
    fn stale_success_does_not_claim_current_connectivity() {
        let mut status = captured_status();
        status["network"]["stale"] = json!(true);
        assert_eq!(connection_state(&status), "stale");
        status["network"]["status"] = json!("unavailable");
        assert_eq!(connection_state(&status), "stale");
        status["network"]["stale"] = json!(false);
        assert_eq!(connection_state(&status), "degraded");
    }

    #[test]
    fn skipped_check_does_not_claim_routed_connectivity() {
        let mut status = captured_status();
        status["network"]["status"] = json!("skipped");
        status["network"]["stale"] = json!(false);
        assert_eq!(connection_state(&status), "stale");
    }

    #[test]
    fn controller_error_is_failed() {
        let status = json!({"up": true, "error": "status parse failed"});
        assert_eq!(connection_state(&status), "failed");
    }

    #[test]
    fn unreachable_controller_is_failed_not_stale() {
        let result: Result<Value, String> = Err("controller not found".to_string());
        assert_eq!(state_for_result(&result), "failed");
        let ok: Result<Value, String> = Ok(captured_status());
        assert_eq!(state_for_result(&ok), "connected");
    }

    #[test]
    fn down_reading_after_up_is_rechecked_but_steady_down_is_not() {
        let up = json!({"up": true});
        let down = json!({"up": false, "mode": "proxy", "error": null});
        let error = json!({"up": true, "error": "status parse failed"});

        assert!(seen_up(&up));
        assert!(!seen_up(&down));
        assert!(!seen_up(&error));

        // First reading is already down: verify once so a helper-managed TUN
        // engine is visible at launch.
        assert!(needs_full_recheck(&down, None));
        // An up -> down transition verifies.
        assert!(needs_full_recheck(&down, Some(true)));
        // Steady-state down stays on the fast path.
        assert!(!needs_full_recheck(&down, Some(false)));
        // An error after up verifies; an error while already down does not.
        assert!(needs_full_recheck(&error, Some(true)));
        assert!(!needs_full_recheck(&error, Some(false)));
        // An up reading never needs the expensive probe.
        assert!(!needs_full_recheck(&up, None));
        assert!(!needs_full_recheck(&up, Some(false)));
    }

    #[test]
    fn missing_controller_path_is_an_error() {
        let root = std::path::Path::new("/nonexistent-proxy-router-root");
        assert!(run_controller(root, &["status", "--json"]).is_err());
        assert!(live_status(root).is_err());
    }

    fn temporary_home(label: &str) -> PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "proxy-router-dashboard-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn write_controller(root: &Path) {
        std::fs::create_dir_all(root).expect("create fixture root");
        std::fs::write(controller_path(root), "# fixture").expect("write fixture controller");
    }

    #[test]
    fn windows_root_matches_powershell_installer_and_preserves_override() {
        let home = temporary_home("windows-root");
        let local = home.join("custom-local-appdata");
        let installed = local.join("proxy-router");
        write_controller(&installed);
        assert_eq!(windows_router_root_for(&home, Some(local.as_os_str()), None), installed);
        let custom = home.join("override");
        assert_eq!(windows_router_root_for(&home, Some(local.as_os_str()), Some(custom.as_os_str())), custom);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn windows_root_uses_userprofile_appdata_when_environment_is_missing() {
        let home = temporary_home("windows-fallback");
        assert_eq!(windows_router_root_for(&home, None, None), home.join("AppData/Local/proxy-router"));
    }

    #[test]
    fn router_root_prefers_installer_managed_runtime() {
        let home = temporary_home("installed-root");
        let installed = home.join(".local/share/proxy-router");
        let development = home.join("proxy-router");
        write_controller(&installed);
        write_controller(&development);

        assert_eq!(router_root_for(&home, None), installed);

        std::fs::remove_dir_all(home).expect("remove fixture home");
    }

    #[test]
    fn router_root_falls_back_to_existing_development_checkout() {
        let home = temporary_home("development-root");
        let development = home.join("proxy-router");
        write_controller(&development);

        assert_eq!(router_root_for(&home, None), development);

        std::fs::remove_dir_all(home).expect("remove fixture home");
    }

    #[test]
    fn router_root_keeps_explicit_override() {
        let home = temporary_home("override-root");
        let override_root = home.join("custom-runtime");

        assert_eq!(
            router_root_for(&home, Some(override_root.as_os_str())),
            override_root
        );

        std::fs::remove_dir_all(home).unwrap_or(());
    }

    #[test]
    fn router_root_defaults_to_installer_prefix_when_uninstalled() {
        let home = temporary_home("missing-root");
        let installed = home.join(".local/share/proxy-router");

        assert_eq!(router_root_for(&home, None), installed);

        std::fs::remove_dir_all(home).unwrap_or(());
    }

    #[test]
    fn controller_drains_large_stdout_and_stderr_concurrently() {
        let root = TestControllerRoot::new(
            "import sys\nsys.stdout.write('out' * 131072)\nsys.stdout.flush()\nsys.stderr.write('err' * 131072)\nsys.stderr.flush()\n",
        );
        let output =
            run_controller_with_python(root.path(), &[], Duration::from_secs(10), router_python())
                .expect("controller completes after writing beyond both pipe capacities");

        assert!(output.status.success());
        assert_eq!(output.stdout, b"out".repeat(131072));
        assert_eq!(output.stderr, b"err".repeat(131072));
    }

    #[cfg(unix)]
    #[test]
    fn inherited_pipes_cannot_extend_controller_deadline() {
        for parent_waits in [false, true] {
            let wait = if parent_waits { "import time; time.sleep(60)" } else { "" };
            let script = format!(
                "import subprocess, sys\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(2)'])\n{wait}\n"
            );
            let root = TestControllerRoot::new(&script);
            let started = std::time::Instant::now();
            let result = run_controller_with_python(
                root.path(), &[], Duration::from_millis(200), "python3",
            );
            assert!(result.unwrap_err().contains("timed out"));
            assert!(started.elapsed() < Duration::from_millis(800),
                    "inherited pipes exceeded deadline: {:?}", started.elapsed());
        }
    }

    #[cfg(unix)]
    #[test]
    fn timed_out_controller_is_killed_and_reaped() {
        let root = TestControllerRoot::new(
            "import pathlib, sys, time\npathlib.Path(sys.argv[1]).write_text(str(__import__('os').getpid()))\ntime.sleep(60)\n",
        );
        let pid_file = root.path().join("child.pid");
        let pid_argument = pid_file.to_str().expect("temporary path is valid UTF-8");
        let result = run_controller_with_python(
            root.path(),
            &[pid_argument],
            Duration::from_secs(2),
            "python3",
        );

        let error = result.expect_err("hung controller should time out");
        assert!(error.contains("controller timed out"), "{error}");
        let pid = fs::read_to_string(pid_file)
            .expect("child started before timeout")
            .parse::<u32>()
            .expect("child wrote a process id");
        let still_running = Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .status()
            .expect("check child process");
        assert!(
            !still_running.success(),
            "timed out child {pid} is still running"
        );
    }

    #[test]
    fn python_prefers_explicit_override() {
        let override_python = Path::new("/custom/python3");
        assert_eq!(
            router_python_for(Some(override_python.as_os_str()), None),
            override_python
        );
    }

    #[test]
    fn python_discovers_executable_from_path() {
        let home = temporary_home("python-path");
        let bin = home.join("bin");
        std::fs::create_dir_all(&bin).expect("create fixture bin");
        let python = bin.join(PYTHON_NAMES[0]);
        std::fs::write(&python, "#!/bin/sh\nexit 0\n").expect("write Python fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755))
                .expect("make Python fixture executable");
        }
        let search_path = std::env::join_paths([&bin]).expect("build fixture PATH");

        assert_eq!(
            router_python_for(None, Some(search_path.as_os_str())),
            python
        );

        std::fs::remove_dir_all(home).expect("remove fixture home");
    }

    #[test]
    fn windows_apps_alias_directory_is_skipped_during_python_discovery() {
        let home = temporary_home("windows-apps-skip");
        let alias_dir = home.join("AppData").join("Local").join("Microsoft").join("WindowsApps");
        let real_dir = home.join("Python312");
        fs::create_dir_all(&alias_dir).unwrap();
        fs::create_dir_all(&real_dir).unwrap();
        let alias = alias_dir.join(PYTHON_NAMES[0]);
        let real = real_dir.join(PYTHON_NAMES[0]);
        fs::write(&alias, "#!/bin/sh\nexit 0\n").unwrap();
        fs::write(&real, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&alias, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let search_path = std::env::join_paths([&alias_dir, &real_dir]).unwrap();
        assert_eq!(router_python_for(None, Some(search_path.as_os_str())), real);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn python_falls_back_to_path_lookup_when_no_candidate_exists() {
        assert_eq!(
            router_python_with_paths(None, None, &[]),
            PathBuf::from(PYTHON_NAMES[0])
        );
    }
}
