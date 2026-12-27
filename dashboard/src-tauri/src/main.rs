#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Proxy Router dashboard + tray.
//!
//! The tray used to seed the `disconnected` glyph and only ever update from a
//! build-time fixture, so it reported "Disconnected" while the router was up.
//! It now polls the real controller through [`controller`] and paints
//! connected / degraded / failed / disconnected from live state
//! (Emanboiee/proxy-router#144).

mod controller;
mod wifi_identity;
mod network_refresh;
mod tray_owner;
use crate::tray_owner::TrayOwnerLease;

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use tauri::{
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, Runtime,
};

/// Clock origin for first-frame timing: `performance.now()` in the frontend,
/// captured when navigation/render completes. The first animation frame's
/// `performance.now()` is the endpoint. Rust only records and subtracts, so
/// the interval measures the actual render-to-frame gap rather than elapsed
/// process lifetime (issue #184 item 4).
struct FrameTiming {
    origin_ms: Option<f64>,
}

/// Pure interval math: saturating, non-negative, non-finite-safe.
fn frame_interval_ms(origin_ms: f64, frame_ms: f64) -> f64 {
    if !origin_ms.is_finite() || !frame_ms.is_finite() || frame_ms <= origin_ms {
        0.0
    } else {
        frame_ms - origin_ms
    }
}

impl Default for FrameTiming {
    fn default() -> Self {
        Self { origin_ms: None }
    }
}

impl FrameTiming {
    /// Record the render-complete origin; returns None (it is set once).
    fn record_origin(&mut self, at_ms: f64) -> Option<f64> {
        self.origin_ms = Some(at_ms);
        None
    }

    /// Report the interval from the last origin to this first frame.
    fn record_frame(&self, at_ms: f64) -> Option<f64> {
        self.origin_ms.map(|origin| frame_interval_ms(origin, at_ms))
    }
}

#[tauri::command]
fn preview_navigation_done(at_ms: f64, timing: tauri::State<Mutex<FrameTiming>>) {
    if let Ok(mut timing) = timing.lock() {
        timing.record_origin(at_ms);
    }
}

#[tauri::command]
fn preview_rendered(at_ms: Option<f64>, timing: tauri::State<Mutex<FrameTiming>>) {
    if let (Some(at), Ok(timing)) = (at_ms, timing.lock()) {
        if let Some(interval) = timing.record_frame(at) {
            eprintln!("preview_first_frame_ms={}", interval as u128);
        }
    }
}

/// One complete controller reading, published and read as a unit.
#[derive(Default)]
struct LiveReading {
    state: String,
    payload: Option<Value>,
    detail: Option<String>,
    at: Option<Instant>,
}

/// Latest live controller reading, shared with the frontend.
#[derive(Default)]
struct LiveStatus {
    reading: Mutex<LiveReading>,
    /// Coalesces overlapping fast status refreshes (e.g. startup poller + UI fetch)
    /// so we never spawn duplicate `router.py status --json --fast` processes.
    refresh_gate: Mutex<()>,
    /// Last *fast-path* engine state (`None` before the first reading), so a
    /// fast down reading can be re-verified through the full status without
    /// probing on every poll.
    ///
    /// Deliberately the fast reading, never the full recheck result: a
    /// helper-managed TUN engine is invisible to `--fast`, so recording the
    /// full "up" would keep this `Some(true)` forever and re-run the expensive
    /// probe on every later fast-down poll. Each down streak pays it once.
    last_fast_seen_up: Mutex<Option<bool>>,
}

impl LiveStatus {
    /// Publish a complete reading so cache consumers cannot mix poll cycles.
    fn publish(&self, state: String, payload: Option<Value>, detail: Option<String>) {
        if let Ok(mut reading) = self.reading.lock() {
            *reading = LiveReading {
                state,
                payload,
                detail,
                at: Some(Instant::now()),
            };
        }
    }

    /// Whether this fast reading needs the full (probe-running) status.
    ///
    /// A poisoned lock reads as "unknown", which re-verifies rather than
    /// silently trusting a fast-only down reading.
    fn should_recheck(&self, fast: &Result<Value, String>) -> bool {
        let last_fast_seen_up = self.last_fast_seen_up.lock().ok().and_then(|seen| *seen);
        match fast {
            Ok(status) => controller::needs_full_recheck(status, last_fast_seen_up),
            Err(_) => last_fast_seen_up != Some(false),
        }
    }

    /// Remember the engine state of the *fast* reading that drove the decision.
    ///
    /// The full recheck result is intentionally not recorded: it may be "up"
    /// for a helper-managed TUN engine that `--fast` can never see, which would
    /// otherwise keep the down streak alive and re-probe on every poll.
    fn note_fast(&self, fast: &Result<Value, String>) {
        let up = match fast {
            Ok(status) => controller::seen_up(status),
            Err(_) => false,
        };
        if let Ok(mut seen) = self.last_fast_seen_up.lock() {
            *seen = Some(up);
        }
    }

    /// One atomic read of the cache: state, payload, error, age.
    fn snapshot(&self) -> (String, Option<Value>, Option<String>, Option<u128>) {
        let Ok(reading) = self.reading.lock() else {
            return (String::new(), None, None, None);
        };
        let age = reading.at.map(|time| time.elapsed().as_millis());
        (
            reading.state.clone(),
            reading.payload.clone(),
            reading.detail.clone(),
            age,
        )
    }
}

/// Run a blocking closure on Tauri's worker pool so WebView2 / UI threads never
/// stall while Python or system commands execute.
async fn run_blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|error| format!("background worker failed: {error}"))?
}

fn read_router_json(root: &std::path::Path) -> Result<Value, String> {
    let path = root.join("router.json");
    let raw = std::fs::read_to_string(&path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    serde_json::from_str(&raw).map_err(|error| format!("invalid router.json: {error}"))
}

fn read_local_port(root: &std::path::Path) -> Result<u64, String> {
    let parsed = read_router_json(root)?;
    parsed
        .get("port")
        .and_then(Value::as_u64)
        .filter(|port| *port > 0 && *port <= 65535)
        .ok_or_else(|| "Invalid proxy port".to_string())
}

/// Read `rulesets/*.json` directly without spawning Python on every config poll.
/// Mirrors `selective_tun.listing()` for the fields the dashboard picker needs.
fn read_local_rulesets(root: &std::path::Path, parsed_config: &Value) -> Value {
    let rulesets_dir = root.join("rulesets");
    let Ok(entries) = std::fs::read_dir(&rulesets_dir) else {
        return Value::Array(Vec::new());
    };
    let active_providers: std::collections::HashSet<String> = parsed_config
        .get("providers")
        .and_then(Value::as_object)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    let default_provider = parsed_config
        .get("vpn")
        .and_then(|vpn| vpn.get("selective_provider"))
        .and_then(Value::as_str)
        .unwrap_or("cloudflare");
    let fallback_map: std::collections::HashMap<String, String> =
        std::fs::read_to_string(root.join("state").join("fallback"))
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|val| val.as_object().cloned())
            .map(|map| {
                map.into_iter()
                    .filter_map(|(k, v)| {
                        v.as_str()
                            .or_else(|| v.get("provider").and_then(Value::as_str))
                            .map(|target| (k, target.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default();

    let mut paths: Vec<std::path::PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect();
    paths.sort();

    let mut items = Vec::new();
    for path in paths {
        let Some(stem) = path.file_stem().and_then(|name| name.to_str()) else {
            continue;
        };
        if !valid_slug(stem, 64) {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(data) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(cidrs) = data.get("ip_cidr").and_then(Value::as_array) else {
            continue;
        };
        if cidrs.is_empty()
            || cidrs
                .iter()
                .any(|entry| entry.as_str().is_none_or(str::is_empty))
        {
            continue;
        }
        let provider = data
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or(default_provider);
        let effective = fallback_map
            .get(provider)
            .map(String::as_str)
            .unwrap_or(provider);
        let usable = active_providers.contains(effective);
        let mut safe = serde_json::Map::new();
        safe.insert("name".into(), Value::String(stem.to_string()));
        safe.insert("provider".into(), Value::String(provider.to_string()));
        safe.insert(
            "description".into(),
            Value::String(
                data.get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        );
        safe.insert("usable".into(), Value::Bool(usable));
        safe.insert("cidr_count".into(), Value::from(cidrs.len()));
        items.push(Value::Object(safe));
    }
    Value::Array(items)
}

/// Read the `routing` view directly from `router.json` (mirrors `router.py routing_state()`).
fn read_local_routing(root: &std::path::Path) -> Result<Value, String> {
    let parsed = read_router_json(root)?;
    let routing = parsed.get("routing").and_then(Value::as_object);
    let mode = routing
        .and_then(|r| r.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or("default");
    let string_list = |key: &str| -> Value {
        Value::Array(
            routing
                .and_then(|r| r.get(key))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| Value::String(s.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
        )
    };
    let default_provider = routing
        .and_then(|r| r.get("default_provider"))
        .and_then(Value::as_str)
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);
    let health_order = routing
        .and_then(|r| r.get("health_order"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(serde_json::json!({
        "mode": mode,
        "direct_domains": string_list("direct_domains"),
        "vpn_domains": string_list("vpn_domains"),
        "default_provider": default_provider,
        "health_order": health_order,
    }))
}

fn parse_controller_json(output: &str, context: &str) -> Result<Value, String> {
    serde_json::from_str::<Value>(output)
        .map_err(|error| format!("invalid JSON from {context}: {error}"))
}

/// Seconds between live controller polls.
///
/// The poll spawns the Python CLI, so this is the engine's background cost:
/// at 5s it was burning most of a core. The window refreshes on demand and
/// the tray only needs a truthful icon, so 15s is the useful floor.
const POLL_SECONDS: u64 = 15;

/// A cached reading younger than this is served without re-running the CLI.
const CACHE_FRESH_MS: u128 = 2500;

/// Build-time fixture, kept for the non-Tauri browser preview contract.
#[tauri::command]
fn get_preview_status() -> Result<serde_json::Value, String> {
    serde_json::from_str(include_str!("../../src/status.json"))
        .map_err(|_| "Preview status unavailable".to_string())
}

/// Explicit, bounded HTTPS timing through the local proxy listener.
#[tauri::command]
async fn measure_proxy_latency() -> Result<Value, String> {
    run_blocking(|| {
        let root = controller::router_root();
        let port = read_local_port(&root)?;
        let mut command = std::process::Command::new("curl");
        command.args([
            "--disable",
            "--silent",
            "--show-error",
            "--fail",
            "--noproxy",
            "",
            "--proxy",
            &format!("http://127.0.0.1:{port}"),
            "--connect-timeout",
            "3",
            "--max-time",
            "8",
            "--output",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "--write-out",
            "%{time_total}",
            "https://1.1.1.1/cdn-cgi/trace",
        ]);
        controller::hide_window(&mut command);
        let output = command
            .output()
            .map_err(|_| "Could not launch curl for latency check".to_string())?;
        if !output.status.success() {
            return Err("Latency check failed or timed out; connection was not changed.".to_string());
        }
        let seconds: f64 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .map_err(|_| "Invalid latency result".to_string())?;
        if !seconds.is_finite() || seconds < 0.0 {
            return Err("Invalid latency result".to_string());
        }
        Ok(serde_json::json!({"latency_ms": (seconds * 1000.0).round()}))
    })
    .await
}

fn show_dashboard<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn tray_icon_bytes(state: &str) -> &'static [u8] {
    match state {
        "connected" => include_bytes!("../icons/tray-connected.rgba"),
        "degraded" | "stale" | "connecting" => include_bytes!("../icons/tray-degraded.rgba"),
        "failed" => include_bytes!("../icons/tray-failed.rgba"),
        _ => include_bytes!("../icons/tray-disconnected.rgba"),
    }
}

fn tray_icon(state: &str) -> Result<Image<'static>, String> {
    Ok(Image::new(tray_icon_bytes(state), 32, 32))
}

fn tray_tooltip(state: &str) -> Result<&'static str, String> {
    match state {
        "connected" => Ok("Proxy Router · Connected"),
        "degraded" | "stale" => Ok("Proxy Router · Needs attention"),
        "connecting" => Ok("Proxy Router · Connecting…"),
        "failed" => Ok("Proxy Router · Controller unavailable"),
        "disconnected" | "offline" | "empty" | "loading" => Ok("Proxy Router · Disconnected"),
        _ => Err("Unknown connection state".to_string()),
    }
}

/// Paint the tray from a connection state.
fn apply_tray_state<R: Runtime>(app: &AppHandle<R>, state: &str) -> Result<(), String> {
    let tray = app
        .tray_by_id("proxy-router")
        .ok_or_else(|| "Tray unavailable".to_string())?;
    tray.set_icon(Some(tray_icon(state)?))
        .map_err(|error| format!("Could not update tray icon: {error}"))?;
    tray.set_tooltip(Some(tray_tooltip(state)?))
        .map_err(|error| format!("Could not update tray tooltip: {error}"))
}

/// Poll the controller once and publish the result to the tray and the UI.
///
/// Overlapping fast refreshes coalesce on `LiveStatus::refresh_gate` so startup
/// and periodic polls never launch redundant `python.exe status` processes.
fn refresh_live_status<R: Runtime>(
    app: &AppHandle<R>,
    full: bool,
) -> (String, Option<Value>, Option<String>) {
    refresh_live_status_opts(app, full, true)
}

fn refresh_live_status_opts<R: Runtime>(
    app: &AppHandle<R>,
    full: bool,
    force_spawn: bool,
) -> (String, Option<Value>, Option<String>) {
    let live_state = app.try_state::<LiveStatus>();
    let _guard = live_state
        .as_ref()
        .and_then(|live| live.refresh_gate.lock().ok());
    if !full && !force_spawn {
        if let Some(live) = live_state.as_ref() {
            let (state, Some(payload), _, age) = live.snapshot() else {
                // Fall through when no reading is cached yet.
                return run_refresh_locked(app, full);
            };
            if age.map(|ms| ms < CACHE_FRESH_MS).unwrap_or(false) {
                return (state, Some(payload), None);
            }
        }
    }
    run_refresh_locked(app, full)
}

fn run_refresh_locked<R: Runtime>(
    app: &AppHandle<R>,
    full: bool,
) -> (String, Option<Value>, Option<String>) {
    let root = controller::router_root();
    let result = if full {
        controller::live_status(&root)
    } else {
        let fast = controller::live_status_fast(&root);
        // --fast skips the elevation/launchd probes, so a helper-managed TUN
        // engine looks down. Re-verify down transitions through the full
        // status (the Python tray does the same) instead of probing every poll.
        // The streak is tracked from the fast reading, so a recheck that finds
        // a helper-managed engine does not schedule another one.
        let recheck = app
            .try_state::<LiveStatus>()
            .map(|live| {
                let recheck = live.should_recheck(&fast);
                live.note_fast(&fast);
                recheck
            })
            .unwrap_or(false);
        if recheck {
            controller::live_status(&root)
        } else {
            fast
        }
    };
    let base_state = controller::state_for_result(&result);
    let (payload, detail) = match result {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    };
    // #177: start the bounded background network check BEFORE publishing so the
    // same reading that triggers it can report "connecting" instead of "stale"
    // while the check is in flight.
    if let Some(status) = payload.as_ref() {
        if let Some(refresh) = app.try_state::<network_refresh::NetworkRefresh>() {
            if refresh.try_start(status, Instant::now()) {
                let handle = app.clone();
                thread::spawn(move || {
                    let root = controller::router_root();
                    if let Err(error) = controller::run_controller(&root, &["doctor", "--network"]) {
                        eprintln!("network check failed: {error}");
                    }
                    handle.state::<network_refresh::NetworkRefresh>().finish(Instant::now());
                    refresh_live_status(&handle, false);
                });
            }
        }
    }
    let connecting = app
        .try_state::<network_refresh::NetworkRefresh>()
        .map(|refresh| refresh.connecting(Instant::now()))
        .unwrap_or(false);
    let state = controller::post_connect_state(base_state, connecting).to_string();
    if let Some(live) = app.try_state::<LiveStatus>() {
        live.publish(state.clone(), payload.clone(), detail.clone());
    }
    if let Err(error) = apply_tray_state(app, &state) {
        eprintln!("tray: {error}");
    }
    (state, payload, detail)
}

/// Live reading, served from the cache when it is still fresh.
///
/// `force` (menu "Refresh status", post-action reconciliation) always runs the
/// controller; otherwise a reading younger than [`CACHE_FRESH_MS`] is returned
/// as-is, so a click never waits on a CLI spawn the poller just paid for.
#[tauri::command]
async fn get_live_status<R: Runtime>(
    app: AppHandle<R>,
    force: Option<bool>,
) -> Result<Value, String> {
    let force_refresh = force.unwrap_or(false);
    if !force_refresh {
        if let Some(live) = app.try_state::<LiveStatus>() {
            let (state, Some(payload), _, age) = live.snapshot() else {
                return run_blocking(move || after_refresh(&app, false)).await;
            };
            if age.map(|ms| ms < CACHE_FRESH_MS).unwrap_or(false) {
                return Ok(serde_json::json!({
                    "state": state, "status": payload, "age_ms": age,
                }));
            }
        }
    }
    run_blocking(move || after_refresh(&app, force_refresh)).await
}

fn after_refresh<R: Runtime>(app: &AppHandle<R>, force_spawn: bool) -> Result<Value, String> {
    let (state, payload, detail) = refresh_live_status_opts(app, false, force_spawn);
    match payload {
        Some(value) => Ok(serde_json::json!({"state": state, "status": value, "age_ms": 0})),
        None => Err(detail.unwrap_or_else(|| "Controller unavailable".to_string())),
    }
}

/// Cached reading, so the UI can paint before the next poll lands.
#[tauri::command]
fn cached_live_status(live: tauri::State<LiveStatus>) -> Value {
    let (state, payload, detail, age) = live.snapshot();
    serde_json::json!({"state": state, "status": payload, "error": detail, "age_ms": age})
}

/// Tray/menu actions, whitelisted to explicit engine verbs.
///
/// Connect/Disconnect map to `start`/`stop` so the window and the tray can
/// actually change engine state; `stop` writes the manual-off marker the
/// keepalive honors, so a deliberate Disconnect stays disconnected.
fn action_args(action: &str, payload: Option<&Value>) -> Result<Vec<String>, String> {
    match action {
        // `start` (not just `ensure`) so a deliberate Disconnect is undone
        // explicitly: start clears the manual-off marker the keepalive honors.
        "connect" => Ok(vec!["start".to_string()]),
        "reconnect" => Ok(vec!["ensure".to_string()]),
        // `stop` writes the manual-off marker, so the keepalive will not
        // resurrect the engine behind the user's back.
        "disconnect" => Ok(vec!["stop".to_string()]),
        // Mode switch: the real `vpn on`/`vpn off` verbs, the same commands
        // the tray uses. vpn_on fails closed with an elevate hint when the
        // privileged helper is absent, so no admin dialog can hang the UI.
        "vpn-on" => Ok(vec!["vpn".to_string(), "on".to_string()]),
        "vpn-off" => Ok(vec!["vpn".to_string(), "off".to_string()]),
        "rotate" => {
            let provider = payload
                .and_then(|value| value.get("active_providers"))
                .and_then(Value::as_object)
                .and_then(|map| map.keys().next().cloned());
            match provider {
                Some(name) => Ok(vec!["rotate".to_string(), name]),
                None => Err("no active provider to rotate".to_string()),
            }
        }
        "sweep" => Ok(vec!["egress".to_string(), "sweep".to_string()]),
        // Network-detection verbs (read-only or recovery; no engine restart).
        "network-check" => Ok(vec!["network-check".to_string()]),
        "network-reconnect" => Ok(vec!["network-reconnect".to_string()]),
        "network-disconnect" => Ok(vec!["network-disconnect".to_string()]),
        other => Err(format!("unsupported action: {other}")),
    }
}

fn run_router_action_sync<R: Runtime>(app: &AppHandle<R>, action: String) -> Result<String, String> {
    let payload = app
        .try_state::<LiveStatus>()
        .and_then(|live| live.snapshot().1);
    let args = action_args(&action, payload.as_ref())?;
    let root = controller::router_root();
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = controller::run_controller(&root, &borrowed)?;
    // A mutation may have brought up a helper-managed TUN engine that --fast
    // cannot see; verify once through the full status like the Python tray.
    refresh_live_status(app, true);
    Ok(output)
}

#[tauri::command]
async fn run_router_action<R: Runtime>(app: AppHandle<R>, action: String) -> Result<String, String> {
    run_blocking(move || run_router_action_sync(&app, action)).await
}

/// Presets the dashboard may apply. Keeps the command from being a generic
/// CLI passthrough while still letting an explicit profile choice stick.
const ALLOWED_PRESETS: [&str; 4] = ["opencode", "school-warp", "roblox", "default"];

fn apply_preset_sync<R: Runtime>(app: &AppHandle<R>, name: String) -> Result<String, String> {
    if !ALLOWED_PRESETS.contains(&name.as_str()) {
        return Err(format!("unsupported preset: {name}"));
    }
    let root = controller::router_root();
    let applied = controller::run_controller(&root, &["setup", "--preset", &name])?;
    controller::run_controller(&root, &["reload"])?;
    refresh_live_status(app, true);
    Ok(applied)
}

/// Apply a named preset to the live config and reload the engine.
///
/// Profile switches in the window used to be browser-local only, so the tray
/// kept reporting the old real state and the UI looked like it "reverted".
#[tauri::command]
async fn apply_preset(app: AppHandle, name: String) -> Result<String, String> {
    run_blocking(move || apply_preset_sync(&app, name)).await
}

/// Destination rulesets are engine-defined. Only names the engine advertised
/// may cross the bridge: a path, a control string or an unknown name can never
/// be forwarded as a CLI argument.
fn valid_ruleset_name(name: &str, listing: &Value) -> bool {
    if name.trim().is_empty() || name.len() > 64 || name.contains(|c: char| c.is_control()) {
        return false;
    }
    listing
        .get("rulesets")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .filter_map(Value::as_object)
                .filter_map(|item| item.get("name").and_then(Value::as_str))
                .any(|known| known == name)
        })
}

/// Fixed argv for a selection: the user string is one bounded token, never a
/// shell expression or a passthrough of arbitrary CLI arguments.
fn select_ruleset_args(name: &str) -> Vec<String> {
    vec!["vpn".to_string(), "select".to_string(), name.to_string()]
}

/// Apply a destination ruleset for selective TUN. This chooses which sites and
/// services use the tunnel - destination-based routing, not per-app routing.
#[tauri::command]
async fn select_ruleset(app: AppHandle, name: String) -> Result<String, String> {
    run_blocking(move || {
        let root = controller::router_root();
        let parsed = read_router_json(&root)?;
        let listing = serde_json::json!({ "rulesets": read_local_rulesets(&root, &parsed) });
        if !valid_ruleset_name(&name, &listing) {
            return Err(format!("unsupported ruleset: {name}"));
        }
        let args = select_ruleset_args(&name);
        let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
        // controller::run_controller is the shared bridge that spawns the pinned
        // interpreter via controller::run_controller_with_python - no shell and no
        // arbitrary argv from the webview.
        let output = controller::run_controller(&root, &borrowed)?;
        // A mutation may have brought up a helper-managed TUN engine that --fast
        // cannot see; verify once through the full status like the Python tray.
        refresh_live_status(&app, true);
        Ok(output)
    })
    .await
}

/// Keep the webview config contract narrow, including inside nested objects.
/// Provider paths and SOCKS credentials stay in router.json and never cross
/// the Tauri bridge.
fn dashboard_config(source: &Value) -> Value {
    let mut out = serde_json::Map::new();

    if let Some(port) = source.get("port").filter(|value| value.is_number()) {
        out.insert("port".into(), port.clone());
    }
    copy_string_field(source, &mut out, "preset");

    if let Some(routes) = source.get("routes").and_then(Value::as_array) {
        let routes = routes
            .iter()
            .filter_map(Value::as_object)
            .map(|route| {
                let route = Value::Object(route.clone());
                let mut safe = serde_json::Map::new();
                copy_string_field(&route, &mut safe, "id");
                copy_string_field(&route, &mut safe, "provider");
                if let Some(domains) = route.get("domains").and_then(Value::as_array) {
                    safe.insert(
                        "domains".into(),
                        Value::Array(
                            domains
                                .iter()
                                .filter_map(Value::as_str)
                                .map(|domain| Value::String(domain.to_string()))
                                .collect(),
                        ),
                    );
                }
                Value::Object(safe)
            })
            .collect();
        out.insert("routes".into(), Value::Array(routes));
    }

    if let Some(providers) = source.get("providers").and_then(Value::as_object) {
        let mut safe_providers = serde_json::Map::new();
        for (name, provider) in providers {
            let Some(provider) = provider.as_object() else {
                continue;
            };
            let mut safe = serde_json::Map::new();
            if provider
                .get("directory")
                .and_then(Value::as_str)
                .is_some_and(|directory| !directory.is_empty())
            {
                safe.insert("directory".into(), Value::Bool(true));
            }
            if provider.get("socks5").and_then(Value::as_object).is_some() {
                safe.insert("socks5".into(), Value::Bool(true));
            }
            if let Some(fallbacks) = provider.get("fallback_providers").and_then(Value::as_array) {
                safe.insert(
                    "fallback_providers".into(),
                    Value::Array(
                        fallbacks
                            .iter()
                            .filter_map(Value::as_str)
                            .map(|name| Value::String(name.to_string()))
                            .collect(),
                    ),
                );
            } else if let Some(fallback) = provider.get("fallback_provider").and_then(Value::as_str)
            {
                safe.insert(
                    "fallback_providers".into(),
                    Value::Array(vec![Value::String(fallback.to_string())]),
                );
            }
            safe_providers.insert(name.clone(), Value::Object(safe));
        }
        out.insert("providers".into(), Value::Object(safe_providers));
    }

    if let Some(routing) = source.get("routing") {
        let mut safe = serde_json::Map::new();
        copy_string_field(routing, &mut safe, "mode");
        out.insert("routing".into(), Value::Object(safe));
    }

    if let Some(vpn) = source.get("vpn") {
        let mut safe = serde_json::Map::new();
        for key in [
            "default_mode",
            "capture",
            "dns_transport",
            "selective",
            "selective_provider",
        ] {
            copy_string_field(vpn, &mut safe, key);
        }
        copy_number_field(vpn, &mut safe, "mtu");
        out.insert("vpn".into(), Value::Object(safe));
    }

    if let Some(keepalive) = source.get("keepalive") {
        let mut safe = serde_json::Map::new();
        copy_bool_field(keepalive, &mut safe, "enabled");
        copy_number_field(keepalive, &mut safe, "interval");
        out.insert("keepalive".into(), Value::Object(safe));
    }

    if let Some(rotation) = source.get("rotation") {
        let mut safe = serde_json::Map::new();
        copy_number_field(rotation, &mut safe, "interval_seconds");
        copy_number_field(rotation, &mut safe, "jitter_seconds");
        out.insert("rotation".into(), Value::Object(safe));
    }

    Value::Object(out)
}

fn copy_string_field(source: &Value, target: &mut serde_json::Map<String, Value>, key: &str) {
    if let Some(value) = source.get(key).and_then(Value::as_str) {
        target.insert(key.to_string(), Value::String(value.to_string()));
    }
}

fn copy_number_field(source: &Value, target: &mut serde_json::Map<String, Value>, key: &str) {
    if let Some(value) = source.get(key).filter(|value| value.is_number()) {
        target.insert(key.to_string(), value.clone());
    }
}

fn copy_bool_field(source: &Value, target: &mut serde_json::Map<String, Value>, key: &str) {
    if let Some(value) = source.get(key).and_then(Value::as_bool) {
        target.insert(key.to_string(), Value::Bool(value));
    }
}

/// Narrow view of `router.py vpn rulesets`. The listing is public data, but
/// the webview only needs enough to render a picker; keep the same allowlist
/// discipline used for router.json fields.
fn dashboard_rulesets(listing: &Value) -> Value {
    let empty = Vec::new();
    let rulesets = listing
        .get("rulesets")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    Value::Array(
        rulesets
            .iter()
            .filter_map(Value::as_object)
            .map(|item| {
                let item = Value::Object(item.clone());
                let mut safe = serde_json::Map::new();
                for key in ["name", "provider", "description"] {
                    copy_string_field(&item, &mut safe, key);
                }
                copy_bool_field(&item, &mut safe, "usable");
                copy_number_field(&item, &mut safe, "cidr_count");
                Value::Object(safe)
            })
            .collect(),
    )
}

/// Preset/SSID slug rules, mirrored from the engine's validation.
fn valid_slug(value: &str, max: usize) -> bool {
    // The engine (router.py cmd_network_preset_set) is the authority: any
    // non-empty SSID without control characters, up to the length cap. Real
    // networks contain spaces and non-ASCII; the old alnum-only rule made
    // them unmappable from the UI.
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.chars().count() <= max
        && !trimmed.contains(|c: char| c.is_control())
}

/// Redacted router.json view for Profiles / Providers / Routing / Settings.
/// Reads `router.json` and `rulesets/*.json` directly in Rust (< 1ms, no Python spawn).
fn get_config_sync() -> Result<Value, String> {
    let root = controller::router_root();
    let parsed = read_router_json(&root)?;
    let mut config = dashboard_config(&parsed);
    let rulesets = read_local_rulesets(&root, &parsed);
    if let Some(vpn) = config.get_mut("vpn").and_then(Value::as_object_mut) {
        vpn.insert("rulesets".into(), rulesets);
    }
    Ok(config)
}

#[tauri::command]
async fn get_config() -> Result<Value, String> {
    run_blocking(get_config_sync).await
}

/// Live network detection: current Wi-Fi + the SSID -> preset mapping.
/// Keep authorized Wi-Fi observations fresh while the window is hidden.
/// The Python worker owns switching; this thread only publishes identity.
#[cfg(target_os = "macos")]
fn start_network_identity_observer(root: std::path::PathBuf) {
    // Poll native CoreWLAN (<0.3ms, zero process spawn) every 5s and only
    // invoke `network-preset observe` when the SSID changed or >=20s elapsed
    // (well inside network_control.observed_ssid's 30s TTL).
    std::thread::spawn(move || {
        let mut last_ssid: Option<String> = None;
        let mut last_observed: Option<Instant> = None;
        loop {
            if let Some(ssid) = wifi_identity::ssid() {
                let changed = last_ssid.as_deref() != Some(ssid.as_str());
                let stale = last_observed
                    .map(|at| at.elapsed() >= Duration::from_secs(20))
                    .unwrap_or(true);
                if changed || stale {
                    if controller::run_controller(
                        &root,
                        &["network-preset", "observe", "--ssid", &ssid],
                    )
                    .is_ok()
                    {
                        last_ssid = Some(ssid);
                        last_observed = Some(Instant::now());
                    }
                }
            } else {
                last_ssid = None;
            }
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    });
}

fn get_network_sync() -> Result<Value, String> {
    let root = controller::router_root();
    let native_ssid = wifi_identity::ssid();
    let mut presets = if let Some(ref ssid) = native_ssid {
        controller::json_command(&root, &["network-preset", "observe", "--ssid", ssid])?
    } else {
        controller::json_command(&root, &["network-preset", "show"])?
    };
    if let Some(ssid) = native_ssid {
        presets["mapped_preset"] = presets["presets"]
            .get(&ssid)
            .cloned()
            .unwrap_or(Value::Null);
        presets["ssid"] = Value::String(ssid);
        presets["identity"] = Value::String("available".into());
    }
    Ok(serde_json::json!({ "status": presets.clone(), "presets": presets }))
}

#[tauri::command]
async fn get_network() -> Result<Value, String> {
    run_blocking(get_network_sync).await
}

#[tauri::command]
async fn reveal_network(app: AppHandle) -> Result<Value, String> {
    app.run_on_main_thread(wifi_identity::request_permission)
        .map_err(|e| e.to_string())?;
    run_blocking(get_network_sync).await
}

#[tauri::command]
async fn set_network_disconnect(state: String) -> Result<Value, String> {
    if state != "on" && state != "off" {
        return Err("state must be on or off".into());
    }
    run_blocking(move || {
        let root = controller::router_root();
        let out = controller::run_controller(
            &root,
            &["network-preset", "disconnect", "--state", &state],
        )?;
        parse_controller_json(&out, "network-preset disconnect")
    })
    .await
}

/// Map the current (or a named) Wi-Fi network to a preset.
#[tauri::command]
async fn set_network_preset(ssid: String, preset: String) -> Result<Value, String> {
    if !valid_slug(&ssid, 255) {
        return Err("network name must be 1-255 characters without control characters".into());
    }
    if !valid_slug(&preset, 80) {
        return Err(
            "preset name must be 1-64 characters of letters, digits, dot, dash or underscore"
                .into(),
        );
    }
    run_blocking(move || {
        let root = controller::router_root();
        let out = controller::run_controller(
            &root,
            &[
                "network-preset",
                "set",
                "--ssid",
                &ssid,
                "--preset",
                &preset,
            ],
        )?;
        parse_controller_json(&out, "network-preset set")
    })
    .await
}

/// Enable or disable automatic preset switching on network change.
#[tauri::command]
async fn set_network_auto(state: String) -> Result<Value, String> {
    if state != "on" && state != "off" {
        return Err("state must be 'on' or 'off'".into());
    }
    run_blocking(move || {
        let root = controller::router_root();
        let out = controller::run_controller(&root, &["network-preset", "auto", "--state", &state])?;
        parse_controller_json(&out, "network-preset auto")
    })
    .await
}

/// Remove a Wi-Fi network's preset mapping.
#[tauri::command]
async fn remove_network_preset(ssid: String) -> Result<Value, String> {
    if !valid_slug(&ssid, 255) {
        return Err("network name must be 1-255 characters without control characters".into());
    }
    run_blocking(move || {
        let root = controller::router_root();
        let out =
            controller::run_controller(&root, &["network-preset", "remove", "--ssid", &ssid])?;
        parse_controller_json(&out, "network-preset remove")
    })
    .await
}

/// Effective routing mode and lists (read directly from router.json, no Python spawn).
#[tauri::command]
async fn get_routing() -> Result<Value, String> {
    run_blocking(|| read_local_routing(&controller::router_root())).await
}

fn set_routing_mode_sync(mode: String) -> Result<Value, String> {
    if !matches!(mode.as_str(), "safe-list" | "vpn-list" | "default") {
        return Err(format!("unsupported routing mode: {mode}"));
    }
    let root = controller::router_root();
    let out = controller::run_controller(&root, &["routing", "set", "--mode", &mode])?;
    parse_controller_json(&out, "routing set")
}

/// Switch the routing mode (safe-list | vpn-list | default).
#[tauri::command]
async fn set_routing_mode(mode: String) -> Result<Value, String> {
    run_blocking(move || set_routing_mode_sync(mode)).await
}

/// Add a domain route to a provider.
#[tauri::command]
async fn add_route(domain: String, provider: String, id: Option<String>) -> Result<Value, String> {
    if !valid_slug(&domain, 253) || domain.contains("..") {
        return Err("domain must be a hostname of 1-253 characters".into());
    }
    if !valid_slug(&provider, 64) {
        return Err(
            "provider must be 1-64 characters of letters, digits, dot, dash or underscore".into(),
        );
    }
    let trimmed_id = id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    if let Some(ref clean_id) = trimmed_id {
        if !valid_slug(clean_id, 64) {
            return Err(
                "route id must be 1-64 characters of letters, digits, dot, dash or underscore"
                    .into(),
            );
        }
    }
    run_blocking(move || {
        let root = controller::router_root();
        let mut args = vec![
            "add",
            "--domain",
            domain.as_str(),
            "--provider",
            provider.as_str(),
        ];
        if let Some(ref clean_id) = trimmed_id {
            args.push("--id");
            args.push(clean_id.as_str());
        }
        controller::run_controller(&root, &args)?;
        Ok(serde_json::json!({ "added": domain }))
    })
    .await
}

/// Remove a route by id.
#[tauri::command]
async fn remove_route(id: String) -> Result<Value, String> {
    if !valid_slug(&id, 64) {
        return Err(
            "route id must be 1-64 characters of letters, digits, dot, dash or underscore".into(),
        );
    }
    run_blocking(move || {
        let root = controller::router_root();
        controller::run_controller(&root, &["remove", &id])?;
        Ok(serde_json::json!({ "removed": id }))
    })
    .await
}

/// Dashboard CRUD is served by a small allowlisted router.py surface. These
/// commands only write saved configuration; they never start or reload the
/// engine, so choosing or editing a profile cannot connect the machine.
fn dashboard_json(args: &[&str]) -> Result<Value, String> {
    let root = controller::router_root();
    let output = controller::run_controller(&root, args)?;
    serde_json::from_str(&output).map_err(|error| format!("invalid dashboard response: {error}"))
}

#[tauri::command]
async fn get_dashboard_state() -> Result<Value, String> {
    run_blocking(|| dashboard_json(&["dashboard", "state"])).await
}

#[tauri::command]
async fn save_dashboard_profile(
    profile: Value,
    profile_id: Option<String>,
) -> Result<Value, String> {
    run_blocking(move || {
        let data = serde_json::to_string(&profile).map_err(|error| error.to_string())?;
        let root = controller::router_root();
        let mut args = vec!["dashboard", "profile-save", "--json", data.as_str()];
        if let Some(id) = profile_id.as_deref() {
            args.extend(["--id", id]);
        }
        let output = controller::run_controller(&root, &args)?;
        serde_json::from_str(&output)
            .map_err(|error| format!("invalid dashboard response: {error}"))
    })
    .await
}

#[tauri::command]
async fn delete_dashboard_profile(profile_id: String) -> Result<Value, String> {
    run_blocking(move || dashboard_json(&["dashboard", "profile-delete", "--id", &profile_id]))
        .await
}

#[tauri::command]
async fn apply_dashboard_profile(profile_id: String) -> Result<Value, String> {
    run_blocking(move || dashboard_json(&["dashboard", "profile-apply", "--id", &profile_id])).await
}

#[tauri::command]
async fn save_dashboard_provider(
    provider: Value,
    provider_id: Option<String>,
    source_path: Option<String>,
) -> Result<Value, String> {
    run_blocking(move || {
        let data = serde_json::to_string(&provider).map_err(|error| error.to_string())?;
        let root = controller::router_root();
        let mut args = vec!["dashboard", "provider-save", "--json", data.as_str()];
        if let Some(id) = provider_id.as_deref() {
            args.extend(["--id", id]);
        }
        if let Some(path) = source_path.as_deref() {
            args.extend(["--path", path]);
        }
        let output = controller::run_controller(&root, &args)?;
        serde_json::from_str(&output)
            .map_err(|error| format!("invalid dashboard response: {error}"))
    })
    .await
}

#[tauri::command]
async fn delete_dashboard_provider(provider_id: String) -> Result<Value, String> {
    run_blocking(move || dashboard_json(&["dashboard", "provider-delete", "--id", &provider_id]))
        .await
}

#[tauri::command]
async fn manage_dashboard_server(
    provider_id: String,
    server: String,
    restore: bool,
) -> Result<Value, String> {
    run_blocking(move || {
        dashboard_json(&[
            "dashboard",
            if restore {
                "server-restore"
            } else {
                "server-remove"
            },
            "--id",
            &provider_id,
            "--server",
            &server,
        ])
    })
    .await
}

fn save_server_preference_sync(provider_id: &str, server: &str) -> Result<Value, String> {
    dashboard_json(&[
        "dashboard",
        "server-preference",
        "--id",
        provider_id,
        "--server",
        server,
    ])
}

#[tauri::command]
async fn save_server_preference(provider_id: String, server: String) -> Result<Value, String> {
    run_blocking(move || save_server_preference_sync(&provider_id, &server)).await
}

#[tauri::command]
async fn get_exit_map() -> Result<Value, String> {
    run_blocking(|| dashboard_json(&["dashboard", "exit-map"])).await
}

#[tauri::command]
async fn resolve_exit_countries() -> Result<Value, String> {
    run_blocking(|| dashboard_json(&["dashboard", "geo-lookup"])).await
}

#[tauri::command]
async fn import_wireguard_profiles(
    provider_id: String,
    paths: Vec<String>,
) -> Result<Value, String> {
    if paths.is_empty() {
        return Err("Choose at least one .conf file or folder".into());
    }
    run_blocking(move || {
        let mut args: Vec<String> = vec![
            "dashboard".into(),
            "import-profiles".into(),
            "--id".into(),
            provider_id,
            "--paths".into(),
        ];
        args.extend(paths);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = controller::run_controller(&controller::router_root(), &refs)?;
        serde_json::from_str(&output)
            .map_err(|error| format!("invalid dashboard response: {error}"))
    })
    .await
}

/// Fast live-engine check: reuse the poller's fresh reading when available so
/// country/server selection does not pay for an extra `status --json --fast` CLI spawn.
fn engine_is_up<R: Runtime>(app: &AppHandle<R>, root: &std::path::Path) -> Result<bool, String> {
    if let Some(live) = app.try_state::<LiveStatus>() {
        let (_, payload, _, age) = live.snapshot();
        if let (Some(status), Some(ms)) = (payload, age) {
            if ms < (POLL_SECONDS as u128) * 1000 {
                return Ok(status.get("up").and_then(Value::as_bool) == Some(true));
            }
        }
    }
    Ok(controller::live_status_fast(root)?
        .get("up")
        .and_then(Value::as_bool)
        == Some(true))
}

/// Pin a provider to one country's exits, then rotate only when the engine is
/// live and the current exit is outside the pin. Clearing the pin never
/// disturbs a working connection.
#[tauri::command]
async fn set_provider_country(
    app: AppHandle,
    provider_id: String,
    country: Option<String>,
) -> Result<Value, String> {
    run_blocking(move || {
        let pin = country.unwrap_or_default();
        let state = dashboard_json(&[
            "dashboard",
            "country-preference",
            "--id",
            &provider_id,
            "--country",
            &pin,
        ])?;
        let root = controller::router_root();
        if !engine_is_up(&app, &root)? {
            return Ok(state);
        }
        let row = state.get("providers").and_then(Value::as_array).and_then(|rows| {
            rows.iter()
                .find(|row| row.get("id").and_then(Value::as_str) == Some(provider_id.as_str()))
        });
        let Some(row) = row else {
            return Ok(state);
        };
        let Some(pinned) = row.get("preferredCountry").and_then(Value::as_str) else {
            return Ok(state);
        };
        let countries = row.get("serverCountries").and_then(Value::as_object);
        if !countries.is_some_and(|map| map.values().any(|code| code.as_str() == Some(pinned))) {
            return Ok(state);
        }
        let active = row.get("server").and_then(Value::as_str);
        let active_country = active
            .and_then(|server| countries.and_then(|map| map.get(server)).and_then(Value::as_str));
        if active_country == Some(pinned) {
            return Ok(state);
        }
        let result = controller::run_controller(&root, &["rotate", provider_id.as_str()]);
        refresh_live_status(&app, false);
        result?;
        dashboard_json(&["dashboard", "state"])
    })
    .await
}

#[tauri::command]
async fn switch_dashboard_server(
    app: AppHandle,
    provider_id: String,
    server: String,
) -> Result<String, String> {
    run_blocking(move || {
        // Persist/validate against current inventory before passing an exact ID to
        // the existing rotation path, which handles cooldowns, probes and rollback.
        let root = controller::router_root();
        if !engine_is_up(&app, &root)? {
            return Err("Connect before switching a server".into());
        }
        save_server_preference_sync(&provider_id, &server)?;
        let args = if server.is_empty() {
            vec!["rotate", provider_id.as_str()]
        } else {
            vec!["rotate", provider_id.as_str(), "--to", server.as_str()]
        };
        let result = controller::run_controller(&root, &args);
        refresh_live_status(&app, true);
        result
    })
    .await
}

#[tauri::command]
fn set_tray_status<R: Runtime>(app: AppHandle<R>, state: String) -> Result<(), String> {
    apply_tray_state(&app, &state)
}
type OwnerSlot = Arc<Mutex<Option<TrayOwnerLease>>>;

fn claim_tray_ownership(root: &std::path::Path, slot: &OwnerSlot) -> std::io::Result<()> {
    let lease = TrayOwnerLease::claim(root)?;
    let mut stored = slot
        .lock()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "tray owner lock poisoned"))?;
    *stored = Some(lease.clone());
    drop(stored);
    let _ = lease.start_heartbeat()?;
    Ok(())
}

fn release_tray_ownership(slot: &OwnerSlot) {
    let lease = slot.lock().ok().and_then(|mut stored| stored.take());
    if let Some(lease) = lease {
        if let Err(error) = lease.release() {
            eprintln!("tray owner cleanup failed: {error}");
        }
    }
}

fn main() {
    let owner_slot = Arc::new(Mutex::new(None::<TrayOwnerLease>));
    let owner_cleanup = Arc::clone(&owner_slot);
    let setup_owner = Arc::clone(&owner_slot);
    let owner_root = controller::router_root();

    let run_result = tauri::Builder::default()
        .manage(Mutex::new(FrameTiming::default()))
        .manage(LiveStatus::default())
        .manage(network_refresh::NetworkRefresh::default())
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_dashboard(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            #[cfg(target_os = "macos")]
            app.handle()
                .set_activation_policy(tauri::ActivationPolicy::Accessory)?;

            // Claim before building our status item, so the Python tray can
            // hide itself as soon as this app can serve the menu bar. On a
            // fresh install before `install.ps1` creates `%LOCALAPPDATA%\proxy-router`,
            // log and keep opening the window instead of crashing on launch.
            if let Err(error) = claim_tray_ownership(&owner_root, &setup_owner) {
                eprintln!("tray owner lease skipped: {error}");
            }
            #[cfg(target_os = "macos")]
            start_network_identity_observer(owner_root.clone());

            let open = MenuItem::with_id(app, "open", "Open Dashboard", true, None::<&str>)?;
            let connect = MenuItem::with_id(app, "connect", "Connect", true, None::<&str>)?;
            let disconnect =
                MenuItem::with_id(app, "disconnect", "Disconnect", true, None::<&str>)?;
            let rotate = MenuItem::with_id(app, "rotate", "Rotate exit", true, None::<&str>)?;
            let sweep = MenuItem::with_id(app, "sweep", "Health sweep", true, None::<&str>)?;
            let refresh = MenuItem::with_id(app, "refresh", "Refresh status", true, None::<&str>)?;
            // Presets and routing mode live in the tray too, so the classic
            // actions do not require opening the window.
            let mut preset_items = Vec::new();
            for name in ALLOWED_PRESETS {
                preset_items.push(MenuItem::with_id(
                    app,
                    format!("preset:{name}"),
                    name,
                    true,
                    None::<&str>,
                )?);
            }
            let preset_refs: Vec<&dyn tauri::menu::IsMenuItem<_>> = preset_items
                .iter()
                .map(|item| item as &dyn tauri::menu::IsMenuItem<_>)
                .collect();
            let presets_menu = Submenu::with_items(app, "Presets", true, &preset_refs)?;

            let mut mode_items = Vec::new();
            for mode in ["safe-list", "vpn-list", "default"] {
                mode_items.push(MenuItem::with_id(
                    app,
                    format!("routing:{mode}"),
                    mode,
                    true,
                    None::<&str>,
                )?);
            }
            let mode_refs: Vec<&dyn tauri::menu::IsMenuItem<_>> = mode_items
                .iter()
                .map(|item| item as &dyn tauri::menu::IsMenuItem<_>)
                .collect();
            let routing_menu = Submenu::with_items(app, "Routing mode", true, &mode_refs)?;
            let separator = PredefinedMenuItem::separator(app)?;
            let quit = MenuItem::with_id(app, "quit", "Quit Proxy Router", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &open,
                    &connect,
                    &disconnect,
                    &rotate,
                    &sweep,
                    &refresh,
                    &presets_menu,
                    &routing_menu,
                    &separator,
                    &quit,
                ],
            )?;

            let mut tray = TrayIconBuilder::with_id("proxy-router")
                .menu(&menu)
                .tooltip("Proxy Router")
                // A primary click should behave like a VPN client: reveal
                // the dashboard immediately. The context menu remains
                // available from the tray's secondary click.
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| {
                    let id = event.id().as_ref().to_string();
                    match id.as_str() {
                        "open" => show_dashboard(app),
                        "quit" => app.exit(0),
                        "refresh" => {
                            let handle = app.clone();
                            std::thread::spawn(move || {
                                refresh_live_status(&handle, true);
                            });
                        }
                        _ if id.starts_with("preset:") => {
                            let handle = app.clone();
                            let name = id["preset:".len()..].to_string();
                            std::thread::spawn(move || {
                                if let Err(error) = apply_preset_sync(&handle, name) {
                                    eprintln!("tray preset failed: {error}");
                                }
                            });
                        }
                        _ if id.starts_with("routing:") => {
                            let handle = app.clone();
                            let mode = id["routing:".len()..].to_string();
                            std::thread::spawn(move || {
                                if let Err(error) = set_routing_mode_sync(mode) {
                                    eprintln!("tray routing mode failed: {error}");
                                }
                                refresh_live_status(&handle, true);
                            });
                        }
                        action => {
                            // Controller calls can block: never stall the menu.
                            let handle = app.clone();
                            let action = action.to_string();
                            std::thread::spawn(move || {
                                if let Err(error) = run_router_action_sync(&handle, action) {
                                    eprintln!("tray action failed: {error}");
                                }
                            });
                        }
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_dashboard(tray.app_handle());
                    }
                });

            tray = tray.icon(tray_icon("disconnected").expect("bundled tray icon must decode"));
            tray.build(app)?;

            // Live status poller: keeps the tray truthful even while the
            // dashboard window is hidden or closed.
            let handle = app.handle().clone();
            thread::spawn(move || loop {
                refresh_live_status(&handle, false);
                thread::sleep(Duration::from_secs(POLL_SECONDS));
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_preview_status,
            measure_proxy_latency,
            get_live_status,
            cached_live_status,
            run_router_action,
            apply_preset,
            select_ruleset,
            get_config,
            get_network,
            reveal_network,
            set_network_disconnect,
            set_network_preset,
            set_network_auto,
            remove_network_preset,
            get_routing,
            set_routing_mode,
            add_route,
            remove_route,
            get_dashboard_state,
            save_dashboard_profile,
            delete_dashboard_profile,
            apply_dashboard_profile,
            save_dashboard_provider,
            delete_dashboard_provider,
            manage_dashboard_server,
            save_server_preference,
            switch_dashboard_server,
            get_exit_map,
            resolve_exit_countries,
            import_wireguard_profiles,
            set_provider_country,
            set_tray_status,
            preview_navigation_done,
            preview_rendered
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.hide().is_ok() {
                    api.prevent_close();
                }
            }
        })
        .run(tauri::generate_context!());

    // run() returns on the app's Quit action; hand the status item back to
    // the Python tray before the process exits.
    release_tray_ownership(&owner_cleanup);
    run_result.expect("Unable to open dashboard preview");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_interval_uses_the_documented_frontend_clock_origin() {
        // Clock origin = performance.now() at render navigation completion,
        // captured in the frontend. The interval is first-frame minus origin.
        assert_eq!(frame_interval_ms(100.0, 118.5), 18.5);
        assert_eq!(frame_interval_ms(100.0, 100.0), 0.0);
    }

    #[test]
    fn frame_interval_never_reports_a_negative_or_non_finite_value() {
        assert_eq!(frame_interval_ms(200.0, 100.0), 0.0);
        assert_eq!(frame_interval_ms(f64::NAN, 100.0), 0.0);
        assert_eq!(frame_interval_ms(100.0, f64::INFINITY), 0.0);
    }

    #[test]
    fn frame_timing_origin_is_set_once_then_reports_the_interval() {
        let mut timing = FrameTiming::default();
        assert_eq!(timing.record_origin(100.0), None);
        assert_eq!(timing.record_frame(118.5), Some(18.5));
        // A second frame uses the same origin, not the previous frame.
        assert_eq!(timing.record_frame(130.0), Some(30.0));
    }

    #[test]
    fn controller_returns_only_the_fixture_contract() {
        let status = get_preview_status().unwrap();
        assert_eq!(status["version"], 1);
        assert_eq!(status["source"], "fixture");
        assert_eq!(status["route_mode"], "selective");
        assert_eq!(status.as_object().unwrap().len(), 11);
    }

    #[test]
    fn tray_assets_cover_the_connection_states() {
        for state in ["connected", "connecting", "disconnected", "degraded", "failed", "offline"] {
            assert_eq!(tray_icon_bytes(state).len(), 32 * 32 * 4);
            assert_eq!(
                tray_icon(state).expect("tray asset").rgba().len(),
                32 * 32 * 4
            );
        }
    }

    #[test]
    fn tray_tooltips_are_specific_per_state() {
        assert_eq!(
            tray_tooltip("connected").unwrap(),
            "Proxy Router · Connected"
        );
        assert!(tray_tooltip("degraded").unwrap().contains("attention"));
        assert!(tray_tooltip("connecting").unwrap().contains("Connecting"));
        assert!(tray_tooltip("failed").unwrap().contains("unavailable"));
        assert!(tray_tooltip("disconnected")
            .unwrap()
            .contains("Disconnected"));
        assert!(tray_tooltip("nonsense").is_err());
    }

    #[test]
    fn tray_actions_are_whitelisted() {
        let payload = serde_json::json!({"active_providers": {"proton": "13-US-FREE-2"}});
        assert_eq!(action_args("connect", None).unwrap(), vec!["start"]);
        assert_eq!(action_args("vpn-on", None).unwrap(), vec!["vpn", "on"]);
        assert_eq!(action_args("vpn-off", None).unwrap(), vec!["vpn", "off"]);
        assert_eq!(action_args("sweep", None).unwrap(), vec!["egress", "sweep"]);
        assert_eq!(
            action_args("rotate", Some(&payload)).unwrap(),
            vec!["rotate", "proton"]
        );
        // Unrouted tray verbs stay out on purpose; disconnect is a UI action
        // (main-thread command), not a tray-menu verb.
        assert!(action_args("stop", None).is_err());
        assert!(action_args("rotate", Some(&serde_json::json!({}))).is_err());
    }

    #[test]
    fn live_readings_are_published_and_read_as_a_complete_snapshot() {
        let live = LiveStatus::default();
        live.publish(
            "failed".to_string(),
            None,
            Some("controller unavailable".to_string()),
        );

        let (state, payload, detail, age) = live.snapshot();
        assert_eq!(state, "failed");
        assert_eq!(payload, None);
        assert_eq!(detail.as_deref(), Some("controller unavailable"));
        assert!(age.is_some());
    }

    #[test]
    fn live_status_rechecks_only_down_transitions() {
        let live = LiveStatus::default();
        let up = Ok(serde_json::json!({"up": true}));
        let down = Ok(serde_json::json!({"up": false, "error": null}));
        let error: Result<Value, String> = Err("controller exited 1".to_string());

        // First reading is down: verify once (helper-managed TUN at launch).
        assert!(live.should_recheck(&down));
        live.note_fast(&down);
        // Steady-state down does not probe again.
        assert!(!live.should_recheck(&down));

        live.note_fast(&up);
        assert!(!live.should_recheck(&up));
        // up -> down and up -> error both re-verify.
        assert!(live.should_recheck(&down));
        assert!(live.should_recheck(&error));

        // A down/error reading that was already down stays fast-only.
        live.note_fast(&error);
        assert!(!live.should_recheck(&error));
        assert!(!live.should_recheck(&down));
    }

    #[test]
    fn down_streak_pays_the_full_probe_once_even_when_it_finds_an_engine() {
        // Regression for the P2 review finding on #352: a helper-managed TUN
        // engine is up but `--fast` can never see it (its PID lives in the
        // root-owned helper state dir). Recording the full "up" result as the
        // last seen state would re-run the expensive probe on every poll.
        let live = LiveStatus::default();
        let fast_down = Ok(serde_json::json!({"up": false, "mode": "proxy", "error": null}));
        let full_up: Result<Value, String> = Ok(serde_json::json!({"up": true}));

        assert!(live.should_recheck(&fast_down));
        live.note_fast(&fast_down);
        // The full probe found the engine, but the next fast reading still
        // cannot see it: the streak must not probe again.
        assert!(matches!(&full_up, Ok(status) if controller::seen_up(status)));
        assert!(!live.should_recheck(&fast_down));
        assert!(!live.should_recheck(&fast_down));

        // Once `--fast` itself sees the engine the streak resets, and a later
        // down reading is a real transition that verifies again.
        let fast_up = Ok(serde_json::json!({"up": true}));
        live.note_fast(&fast_up);
        assert!(!live.should_recheck(&fast_up));
        assert!(live.should_recheck(&fast_down));
    }

    #[test]
    fn dashboard_config_only_contains_typed_display_fields() {
        let source = serde_json::json!({
            "port": 2080,
            "preset": "school-warp",
            "providers": {
                "wireguard": {
                    "directory": "/Users/alice/private/wg",
                    "private_key": "provider-private-key",
                    "fallback_providers": ["proton", 42],
                    "auth_token": "provider-token"
                },
                "socks": {
                    "socks5": {
                        "host": "127.0.0.1",
                        "port": 2181,
                        "password": "socks-password"
                    },
                    "api_key": "provider-api-key"
                },
                "legacy": {"fallback_provider": "wireguard", "password": "legacy-secret"},
                "malformed": "provider-secret"
            },
            "routes": [{
                "id": "twitch",
                "provider": "wireguard",
                "domains": ["twitch.tv", "assets.twitch.tv", 123],
                "access_token": "route-token"
            }],
            "routing": {"mode": "vpn-list", "secret": "routing-secret"},
            "vpn": {
                "default_mode": "custom",
                "capture": "selective",
                "mtu": 1280,
                "dns_transport": "https",
                "selective": "roblox",
                "selective_provider": "cloudflare",
                "auth_token": "vpn-token",
                "extra": {"secret": "nested-secret"}
            },
            "keepalive": {"enabled": true, "interval": 30, "password": "keepalive-secret"},
            "rotation": {"interval_seconds": 600, "jitter_seconds": 20, "secret": "rotation-secret"},
            "unrecognized_secret": "top-level-secret"
        });

        let safe = dashboard_config(&source);
        assert_eq!(safe["port"], 2080);
        assert_eq!(safe["preset"], "school-warp");
        assert_eq!(safe["providers"]["wireguard"]["directory"], true);
        assert_eq!(
            safe["providers"]["wireguard"]["fallback_providers"],
            serde_json::json!(["proton"])
        );
        assert_eq!(safe["providers"]["socks"]["socks5"], true);
        assert_eq!(
            safe["providers"]["legacy"]["fallback_providers"],
            serde_json::json!(["wireguard"])
        );
        assert_eq!(
            safe["routes"][0]["domains"],
            serde_json::json!(["twitch.tv", "assets.twitch.tv"])
        );
        assert_eq!(safe["routing"]["mode"], "vpn-list");
        assert_eq!(safe["vpn"]["mtu"], 1280);
        assert_eq!(safe["vpn"]["selective"], "roblox");
        assert_eq!(safe["vpn"]["selective_provider"], "cloudflare");

        let serialized = safe.to_string();
        for secret in [
            "/Users/alice/private/wg",
            "provider-private-key",
            "provider-token",
            "socks-password",
            "provider-api-key",
            "legacy-secret",
            "route-token",
            "routing-secret",
            "vpn-token",
            "nested-secret",
            "keepalive-secret",
            "rotation-secret",
            "top-level-secret",
            "provider-secret",
        ] {
            assert!(!serialized.contains(secret), "leaked {secret}");
        }
    }

    #[test]
    fn config_bridge_rejects_objects_in_display_fields() {
        let source = serde_json::json!({
            "preset": {"secret": "display-secret"},
            "vpn": {"mtu": {"secret": "display-secret"}},
            "providers": {"vpn": {"fallback_providers": [{"secret": "display-secret"}]}}
        });
        let safe = dashboard_config(&source);
        assert!(!safe.to_string().contains("display-secret"));
        assert!(safe.get("preset").is_none());
        assert!(safe["vpn"].get("mtu").is_none());
        assert_eq!(safe["providers"]["vpn"]["fallback_providers"], serde_json::json!([]));
    }

    #[test]
    fn network_name_validation_allows_spaces_and_counts_unicode_characters() {
        assert!(valid_slug("School Wi-Fi", 255));
        assert!(valid_slug(&"界".repeat(255), 255));
        assert!(!valid_slug(&"界".repeat(256), 255));
        assert!(!valid_slug("bad\nnetwork", 255));
    }

    #[test]
    fn ruleset_selection_maps_to_fixed_argv() {
        assert_eq!(
            select_ruleset_args("roblox"),
            vec!["vpn", "select", "roblox"]
        );
        assert_eq!(
            select_ruleset_args("../../etc/passwd"),
            vec!["vpn", "select", "../../etc/passwd"]
        );
    }

    #[test]
    fn ruleset_name_validation_rejects_unknown_and_traversal() {
        let listing = serde_json::json!({
            "capture": "ruleset",
            "selected": "roblox",
            "rulesets": [
                {"name": "roblox", "usable": true},
                {"name": "school", "usable": false}
            ]
        });
        assert!(valid_ruleset_name("roblox", &listing));
        assert!(valid_ruleset_name("school", &listing));
        let too_long = "x".repeat(65);
        for bad in [
            "unknown",
            "../../etc/passwd",
            "roblox.json",
            "",
            "  ",
            "rob\nlox",
            too_long.as_str(),
        ] {
            assert!(!valid_ruleset_name(bad, &listing), "accepted {bad:?}");
        }
        // No listing at all must never authorize a name.
        assert!(!valid_ruleset_name("roblox", &serde_json::json!({})));
    }

    #[test]
    fn local_rulesets_and_routing_match_engine_schema_without_spawning_python() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("proxy-router-local-cfg-{nonce}"));
        std::fs::create_dir_all(root.join("rulesets")).unwrap();
        let cfg = serde_json::json!({
            "port": 2080,
            "providers": { "cloudflare": { "directory": "providers/cloudflare" } },
            "vpn": { "selective_provider": "cloudflare" },
            "routing": {
                "mode": "vpn-list",
                "vpn_domains": ["opencode.ai"],
                "direct_domains": [],
                "default_provider": null,
                "health_order": true
            }
        });
        std::fs::write(root.join("router.json"), cfg.to_string()).unwrap();
        std::fs::write(
            root.join("rulesets").join("roblox.json"),
            serde_json::json!({
                "provider": "cloudflare",
                "description": "Roblox destinations",
                "ip_cidr": ["128.116.0.0/17", "209.206.40.0/21"]
            })
            .to_string(),
        )
        .unwrap();

        let rulesets = read_local_rulesets(&root, &cfg);
        assert_eq!(
            rulesets,
            serde_json::json!([{
                "name": "roblox",
                "provider": "cloudflare",
                "description": "Roblox destinations",
                "usable": true,
                "cidr_count": 2
            }])
        );
        let routing = read_local_routing(&root).unwrap();
        assert_eq!(routing["mode"], "vpn-list");
        assert_eq!(routing["vpn_domains"], serde_json::json!(["opencode.ai"]));
        assert_eq!(routing["health_order"], true);
        assert_eq!(read_local_port(&root).unwrap(), 2080);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn dashboard_rulesets_only_copies_picker_fields() {
        let listing = serde_json::json!({
            "rulesets": [{
                "name": "roblox",
                "usable": true,
                "provider": "cloudflare",
                "description": "Roblox destinations",
                "cidr_count": 6,
                "cidrs": ["128.116.0.0/17"],
                "secret": "must-not-cross"
            }]
        });
        let safe = dashboard_rulesets(&listing);
        assert_eq!(
            safe,
            serde_json::json!([{
                "name": "roblox",
                "usable": true,
                "provider": "cloudflare",
                "description": "Roblox destinations",
                "cidr_count": 6
            }])
        );
        assert!(!safe.to_string().contains("must-not-cross"));
        assert_eq!(dashboard_rulesets(&serde_json::json!({})), serde_json::json!([]));
    }
}
