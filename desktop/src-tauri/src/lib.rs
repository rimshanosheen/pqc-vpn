//! Tauri desktop shell.
//!
//! Week 4: window + system tray. Week 5: `device_state` implements
//! `core::state::DeviceState` with `sysinfo`. Week 8 (the first vertical
//! slice): `traffic` implements `core::state::TrafficSignals` (Layer 2's
//! live inputs), and Connect now runs the real loop in `vpn`: live readings
//! → anomaly layers → RL agent → real handshakes against the server, every
//! 5 s, each tick pushed to the frontend as a `vpn-event`.
//!
//! Week 9: the tunnel is real. `wg_tunnel` configures a local WireGuard
//! interface with the PQC-derived PSK, `wg_identity` keeps the client's
//! WireGuard key across runs, and `relay_client` runs Member 2's
//! WireGuard-over-TCP relay in-process.

pub mod device_state;
pub mod killswitch;
pub mod macos_helper;
pub mod relay_client;
pub mod traffic;
pub mod vpn;
pub mod wg_identity;
pub mod wg_tunnel;

use std::sync::Mutex;

use serde::Serialize;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, State};
use vpn_core::state::DeviceState;

use device_state::SysinfoDeviceState;
use vpn::{ClientConfig, Running, SessionEvent};

/// Connection state the frontend can read and drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    /// No session, and the kill switch is still blocking the internet: the
    /// app or its session ended without the user disconnecting.
    Blocked,
}

/// The status when no session is running.
fn resting_status() -> ConnectionStatus {
    if killswitch::engaged() {
        ConnectionStatus::Blocked
    } else {
        ConnectionStatus::Disconnected
    }
}

/// App-wide state, managed by Tauri and shared across command invocations.
struct AppState {
    status: Mutex<ConnectionStatus>,
    device: SysinfoDeviceState,
    session: Mutex<Option<Running>>,
    /// The thread stopping the last disconnected session. Its tear-down
    /// removes the one `qrypt0` interface every session shares, so a new
    /// session must not start until it has finished (live finding on
    /// macOS, Week 12: Disconnect during the password prompt, then Connect,
    /// and the old session's tear-down removed the new session's tunnel).
    stopping: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// A `DeviceState` reading, shaped for the frontend. Plain fields rather
/// than reusing `vpn_core::state::ConnectionType` directly — `core` does not
/// (and should not) depend on `serde`, so the enum has no `Serialize` impl;
/// its `Debug` output ("Wired" / "WifiOrUnknown" / "Cellular") is sent
/// as-is instead.
#[derive(Debug, Clone, Serialize)]
struct DeviceSnapshot {
    cpu_load: f32,
    ram_available_fraction: f32,
    /// `None` when the latency probe's target was unreachable.
    latency_ms: Option<f64>,
    upload_rate_bytes_per_sec: f64,
    connection_type: String,
}

/// Reads the five `DeviceState` values live from this machine, on demand.
#[tauri::command]
fn device_snapshot(state: State<AppState>) -> DeviceSnapshot {
    let device = &state.device;

    // cpu_load blocks ~200ms (sysinfo's minimum sample interval) and
    // latency blocks up to ~1s (the ping timeout).
    let cpu_load = device.cpu_load();
    let ram_available_fraction = device.ram_available_fraction();
    let latency_ms = device.latency().map(|d| d.as_secs_f64() * 1000.0);
    let upload_rate_bytes_per_sec = device.upload_rate_bytes_per_sec();
    let connection_type = format!("{:?}", device.connection_type());

    DeviceSnapshot {
        cpu_load,
        ram_available_fraction,
        latency_ms,
        upload_rate_bytes_per_sec,
        connection_type,
    }
}

fn set_status(app: &AppHandle, status: ConnectionStatus) {
    *app.state::<AppState>().status.lock().expect("status mutex poisoned") = status;
    let _ = app.emit("vpn-status", status);
}

/// The server address and pinned key the app ships with, for the
/// frontend's connection form.
///
/// The app always routes all traffic through the VPN. `ClientConfig`'s own
/// default stays split, for the headless examples and test scripts.
#[tauri::command]
fn default_config() -> ClientConfig {
    ClientConfig { routing: vpn::RouteMode::Full, ..ClientConfig::default() }
}

/// Starts a session: the handshake and the 5-second loop run on a
/// background thread, so this returns `Connecting` straight away. Progress
/// arrives as `vpn-event` (connected / tick / error / stopped) and
/// `vpn-status` events.
#[tauri::command]
fn connect(
    app: AppHandle,
    state: State<AppState>,
    mut config: ClientConfig,
) -> Result<ConnectionStatus, String> {
    // The server's key ships with the app; nothing the webview sends can
    // replace it.
    config.verifying_key_hex = ClientConfig::default().verifying_key_hex;
    let mut slot = state.session.lock().expect("session mutex poisoned");
    // A session whose thread has ended (a failed handshake, an error, or the
    // loop stopping by itself) is not "connected": clear it, or Connect
    // would refuse forever with no Disconnect on offer (Member 2, Week 12).
    if slot.as_ref().is_some_and(vpn::Running::is_finished) {
        if let Some(done) = slot.take() {
            done.stop();
        }
    }
    if slot.is_some() {
        return Err("already connected; disconnect first".into());
    }
    if state.stopping.lock().expect("stopping mutex poisoned").as_ref().is_some_and(|h| !h.is_finished()) {
        return Err("the previous session is still shutting down (if a password prompt is open, \
                    finish or cancel it first); try again in a moment"
            .into());
    }

    // The client's WireGuard identity and (while up) its tunnel config live
    // in the per-user app data directory.
    let data_dir = data_dir(&app);

    // Set before the session starts: one that fails at once reports its own
    // status, which must not be overwritten.
    set_status(&app, ConnectionStatus::Connecting);
    let events = app.clone();
    let running = vpn::start(config, data_dir, move |event| {
        match &event {
            SessionEvent::Connected { .. } => set_status(&events, ConnectionStatus::Connected),
            SessionEvent::Error { .. } | SessionEvent::Stopped => {
                set_status(&events, resting_status());
            }
            SessionEvent::Tick(_) => {}
        }
        let _ = events.emit("vpn-event", event);
    })
    .inspect_err(|_| set_status(&app, resting_status()))?;

    *slot = Some(running);
    Ok(*state.status.lock().expect("status mutex poisoned"))
}

fn data_dir(app: &AppHandle) -> std::path::PathBuf {
    app.path().app_local_data_dir().unwrap_or_else(|_| wg_identity::default_data_dir())
}

/// Ends the block a session left behind when it ended without the user
/// disconnecting, and removes its tunnel.
#[tauri::command(async)]
fn restore_internet(app: AppHandle, state: State<AppState>) -> Result<ConnectionStatus, String> {
    let mut slot = state.session.lock().expect("session mutex poisoned");
    if slot.as_ref().is_some_and(|r| !r.is_finished()) {
        return Err("a session is running; disconnect instead".into());
    }
    drop(slot.take());
    vpn::restore_internet(&data_dir(&app))?;
    let status = resting_status();
    set_status(&app, status);
    Ok(status)
}

/// `argv[1]` that only does what "Restore internet" does, for the
/// uninstaller and for a computer where the app's window won't open.
pub const RESTORE_FLAG: &str = "--restore-internet";

/// Runs [`RESTORE_FLAG`] if this process was started with it.
pub fn restore_if_requested() -> Option<i32> {
    if std::env::args().nth(1).as_deref() != Some(RESTORE_FLAG) {
        return None;
    }
    // Tauri's app_local_data_dir for our identifier, without starting Tauri.
    let dir = std::env::var_os("LOCALAPPDATA")
        .map(|d| std::path::PathBuf::from(d).join("com.pqcvpn.desktop"))
        .unwrap_or_else(wg_identity::default_data_dir);
    Some(match vpn::restore_internet(&dir) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    })
}

/// Stops the session loop and tears the tunnel down. The loop finishes its
/// current tick first, so this waits on a helper thread rather than
/// blocking the UI.
#[tauri::command]
fn disconnect(app: AppHandle, state: State<AppState>) -> ConnectionStatus {
    if let Some(running) = state.session.lock().expect("session mutex poisoned").take() {
        let handle = std::thread::spawn(move || running.stop());
        *state.stopping.lock().expect("stopping mutex poisoned") = Some(handle);
    }
    set_status(&app, ConnectionStatus::Disconnected);
    ConnectionStatus::Disconnected
}

/// Who times key rotation: the RL agent, or a fixed timer of one of
/// `vpn::REKEY_INTERVALS_MIN`. Applies to a running session from its next
/// tick; with none running it only validates, since `connect` carries the
/// choice in its config.
#[tauri::command]
fn set_key_rotation(state: State<AppState>, rl_agent: bool, interval_min: u32) -> Result<(), String> {
    let rotation = vpn::key_rotation(rl_agent, interval_min)?;
    if let Some(running) = state.session.lock().expect("session mutex poisoned").as_ref() {
        running.set_rotation(rotation);
    }
    Ok(())
}

/// Lets the frontend read the current status without changing it — used on
/// startup and whenever the window regains focus.
#[tauri::command]
fn connection_status(state: State<AppState>) -> ConnectionStatus {
    *state.status.lock().expect("status mutex poisoned")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(AppState {
            status: Mutex::new(resting_status()),
            device: SysinfoDeviceState::new(),
            session: Mutex::new(None),
            stopping: Mutex::new(None),
        })
        .setup(|app| {
            // macOS: a session killed outright (kill -9, power loss) leaves
            // qrypt0.conf (private key + last PSK) behind; its root helper
            // already removed the interface. No session is running yet, so
            // shred the leftover. Not on Windows, where a tunnel service
            // left by a crash may still be reading it until bring_up
            // replaces it.
            #[cfg(target_os = "macos")]
            if let Ok(dir) = app.path().app_local_data_dir() {
                wg_identity::shred(&dir.join(format!("{}.conf", wg_tunnel::TUNNEL_NAME)));
                wg_identity::shred(&dir.join(format!("{}.psk", wg_tunnel::TUNNEL_NAME)));
            }

            // System tray: an icon plus a minimal Quit menu.
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;

            let tray_menu = Menu::with_items(app, &[&quit_item])?;

            TrayIconBuilder::new()
                .icon(
                    app.default_window_icon()
                        .expect("the app icon is bundled at build time")
                        .clone(),
                )
                .menu(&tray_menu)
                .show_menu_on_left_click(true)
                .on_menu_event(|app, event| {
                    if event.id.as_ref() == "quit" {
                        app.exit(0);
                    }
                })
                .build(app)?;

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            connect,
            disconnect,
            connection_status,
            device_snapshot,
            default_config,
            set_key_rotation,
            restore_internet
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            // Quit (tray, Cmd+Q, last window closed) ends the process without
            // dropping AppState, so a running session never tore its tunnel
            // down or shredded qrypt0.conf (private key + current PSK). Found
            // on macOS (Week 12), where the root helper removed the interface
            // but the config file stayed in the app data directory.
            if let tauri::RunEvent::Exit = event {
                let running = app.state::<AppState>().session.lock().ok().and_then(|mut s| s.take());
                if let Some(running) = running {
                    running.stop();
                }
            }
        });
}
