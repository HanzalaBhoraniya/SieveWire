#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Mutex;

use sievewire_ipc::{IpcRequest, IpcResponse, IPC_PIPE_NAME};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};

const TRAY_ID: &str = "sievewire-tray";
const MAIN_WINDOW_LABEL: &str = "main";

/// Six-state tray icon model (specs/07 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconState {
    Loading,
    Working,
    Paused,
    Warning,
    Expired,
    Update,
}

impl TrayIconState {
    fn from_label(label: &str) -> Self {
        match label.to_ascii_lowercase().as_str() {
            "loading" => Self::Loading,
            "working" | "filter" => Self::Working,
            "paused" | "stopped" => Self::Paused,
            "warning" | "error" => Self::Warning,
            "expired" => Self::Expired,
            "update" => Self::Update,
            _ => Self::Working,
        }
    }

    fn tooltip(self) -> &'static str {
        match self {
            Self::Loading => "SieveWire — Starting protection...",
            Self::Working => "SieveWire — Protection active",
            Self::Paused => "SieveWire — Protection paused",
            Self::Warning => "SieveWire — Attention required",
            Self::Expired => "SieveWire — Filter rules out of date",
            Self::Update => "SieveWire — Update available",
        }
    }
}

struct ShellState {
    tray_state: Mutex<TrayIconState>,
    next_ipc_id: Mutex<u64>,
}

impl Default for ShellState {
    fn default() -> Self {
        Self {
            tray_state: Mutex::new(TrayIconState::Working),
            next_ipc_id: Mutex::new(1),
        }
    }
}

fn next_request_id(state: &ShellState) -> u64 {
    let mut guard = state.next_ipc_id.lock().unwrap_or_else(|e| e.into_inner());
    let id = *guard;
    *guard = guard.saturating_add(1);
    id
}

fn show_or_recreate_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        return;
    }

    let _ = WebviewWindowBuilder::new(
        app,
        MAIN_WINDOW_LABEL,
        WebviewUrl::App("index.html".into()),
    )
    .title("SieveWire")
    .inner_size(1220.0, 780.0)
    .min_inner_size(900.0, 600.0)
    .center()
    .build();
}

#[cfg(windows)]
fn send_pipe_request(request: &IpcRequest) -> Result<IpcResponse, String> {
    use std::io::{BufRead, BufReader, Read, Write};

    let pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(IPC_PIPE_NAME)
        .map_err(|e| format!("failed to connect to {IPC_PIPE_NAME}: {e}"))?;

    let mut writer = pipe
        .try_clone()
        .map_err(|e| format!("failed to clone pipe handle: {e}"))?;
    let payload = sievewire_ipc::encode_ipc_line(request)
        .map_err(|e| format!("failed to encode IPC request: {e}"))?;
    writer
        .write_all(&payload)
        .map_err(|e| format!("failed to write IPC request: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("failed to flush IPC request: {e}"))?;

    let max_bytes = sievewire_ipc::MAX_IPC_FRAME_BYTES;
    let mut reader = BufReader::new(pipe.take((max_bytes + 1) as u64));
    let mut line = Vec::new();
    let bytes = reader
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("failed to read IPC response: {e}"))?;
    if bytes == 0 {
        return Err("sievewire-svc closed the IPC pipe".into());
    }
    if line.len() > max_bytes {
        return Err(format!("IPC response exceeded {max_bytes} byte limit"));
    }

    sievewire_ipc::decode_ipc_line::<IpcResponse>(&line)
        .map_err(|e| format!("failed to decode IPC response: {e}"))
}

#[cfg(not(windows))]
fn send_pipe_request(_request: &IpcRequest) -> Result<IpcResponse, String> {
    Err("Windows Named Pipe IPC is unavailable on this platform".into())
}

#[tauri::command]
async fn ipc_call(request: IpcRequest) -> Result<IpcResponse, String> {
    tauri::async_runtime::spawn_blocking(move || send_pipe_request(&request))
        .await
        .map_err(|e| format!("IPC worker failed: {e}"))?
}

#[tauri::command]
fn set_tray_state(app: AppHandle, state: String) -> Result<(), String> {
    let parsed = TrayIconState::from_label(&state);
    if let Some(shell) = app.try_state::<ShellState>() {
        *shell.tray_state.lock().unwrap_or_else(|e| e.into_inner()) = parsed;
    }
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(parsed.tooltip()));
    }
    Ok(())
}

#[tauri::command]
fn send_toast(title: String, body: String) -> Result<(), String> {
    #[cfg(windows)]
    {
        // Hook reserved for native WinRT Toast notification delivery via AppUserModelID.
        let _ = (title, body);
    }
    #[cfg(not(windows))]
    {
        let _ = (title, body);
    }
    Ok(())
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    app.exit(0);
}

fn dispatch_tray_ipc(app: &AppHandle, service: &str, method: &str, params: serde_json::Value) {
    let id = app
        .try_state::<ShellState>()
        .map(|s| next_request_id(&s))
        .unwrap_or(1);
    let req = IpcRequest {
        id,
        service: service.to_string(),
        method: method.to_string(),
        params,
    };
    tauri::async_runtime::spawn_blocking(move || {
        let _ = send_pipe_request(&req);
    });
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open_item = MenuItemBuilder::with_id("open", "Open SieveWire").build(app)?;
    let toggle_item = MenuItemBuilder::with_id("toggle", "Toggle Protection").build(app)?;
    let pause_item = MenuItemBuilder::with_id("pause30", "Pause 30s").build(app)?;
    let log_item = MenuItemBuilder::with_id("log", "Open Filtering Log").build(app)?;
    let quit_item = MenuItemBuilder::with_id("quit", "Quit").build(app)?;

    let menu = MenuBuilder::new(app)
        .items(&[&open_item, &toggle_item, &pause_item, &log_item, &quit_item])
        .build()?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip(TrayIconState::Working.tooltip())
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_or_recreate_main_window(app),
            "toggle" => {
                let current = app
                    .try_state::<ShellState>()
                    .map(|s| *s.tray_state.lock().unwrap_or_else(|e| e.into_inner()))
                    .unwrap_or(TrayIconState::Working);
                if current == TrayIconState::Working {
                    dispatch_tray_ipc(app, "protection", "stop", serde_json::json!({}));
                    let _ = set_tray_state(app.clone(), "paused".into());
                } else {
                    dispatch_tray_ipc(app, "protection", "start", serde_json::json!({}));
                    let _ = set_tray_state(app.clone(), "working".into());
                }
            }
            "pause30" => {
                dispatch_tray_ipc(
                    app,
                    "protection",
                    "pause",
                    serde_json::json!({ "seconds": 30 }),
                );
                let _ = set_tray_state(app.clone(), "paused".into());
            }
            "log" => {
                show_or_recreate_main_window(app);
                let _ = app.emit("sievewire://navigate", "FilteringLog");
            }
            "quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_or_recreate_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    let _ = builder.build(app)?;
    Ok(())
}

fn main() {
    let app = tauri::Builder::default()
        .manage(ShellState::default())
        .invoke_handler(tauri::generate_handler![
            ipc_call,
            set_tray_state,
            send_toast,
            quit_app
        ])
        .setup(|app| {
            build_tray(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Destroy WebView2 on close-to-tray so background filtering stays ultra-low-RAM.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.destroy();
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building SieveWire desktop shell");

    app.run(|_app_handle, event| {
        // Keep the tray host alive when the WebView2 window is destroyed.
        if let RunEvent::ExitRequested { api, code, .. } = event {
            if code.is_none() {
                api.prevent_exit();
            }
        }
    });
}
