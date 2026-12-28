//! `sievewire-svc.exe` entrypoint.
//!
//! Supports `--console` for foreground local debugging without Windows SCM registration.

use sievewire_ipc::IPC_PIPE_NAME;
use sievewire_svc::{ServiceConfig, ServiceRuntime};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let console_mode = args.iter().any(|a| a == "--console");

    let cfg = ServiceConfig {
        console_mode,
        ..ServiceConfig::default()
    };
    let runtime = ServiceRuntime::new(cfg);

    if let Err(err) = runtime.start() {
        eprintln!("[sievewire-svc] startup failed: {err}");
        std::process::exit(1);
    }

    if console_mode {
        println!("[sievewire-svc] running in --console mode; IPC pipe: {IPC_PIPE_NAME}");
    }

    let _ = tokio::signal::ctrl_c().await;
    runtime.stop();
}
