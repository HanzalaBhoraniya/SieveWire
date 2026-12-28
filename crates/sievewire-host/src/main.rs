//! `sievewire-host.exe` stdio entrypoint supporting `/register` and `/unregister`.

use std::io;

use sievewire_host::{
    dispatch_command, generate_manifest, manifest_filename, read_frame, write_frame, BrowserKind,
    HostIpcClient, RequestMessage, ARG_REGISTER, ARG_UNREGISTER, NATIVE_HOST_ID,
};
use sievewire_ipc::{IpcRequest, IpcResponse, IPC_PIPE_NAME};

struct LocalStubClient;

impl HostIpcClient for LocalStubClient {
    fn call(&mut self, req: IpcRequest) -> Result<IpcResponse, String> {
        Ok(IpcResponse {
            id: req.id,
            ok: true,
            result: serde_json::json!({
                "pipe": IPC_PIPE_NAME,
                "service": req.service,
                "method": req.method,
                "isProtectionEnabled": true,
                "isHttpsFilteringEnabled": true
            }),
            error_code: 0,
            error_description: None,
        })
    }

    fn start_app(&mut self) -> Result<bool, String> {
        Ok(true)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == ARG_REGISTER) {
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "sievewire-host.exe".into());
        for browser in BrowserKind::ALL {
            let manifest = generate_manifest(browser, &exe);
            let filename = manifest_filename(browser);
            let json = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
            println!("[register] {filename} ({NATIVE_HOST_ID})\n{json}");
        }
        return;
    }

    if args.iter().any(|a| a == ARG_UNREGISTER) {
        for browser in BrowserKind::ALL {
            println!("[unregister] {}", manifest_filename(browser));
        }
        return;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut client = LocalStubClient;
    let mut seq: u64 = 1;

    while let Ok(Some(bytes)) = read_frame(&mut reader) {
        if let Ok(req) = serde_json::from_slice::<RequestMessage>(&bytes) {
            let resp = dispatch_command(&mut client, &req, seq);
            seq += 1;
            if let Ok(payload) = serde_json::to_vec(&resp) {
                let _ = write_frame(&mut writer, &payload);
            }
        }
    }
}
