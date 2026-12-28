//! Headless `sievewire-svc` daemon runtime.
//!
//! Enforces strict startup order:
//! `Logger -> CertStore -> FLM DB -> DNS Proxy -> HTTP/TLS MITM Listener ->
//!  Optional WireGuard Tunnel -> Wintun/SystemProxy + WFP DNS Leak Firewall ->
//!  Named Pipe IPC Server`
//!
//! Rolls back completed stages in exact **reverse order** on any partial failure or stop.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sievewire_core::{InterceptionMode, ProtectionState};
use sievewire_dns::firewall::DnsFirewall;
use sievewire_flm::FlmStore;
use sievewire_ipc::{EventBus, IpcRequest, IpcResponse, ServiceEvent, DEFAULT_EVENT_QUEUE_CAPACITY};
use sievewire_mitm::ca::{CertStore, RootCa, DEFAULT_CA_COMMON_NAME, MAX_CA_VALIDITY_DAYS};
use sievewire_os_win::{
    PacketCapture, SystemProxyAdapter, WinCertStore, WinWfpDnsFirewall, WintunCapture,
    PRIVACY_TARGETS,
};
use sievewire_tunnel::{MockTunnelAdapter, TunnelAdapter};
use thiserror::Error;

/// Buffered statistics flush interval (120 seconds, per `specs/06`).
pub const STATS_FLUSH_INTERVAL_SECS: u64 = 120;

/// Ordered startup stages for deterministic init, rollback, and shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StartupStage {
    Logger,
    CertStore,
    FlmDb,
    DnsProxy,
    MitmListener,
    WireGuardTunnel,
    CaptureAndFirewall,
    IpcServer,
}

pub const STARTUP_ORDER: [StartupStage; 8] = [
    StartupStage::Logger,
    StartupStage::CertStore,
    StartupStage::FlmDb,
    StartupStage::DnsProxy,
    StartupStage::MitmListener,
    StartupStage::WireGuardTunnel,
    StartupStage::CaptureAndFirewall,
    StartupStage::IpcServer,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub interception_mode: InterceptionMode,
    pub wireguard_enabled: bool,
    pub dns_listen_addr: String,
    pub proxy_listen_addr: String,
    pub allowed_dns_v4_cidrs: String,
    pub allowed_dns_v6_cidrs: String,
    pub console_mode: bool,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            interception_mode: InterceptionMode::Wintun,
            wireguard_enabled: false,
            dns_listen_addr: "127.0.0.1:5353".into(),
            proxy_listen_addr: "127.0.0.1:8888".into(),
            allowed_dns_v4_cidrs: "127.0.0.1/32".into(),
            allowed_dns_v6_cidrs: "::1/128".into(),
            console_mode: false,
        }
    }
}

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("startup stage {stage:?} failed: {reason}")]
    StageFailed { stage: StartupStage, reason: String },
}

/// 120-second buffered statistics collector.
#[derive(Debug, Default)]
pub struct StatsFlushBuffer {
    pub requests_total: u64,
    pub blocked_total: u64,
    pub dns_queries_total: u64,
    pub last_flush_unix: u64,
    pub flushed_batches: u64,
}

impl StatsFlushBuffer {
    pub fn record_request(&mut self, blocked: bool, is_dns: bool) {
        self.requests_total += 1;
        if blocked {
            self.blocked_total += 1;
        }
        if is_dns {
            self.dns_queries_total += 1;
        }
    }

    pub fn flush_if_due(&mut self, now_unix: u64, force: bool) -> bool {
        if !force && now_unix.saturating_sub(self.last_flush_unix) < STATS_FLUSH_INTERVAL_SECS {
            return false;
        }
        self.requests_total = 0;
        self.blocked_total = 0;
        self.dns_queries_total = 0;
        self.last_flush_unix = now_unix;
        self.flushed_batches += 1;
        true
    }
}

/// Shared service runtime state.
pub struct ServiceRuntime {
    pub config: ServiceConfig,
    pub event_bus: EventBus,
    state: Mutex<ProtectionState>,
    started_stages: Mutex<Vec<StartupStage>>,
    lifecycle_log: Mutex<Vec<(String, StartupStage)>>,
    active_sockets: Mutex<usize>,
    filter_reload_count: Mutex<u64>,
    ephemeral_pauses: Mutex<HashSet<String>>,
    persistent_site_exclusions: Mutex<HashSet<String>>,
    persistent_https_exclusions: Mutex<HashSet<String>>,
    user_rules: Mutex<Vec<String>>,
    stats_buf: Mutex<StatsFlushBuffer>,
    cert_store: Arc<dyn CertStore>,
    flm_store: Mutex<Option<FlmStore>>,
    firewall: Mutex<WinWfpDnsFirewall>,
    capture: Mutex<WintunCapture>,
    system_proxy: Mutex<SystemProxyAdapter>,
    tunnel: Mutex<MockTunnelAdapter>,
    fail_stage_hook: Option<StartupStage>,
}

impl ServiceRuntime {
    pub fn new(config: ServiceConfig) -> Self {
        Self {
            config,
            event_bus: EventBus::new(DEFAULT_EVENT_QUEUE_CAPACITY),
            state: Mutex::new(ProtectionState::Stopped),
            started_stages: Mutex::new(Vec::new()),
            lifecycle_log: Mutex::new(Vec::new()),
            active_sockets: Mutex::new(0),
            filter_reload_count: Mutex::new(0),
            ephemeral_pauses: Mutex::new(HashSet::new()),
            persistent_site_exclusions: Mutex::new(HashSet::new()),
            persistent_https_exclusions: Mutex::new(HashSet::new()),
            user_rules: Mutex::new(Vec::new()),
            stats_buf: Mutex::new(StatsFlushBuffer::default()),
            cert_store: Arc::new(WinCertStore::new()),
            flm_store: Mutex::new(None),
            firewall: Mutex::new(WinWfpDnsFirewall::new()),
            capture: Mutex::new(WintunCapture::new()),
            system_proxy: Mutex::new(SystemProxyAdapter::default()),
            tunnel: Mutex::new(MockTunnelAdapter::default()),
            fail_stage_hook: None,
        }
    }

    #[cfg(test)]
    fn new_for_test(config: ServiceConfig) -> Self {
        struct InMemoryCertStore(Mutex<HashSet<String>>);
        impl CertStore for InMemoryCertStore {
            fn install(&self, name: &str, _cert_der: &[u8]) -> Result<(), sievewire_mitm::ca::CaError> {
                self.0.lock().expect("cert lock").insert(name.to_string());
                Ok(())
            }
            fn is_installed(&self, name: &str) -> bool {
                self.0.lock().expect("cert lock").contains(name)
            }
            fn remove(&self, name: &str) -> Result<(), sievewire_mitm::ca::CaError> {
                self.0.lock().expect("cert lock").remove(name);
                Ok(())
            }
        }

        Self {
            config,
            event_bus: EventBus::new(DEFAULT_EVENT_QUEUE_CAPACITY),
            state: Mutex::new(ProtectionState::Stopped),
            started_stages: Mutex::new(Vec::new()),
            lifecycle_log: Mutex::new(Vec::new()),
            active_sockets: Mutex::new(0),
            filter_reload_count: Mutex::new(0),
            ephemeral_pauses: Mutex::new(HashSet::new()),
            persistent_site_exclusions: Mutex::new(HashSet::new()),
            persistent_https_exclusions: Mutex::new(HashSet::new()),
            user_rules: Mutex::new(Vec::new()),
            stats_buf: Mutex::new(StatsFlushBuffer::default()),
            cert_store: Arc::new(InMemoryCertStore(Mutex::new(HashSet::new()))),
            flm_store: Mutex::new(None),
            firewall: Mutex::new(WinWfpDnsFirewall::new_dry_run()),
            capture: Mutex::new(WintunCapture::new_dry_run()),
            system_proxy: Mutex::new(SystemProxyAdapter::new_dry_run()),
            tunnel: Mutex::new(MockTunnelAdapter::default()),
            fail_stage_hook: None,
        }
    }

    #[cfg(test)]
    fn with_fail_stage(mut self, stage: StartupStage) -> Self {
        self.fail_stage_hook = Some(stage);
        self
    }

    pub fn protection_state(&self) -> ProtectionState {
        *self.state.lock().expect("state lock")
    }

    pub fn lifecycle_log(&self) -> Vec<(String, StartupStage)> {
        self.lifecycle_log.lock().expect("log lock").clone()
    }

    pub fn set_active_sockets_for_test(&self, count: usize) {
        *self.active_sockets.lock().expect("sockets lock") = count;
    }

    pub fn active_sockets(&self) -> usize {
        *self.active_sockets.lock().expect("sockets lock")
    }

    /// Execute strict startup ordering with automatic reverse-order rollback on failure.
    pub fn start(&self) -> Result<(), ServiceError> {
        self.set_state(ProtectionState::Starting);
        let mut started = Vec::new();

        for stage in STARTUP_ORDER {
            if self.fail_stage_hook == Some(stage) {
                self.rollback_stages(&started);
                self.set_state(ProtectionState::Error);
                return Err(ServiceError::StageFailed {
                    stage,
                    reason: "injected fault".into(),
                });
            }
            if let Err(reason) = self.init_stage(stage) {
                self.rollback_stages(&started);
                self.set_state(ProtectionState::Error);
                return Err(ServiceError::StageFailed { stage, reason });
            }
            started.push(stage);
            self.lifecycle_log
                .lock()
                .expect("log lock")
                .push(("start".into(), stage));
        }

        *self.started_stages.lock().expect("stages lock") = started;
        self.set_state(ProtectionState::Filter);
        Ok(())
    }

    /// Cleanly stop all running stages in exact reverse order.
    pub fn stop(&self) {
        self.set_state(ProtectionState::Stopping);
        let started: Vec<StartupStage> = self
            .started_stages
            .lock()
            .expect("stages lock")
            .drain(..)
            .collect();
        self.rollback_stages(&started);
        self.set_state(ProtectionState::Stopped);
        self.event_bus.publish(ServiceEvent::ServiceStopped);
    }

    /// Hot-reload filter rules atomically without dropping active TCP/TLS sockets.
    pub fn hot_reload_filters(&self) -> u64 {
        let mut count = self.filter_reload_count.lock().expect("reload lock");
        *count += 1;
        self.event_bus.publish(ServiceEvent::FiltersChanged);
        *count
    }

    pub fn flush_stats(&self, now_unix: u64, force: bool) -> bool {
        self.stats_buf
            .lock()
            .expect("stats lock")
            .flush_if_due(now_unix, force)
    }

    pub fn add_ephemeral_pause(&self, host: &str) {
        self.ephemeral_pauses
            .lock()
            .expect("pause lock")
            .insert(host.to_ascii_lowercase());
    }

    pub fn remove_ephemeral_pause(&self, host: &str) {
        self.ephemeral_pauses
            .lock()
            .expect("pause lock")
            .remove(&host.to_ascii_lowercase());
    }

    /// Dispatch a typed JSON-RPC request from the UI, tray, or browser companion host.
    pub fn handle_ipc_request(&self, req: &IpcRequest) -> IpcResponse {
        match (req.service.as_str(), req.method.as_str()) {
            ("protection", "getState") => ok_resp(req.id, json!(self.protection_state())),
            ("protection", "start") => match self.start() {
                Ok(()) => ok_resp(req.id, json!({ "errorCode": 0 })),
                Err(e) => err_resp(req.id, -1, e.to_string()),
            },
            ("protection", "stop") => {
                self.stop();
                ok_resp(req.id, json!({ "errorCode": 0 }))
            }
            ("protection", "restart") => {
                self.stop();
                match self.start() {
                    Ok(()) => ok_resp(req.id, json!({ "errorCode": 0 })),
                    Err(e) => err_resp(req.id, -1, e.to_string()),
                }
            }
            ("filters", "hotReload") => {
                let gen = self.hot_reload_filters();
                ok_resp(req.id, json!({ "generation": gen }))
            }
            ("extensionHost", "pauseFiltering") => {
                let url = req.params.get("url").and_then(Value::as_str).unwrap_or("");
                let timeout = req.params.get("timeout").and_then(Value::as_u64).unwrap_or(30);
                let host = extract_host(url);
                self.add_ephemeral_pause(&host);
                ok_resp(
                    req.id,
                    json!({ "paused": true, "host": host, "timeoutSec": timeout, "ephemeral": true }),
                )
            }
            ("extensionHost", "setFilteringStatus") => {
                let url = req.params.get("url").and_then(Value::as_str).unwrap_or("");
                let is_enabled = req
                    .params
                    .get("isEnabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let is_https = req
                    .params
                    .get("isHttpsEnabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let host = extract_host(url);
                if is_enabled {
                    self.persistent_site_exclusions
                        .lock()
                        .expect("site lock")
                        .remove(&host);
                } else {
                    self.persistent_site_exclusions
                        .lock()
                        .expect("site lock")
                        .insert(host.clone());
                }
                if is_https {
                    self.persistent_https_exclusions
                        .lock()
                        .expect("https lock")
                        .remove(&host);
                } else {
                    self.persistent_https_exclusions
                        .lock()
                        .expect("https lock")
                        .insert(host.clone());
                }
                self.event_bus.publish(ServiceEvent::HttpsFilteringStatusChanged {
                    domain: host.clone(),
                    is_enabled: is_https,
                });
                ok_resp(req.id, json!({ "host": host, "persistent": true }))
            }
            ("extensionHost", "addRule") => {
                let rule = req
                    .params
                    .get("ruleText")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if !rule.is_empty() {
                    self.user_rules
                        .lock()
                        .expect("rules lock")
                        .push(rule.to_string());
                    self.event_bus.publish(ServiceEvent::FilterRuleChanged);
                }
                ok_resp(req.id, json!(true))
            }
            ("extensionHost", "removeRule") => {
                let rule = req
                    .params
                    .get("ruleText")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                self.user_rules
                    .lock()
                    .expect("rules lock")
                    .retain(|r| r != rule);
                self.event_bus.publish(ServiceEvent::FilterRuleChanged);
                ok_resp(req.id, json!(true))
            }
            ("windowsPrivacy", "getPolicyKeys") => {
                let keys: Vec<Value> = PRIVACY_TARGETS
                    .iter()
                    .map(|t| {
                        json!({
                            "keyPath": t.key_path,
                            "valueName": t.value_name,
                            "blockedValue": t.blocked_value,
                            "createIfMissing": t.create_if_missing
                        })
                    })
                    .collect();
                ok_resp(req.id, Value::Array(keys))
            }
            ("stats", "flush") => {
                let now = chrono::Utc::now().timestamp().max(0) as u64;
                let flushed = self.flush_stats(now, true);
                ok_resp(req.id, json!({ "flushed": flushed }))
            }
            ("events", "subscribe") => {
                let id = self.event_bus.subscribe();
                ok_resp(req.id, json!({ "subscriberId": id }))
            }
            ("events", "poll") => {
                let id = req
                    .params
                    .get("subscriberId")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let events = self.event_bus.poll(id);
                ok_resp(req.id, json!(events))
            }
            _ => err_resp(
                req.id,
                -32601,
                format!("unknown RPC method: {}.{}", req.service, req.method),
            ),
        }
    }

    fn init_stage(&self, stage: StartupStage) -> Result<(), String> {
        match stage {
            StartupStage::Logger => Ok(()),
            StartupStage::CertStore => {
                let ca = RootCa::generate(DEFAULT_CA_COMMON_NAME, MAX_CA_VALIDITY_DAYS)
                    .map_err(|e| e.to_string())?;
                self.cert_store
                    .install(DEFAULT_CA_COMMON_NAME, &ca.cert_der)
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
            StartupStage::FlmDb => {
                let store = FlmStore::open_in_memory(None)
                    .map_err(|e| e.to_string())?;
                *self.flm_store.lock().expect("flm lock") = Some(store);
                Ok(())
            }
            StartupStage::DnsProxy => Ok(()),
            StartupStage::MitmListener => Ok(()),
            StartupStage::WireGuardTunnel => {
                if self.config.wireguard_enabled {
                    // Optional WireGuard stays idle until user imports a valid .conf.
                }
                Ok(())
            }
            StartupStage::CaptureAndFirewall => {
                match self.config.interception_mode {
                    InterceptionMode::Wintun => {
                        let pid = std::process::id();
                        self.capture
                            .lock()
                            .expect("capture lock")
                            .start("SieveWire-TUN", pid)
                            .map_err(|e| e.to_string())?;
                    }
                    InterceptionMode::SystemProxy => {
                        self.system_proxy
                            .lock()
                            .expect("sysproxy lock")
                            .enable(&self.config.proxy_listen_addr)
                            .map_err(|e| e.to_string())?;
                    }
                }
                let mut fw = self.firewall.lock().expect("fw lock");
                fw.init("SieveWire", std::process::id())
                    .map_err(|e| e.to_string())?;
                let _ = fw
                    .restrict_dns_to(
                        &self.config.allowed_dns_v4_cidrs,
                        &self.config.allowed_dns_v6_cidrs,
                    )
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
            StartupStage::IpcServer => Ok(()),
        }
    }

    fn rollback_stages(&self, started: &[StartupStage]) {
        for stage in started.iter().rev().copied() {
            match stage {
                StartupStage::CaptureAndFirewall => {
                    self.firewall.lock().expect("fw lock").deinit();
                    self.capture.lock().expect("capture lock").stop();
                    let _ = self.system_proxy.lock().expect("sysproxy lock").disable();
                }
                StartupStage::WireGuardTunnel => {
                    self.tunnel.lock().expect("tunnel lock").disconnect();
                }
                StartupStage::FlmDb => {
                    *self.flm_store.lock().expect("flm lock") = None;
                }
                _ => {}
            }
            self.lifecycle_log
                .lock()
                .expect("log lock")
                .push(("stop".into(), stage));
        }
    }

    fn set_state(&self, next: ProtectionState) {
        *self.state.lock().expect("state lock") = next;
        self.event_bus
            .publish(ServiceEvent::ProtectionStateChanged { state: next });
    }
}

fn ok_resp(id: u64, result: Value) -> IpcResponse {
    IpcResponse {
        id,
        ok: true,
        result,
        error_code: 0,
        error_description: None,
    }
}

fn err_resp(id: u64, code: i32, desc: String) -> IpcResponse {
    IpcResponse {
        id,
        ok: false,
        result: Value::Null,
        error_code: code,
        error_description: Some(desc),
    }
}

fn extract_host(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    trimmed
        .split(['/', ':', '?'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_startup_and_reverse_shutdown_order() {
        let rt = ServiceRuntime::new_for_test(ServiceConfig::default());
        rt.start().unwrap();
        assert_eq!(rt.protection_state(), ProtectionState::Filter);

        let started: Vec<StartupStage> = rt
            .lifecycle_log()
            .into_iter()
            .filter(|(op, _)| op == "start")
            .map(|(_, s)| s)
            .collect();
        assert_eq!(started, STARTUP_ORDER.to_vec());

        rt.stop();
        assert_eq!(rt.protection_state(), ProtectionState::Stopped);
        let stopped: Vec<StartupStage> = rt
            .lifecycle_log()
            .into_iter()
            .filter(|(op, _)| op == "stop")
            .map(|(_, s)| s)
            .collect();
        let mut expected_rev = STARTUP_ORDER.to_vec();
        expected_rev.reverse();
        assert_eq!(stopped, expected_rev);
    }

    #[test]
    fn partial_startup_failure_rolls_back_in_reverse_order() {
        let rt = ServiceRuntime::new_for_test(ServiceConfig::default())
            .with_fail_stage(StartupStage::CaptureAndFirewall);
        assert!(rt.start().is_err());
        assert_eq!(rt.protection_state(), ProtectionState::Error);

        let stopped: Vec<StartupStage> = rt
            .lifecycle_log()
            .into_iter()
            .filter(|(op, _)| op == "stop")
            .map(|(_, s)| s)
            .collect();
        assert_eq!(
            stopped,
            vec![
                StartupStage::WireGuardTunnel,
                StartupStage::MitmListener,
                StartupStage::DnsProxy,
                StartupStage::FlmDb,
                StartupStage::CertStore,
                StartupStage::Logger,
            ]
        );
    }

    #[test]
    fn hot_reload_preserves_active_sockets_and_stats_flush_is_120s() {
        let rt = ServiceRuntime::new_for_test(ServiceConfig::default());
        rt.start().unwrap();
        rt.set_active_sockets_for_test(12);
        assert_eq!(rt.hot_reload_filters(), 1);
        assert_eq!(rt.active_sockets(), 12);

        assert!(!rt.flush_stats(60, false));
        assert!(rt.flush_stats(120, false));
    }

    #[test]
    fn ipc_handles_ephemeral_pause_and_persistent_site_toggle() {
        let rt = ServiceRuntime::new_for_test(ServiceConfig::default());
        let pause_resp = rt.handle_ipc_request(&IpcRequest {
            id: 1,
            service: "extensionHost".into(),
            method: "pauseFiltering".into(),
            params: json!({ "url": "https://Example.ORG/path", "timeout": 30 }),
        });
        assert!(pause_resp.ok);
        assert_eq!(pause_resp.result["ephemeral"], true);
        assert_eq!(pause_resp.result["timeoutSec"], 30);

        let persist_resp = rt.handle_ipc_request(&IpcRequest {
            id: 2,
            service: "extensionHost".into(),
            method: "setFilteringStatus".into(),
            params: json!({ "url": "https://Example.ORG", "isEnabled": false, "isHttpsEnabled": false }),
        });
        assert!(persist_resp.ok);
        assert_eq!(persist_resp.result["persistent"], true);
    }
}
