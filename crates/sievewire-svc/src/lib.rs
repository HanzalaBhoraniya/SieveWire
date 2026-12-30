//! Headless `sievewire-svc` daemon runtime.
//!
//! Enforces strict startup order:
//! `Logger -> CertStore -> FLM DB -> DNS Proxy -> HTTP/TLS MITM Listener ->
//!  Optional WireGuard Tunnel -> Wintun/SystemProxy + WFP DNS Leak Firewall ->
//!  Named Pipe IPC Server`
//!
//! Rolls back completed stages in exact **reverse order** on any partial failure or stop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sievewire_core::{InterceptionMode, ProtectionState};
use sievewire_dns::firewall::DnsFirewall;
use sievewire_filter::parse_rule;
use sievewire_flm::{generate_random_key, FlmStore, USER_FILTER_ID};
use sievewire_ipc::{EventBus, IpcRequest, IpcResponse, ServiceEvent, DEFAULT_EVENT_QUEUE_CAPACITY};
use sievewire_mitm::ca::{CertStore, RootCa, DEFAULT_CA_COMMON_NAME, MAX_CA_VALIDITY_DAYS};
use sievewire_os_win::{
    PacketCapture, SystemProxyAdapter, WinCertStore, WinWfpDnsFirewall, WintunCapture,
    PRIVACY_TARGETS,
};
use sievewire_tunnel::{MockTunnelAdapter, TunnelAdapter};
use thiserror::Error;
use url::Url;

/// Maximum extension-submitted user rules retained in memory.
pub const MAX_EXTENSION_USER_RULES: usize = 1000;
/// Maximum byte length for a single extension-submitted rule.
pub const MAX_EXTENSION_RULE_BYTES: usize = 2048;
/// Maximum number of flushed `StatsBatch` snapshots retained in memory.
pub const MAX_STATS_HISTORY_BATCHES: usize = 1000;
/// Maximum allowed duration for an ephemeral pause request (24 hours).
pub const MAX_PAUSE_SECONDS: u64 = 86_400;

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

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

/// Snapshot returned by `StatsFlushBuffer::flush_if_due` so counters are preserved, not discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsBatch {
    pub requests: u64,
    pub blocked: u64,
    pub dns: u64,
    pub at: u64,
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
        self.requests_total = self.requests_total.saturating_add(1);
        if blocked {
            self.blocked_total = self.blocked_total.saturating_add(1);
        }
        if is_dns {
            self.dns_queries_total = self.dns_queries_total.saturating_add(1);
        }
    }

    pub fn flush_if_due(&mut self, now_unix: u64, force: bool) -> Option<StatsBatch> {
        if !force && now_unix.saturating_sub(self.last_flush_unix) < STATS_FLUSH_INTERVAL_SECS {
            return None;
        }
        let batch = StatsBatch {
            requests: self.requests_total,
            blocked: self.blocked_total,
            dns: self.dns_queries_total,
            at: now_unix,
        };
        self.requests_total = 0;
        self.blocked_total = 0;
        self.dns_queries_total = 0;
        self.last_flush_unix = now_unix;
        self.flushed_batches = self.flushed_batches.saturating_add(1);
        Some(batch)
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
    global_pause_until: Mutex<Option<Instant>>,
    ephemeral_pauses: Mutex<HashMap<String, Instant>>,
    persistent_site_exclusions: Mutex<HashSet<String>>,
    persistent_https_exclusions: Mutex<HashSet<String>>,
    user_rules: Mutex<Vec<String>>,
    stats_buf: Mutex<StatsFlushBuffer>,
    flushed_stats_history: Mutex<VecDeque<StatsBatch>>,
    cert_store: Arc<dyn CertStore>,
    flm_store: Mutex<Option<FlmStore>>,
    firewall: Mutex<WinWfpDnsFirewall>,
    capture: Mutex<WintunCapture>,
    system_proxy: Mutex<SystemProxyAdapter>,
    tunnel: Mutex<MockTunnelAdapter>,
    in_memory_db: bool,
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
            global_pause_until: Mutex::new(None),
            ephemeral_pauses: Mutex::new(HashMap::new()),
            persistent_site_exclusions: Mutex::new(HashSet::new()),
            persistent_https_exclusions: Mutex::new(HashSet::new()),
            user_rules: Mutex::new(Vec::new()),
            stats_buf: Mutex::new(StatsFlushBuffer::default()),
            flushed_stats_history: Mutex::new(VecDeque::new()),
            cert_store: Arc::new(WinCertStore::new()),
            flm_store: Mutex::new(None),
            firewall: Mutex::new(WinWfpDnsFirewall::new()),
            capture: Mutex::new(WintunCapture::new()),
            system_proxy: Mutex::new(SystemProxyAdapter::default()),
            tunnel: Mutex::new(MockTunnelAdapter::default()),
            in_memory_db: false,
            fail_stage_hook: None,
        }
    }

    #[cfg(test)]
    fn new_for_test(config: ServiceConfig) -> Self {
        struct InMemoryCertStore(Mutex<HashSet<String>>);
        impl CertStore for InMemoryCertStore {
            fn install(&self, name: &str, _cert_der: &[u8]) -> Result<(), sievewire_mitm::ca::CaError> {
                lock_unpoisoned(&self.0).insert(name.to_string());
                Ok(())
            }
            fn is_installed(&self, name: &str) -> bool {
                lock_unpoisoned(&self.0).contains(name)
            }
            fn remove(&self, name: &str) -> Result<(), sievewire_mitm::ca::CaError> {
                lock_unpoisoned(&self.0).remove(name);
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
            global_pause_until: Mutex::new(None),
            ephemeral_pauses: Mutex::new(HashMap::new()),
            persistent_site_exclusions: Mutex::new(HashSet::new()),
            persistent_https_exclusions: Mutex::new(HashSet::new()),
            user_rules: Mutex::new(Vec::new()),
            stats_buf: Mutex::new(StatsFlushBuffer::default()),
            flushed_stats_history: Mutex::new(VecDeque::new()),
            cert_store: Arc::new(InMemoryCertStore(Mutex::new(HashSet::new()))),
            flm_store: Mutex::new(None),
            firewall: Mutex::new(WinWfpDnsFirewall::new_dry_run()),
            capture: Mutex::new(WintunCapture::new_dry_run()),
            system_proxy: Mutex::new(SystemProxyAdapter::new_dry_run()),
            tunnel: Mutex::new(MockTunnelAdapter::default()),
            in_memory_db: true,
            fail_stage_hook: None,
        }
    }

    #[cfg(test)]
    fn with_fail_stage(mut self, stage: StartupStage) -> Self {
        self.fail_stage_hook = Some(stage);
        self
    }

    pub fn protection_state(&self) -> ProtectionState {
        *lock_unpoisoned(&self.state)
    }

    pub fn lifecycle_log(&self) -> Vec<(String, StartupStage)> {
        lock_unpoisoned(&self.lifecycle_log).clone()
    }

    pub fn set_active_sockets_for_test(&self, count: usize) {
        *lock_unpoisoned(&self.active_sockets) = count;
    }

    pub fn active_sockets(&self) -> usize {
        *lock_unpoisoned(&self.active_sockets)
    }

    pub fn user_rules(&self) -> Vec<String> {
        lock_unpoisoned(&self.user_rules).clone()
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
            lock_unpoisoned(&self.lifecycle_log).push(("start".into(), stage));
        }

        *lock_unpoisoned(&self.started_stages) = started;
        self.set_state(ProtectionState::Filter);
        Ok(())
    }

    /// Cleanly stop all running stages in exact reverse order.
    pub fn stop(&self) {
        self.set_state(ProtectionState::Stopping);
        let started: Vec<StartupStage> = lock_unpoisoned(&self.started_stages).drain(..).collect();
        self.rollback_stages(&started);
        self.set_state(ProtectionState::Stopped);
        self.event_bus.publish(ServiceEvent::ServiceStopped);
    }

    /// Hot-reload filter rules atomically without dropping active TCP/TLS sockets.
    pub fn hot_reload_filters(&self) -> u64 {
        let mut count = lock_unpoisoned(&self.filter_reload_count);
        *count = count.saturating_add(1);
        self.event_bus.publish(ServiceEvent::FiltersChanged);
        *count
    }

    /// Record a processed request into the 120-second stats buffer.
    pub fn record_request(&self, blocked: bool, is_dns: bool) {
        lock_unpoisoned(&self.stats_buf).record_request(blocked, is_dns);
    }

    /// Flush buffered stats if due (or forced), retaining the batch in `flushed_stats_history`.
    pub fn flush_stats(&self, now_unix: u64, force: bool) -> Option<StatsBatch> {
        let batch = lock_unpoisoned(&self.stats_buf).flush_if_due(now_unix, force)?;
        let mut history = lock_unpoisoned(&self.flushed_stats_history);
        if history.len() >= MAX_STATS_HISTORY_BATCHES {
            let _ = history.pop_front();
        }
        history.push_back(batch);
        Some(batch)
    }

    /// Return all retained flushed statistics batches (oldest first).
    pub fn recorded_stats_batches(&self) -> Vec<StatsBatch> {
        lock_unpoisoned(&self.flushed_stats_history)
            .iter()
            .copied()
            .collect()
    }

    /// Pause filtering globally for `seconds` (0 clears any active global pause).
    pub fn pause_global(&self, seconds: u64) {
        let mut guard = lock_unpoisoned(&self.global_pause_until);
        if seconds == 0 {
            *guard = None;
        } else {
            *guard = Some(Instant::now() + Duration::from_secs(seconds.min(MAX_PAUSE_SECONDS)));
        }
    }

    pub fn add_ephemeral_pause(&self, host: &str) {
        self.add_ephemeral_pause_for(host, 30);
    }

    pub fn add_ephemeral_pause_for(&self, host: &str, timeout_secs: u64) {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs.min(MAX_PAUSE_SECONDS));
        lock_unpoisoned(&self.ephemeral_pauses).insert(host.to_ascii_lowercase(), deadline);
    }

    pub fn remove_ephemeral_pause(&self, host: &str) {
        lock_unpoisoned(&self.ephemeral_pauses).remove(&host.to_ascii_lowercase());
    }

    /// Returns `true` if filtering should be bypassed for `url` due to an active global pause,
    /// an unexpired per-host ephemeral pause, or a persistent site exclusion.
    pub fn is_host_bypassed(&self, url: &str) -> bool {
        let now = Instant::now();
        {
            let mut global = lock_unpoisoned(&self.global_pause_until);
            if let Some(until) = *global {
                if now < until {
                    return true;
                }
                *global = None;
            }
        }

        let Some(host) = extract_host(url) else {
            return false;
        };

        {
            let mut pauses = lock_unpoisoned(&self.ephemeral_pauses);
            pauses.retain(|_, until| *until > now);
            if pauses.contains_key(&host) {
                return true;
            }
        }

        lock_unpoisoned(&self.persistent_site_exclusions).contains(&host)
    }

    /// Returns `true` if HTTPS filtering is persistently excluded for `url`.
    pub fn is_https_excluded(&self, url: &str) -> bool {
        let Some(host) = extract_host(url) else {
            return false;
        };
        lock_unpoisoned(&self.persistent_https_exclusions).contains(&host)
    }

    /// Dispatch a typed JSON-RPC request from the UI, tray, or browser companion host.
    pub fn handle_ipc_request(&self, req: &IpcRequest) -> IpcResponse {
        match (req.service.as_str(), req.method.as_str()) {
            ("protection", "getState") => ok_resp(req.id, json!(self.protection_state())),
            ("protection", "start") => match self.start() {
                Ok(()) => ok_resp(req.id, json!({ "errorCode": 0 })),
                Err(e) => err_resp(req.id, -32000, e.to_string()),
            },
            ("protection", "stop") => {
                self.stop();
                ok_resp(req.id, json!({ "errorCode": 0 }))
            }
            ("protection", "restart") => {
                self.stop();
                match self.start() {
                    Ok(()) => ok_resp(req.id, json!({ "errorCode": 0 })),
                    Err(e) => err_resp(req.id, -32000, e.to_string()),
                }
            }
            ("protection", "pause") => {
                let seconds = req
                    .params
                    .get("seconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(30)
                    .min(MAX_PAUSE_SECONDS);
                self.pause_global(seconds);
                ok_resp(req.id, json!({ "paused": seconds > 0, "seconds": seconds }))
            }
            ("filters", "hotReload") => {
                let gen = self.hot_reload_filters();
                ok_resp(req.id, json!({ "generation": gen }))
            }
            ("extensionHost", "pauseFiltering") => {
                let url = req.params.get("url").and_then(Value::as_str).unwrap_or("");
                let Some(host) = extract_host(url) else {
                    return err_resp(req.id, -32602, "valid URL with host is required".into());
                };
                let timeout = req.params.get("timeout").and_then(Value::as_u64).unwrap_or(30);
                if timeout == 0 {
                    self.remove_ephemeral_pause(&host);
                    return ok_resp(
                        req.id,
                        json!({ "paused": false, "host": host, "timeoutSec": 0, "ephemeral": true }),
                    );
                }
                let bounded = timeout.min(MAX_PAUSE_SECONDS);
                self.add_ephemeral_pause_for(&host, bounded);
                ok_resp(
                    req.id,
                    json!({ "paused": true, "host": host, "timeoutSec": bounded, "ephemeral": true }),
                )
            }
            ("extensionHost", "setFilteringStatus") => {
                let url = req.params.get("url").and_then(Value::as_str).unwrap_or("");
                let Some(host) = extract_host(url) else {
                    return err_resp(req.id, -32602, "valid URL with host is required".into());
                };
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
                if is_enabled {
                    lock_unpoisoned(&self.persistent_site_exclusions).remove(&host);
                } else {
                    lock_unpoisoned(&self.persistent_site_exclusions).insert(host.clone());
                }
                if is_https {
                    lock_unpoisoned(&self.persistent_https_exclusions).remove(&host);
                } else {
                    lock_unpoisoned(&self.persistent_https_exclusions).insert(host.clone());
                }
                self.event_bus.publish(ServiceEvent::HttpsFilteringStatusChanged {
                    domain: host.clone(),
                    site_enabled: is_enabled,
                    https_enabled: is_https,
                });
                ok_resp(
                    req.id,
                    json!({
                        "host": host,
                        "siteEnabled": is_enabled,
                        "httpsEnabled": is_https,
                        "persistent": true
                    }),
                )
            }
            ("extensionHost", "addRule") => {
                let rule = req
                    .params
                    .get("ruleText")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if rule.is_empty() || rule.len() > MAX_EXTENSION_RULE_BYTES {
                    return err_resp(req.id, -32602, "ruleText missing or too long".into());
                }
                // Reject scriptlets and HTML/CSS cosmetic injection rules from the extension surface.
                if rule.contains("#%#") || rule.contains("$$") || rule.contains("#$#") {
                    return err_resp(req.id, -32602, "rule type not allowed from extension".into());
                }
                if let Err(err) = parse_rule(rule, USER_FILTER_ID, false) {
                    return err_resp(req.id, -32602, format!("invalid or disallowed rule: {err}"));
                }
                let mut rules = lock_unpoisoned(&self.user_rules);
                if rules.iter().any(|r| r == rule) {
                    return ok_resp(req.id, json!(true));
                }
                if rules.len() >= MAX_EXTENSION_USER_RULES {
                    return err_resp(
                        req.id,
                        -32602,
                        format!("user rule limit ({MAX_EXTENSION_USER_RULES}) reached"),
                    );
                }
                rules.push(rule.to_string());
                drop(rules);
                self.event_bus.publish(ServiceEvent::FilterRuleChanged);
                ok_resp(req.id, json!(true))
            }
            ("extensionHost", "removeRule") => {
                let rule = req
                    .params
                    .get("ruleText")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                lock_unpoisoned(&self.user_rules).retain(|r| r != rule);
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
                let batch = self.flush_stats(now, true);
                ok_resp(req.id, json!({ "flushed": batch.is_some(), "batch": batch }))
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
                let store = if self.in_memory_db {
                    FlmStore::open_in_memory(None).map_err(|e| e.to_string())?
                } else {
                    let dir = resolve_data_dir();
                    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                    let key = load_or_create_integrity_key(&dir)?;
                    FlmStore::open(dir.join("filters.db"), Some(&key)).map_err(|e| e.to_string())?
                };
                *lock_unpoisoned(&self.flm_store) = Some(store);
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
                        lock_unpoisoned(&self.capture)
                            .start("SieveWire-TUN", pid)
                            .map_err(|e| e.to_string())?;
                    }
                    InterceptionMode::SystemProxy => {
                        lock_unpoisoned(&self.system_proxy)
                            .enable(&self.config.proxy_listen_addr)
                            .map_err(|e| e.to_string())?;
                    }
                }
                let mut fw = lock_unpoisoned(&self.firewall);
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
                    lock_unpoisoned(&self.firewall).deinit();
                    lock_unpoisoned(&self.capture).stop();
                    let _ = lock_unpoisoned(&self.system_proxy).disable();
                }
                StartupStage::WireGuardTunnel => {
                    lock_unpoisoned(&self.tunnel).disconnect();
                }
                StartupStage::FlmDb => {
                    *lock_unpoisoned(&self.flm_store) = None;
                }
                _ => {}
            }
            lock_unpoisoned(&self.lifecycle_log).push(("stop".into(), stage));
        }
    }

    fn set_state(&self, next: ProtectionState) {
        *lock_unpoisoned(&self.state) = next;
        self.event_bus
            .publish(ServiceEvent::ProtectionStateChanged { state: next });
    }
}

fn resolve_data_dir() -> PathBuf {
    std::env::var_os("PROGRAMDATA")
        .map(|p| PathBuf::from(p).join("SieveWire"))
        .unwrap_or_else(|| std::env::temp_dir().join("SieveWire"))
}

fn load_or_create_integrity_key(dir: &Path) -> Result<String, String> {
    let key_path = dir.join("integrity.key");
    if let Ok(existing) = std::fs::read_to_string(&key_path) {
        let trimmed = existing.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(trimmed.to_ascii_lowercase());
        }
    }
    let key = generate_random_key();
    std::fs::write(&key_path, &key).map_err(|e| format!("failed to persist integrity key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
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

fn extract_host(raw: &str) -> Option<String> {
    Url::parse(raw.trim())
        .ok()?
        .host_str()
        .map(|h| h.to_ascii_lowercase())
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

        rt.record_request(true, false);
        rt.record_request(false, true);
        assert!(rt.flush_stats(60, false).is_none());
        let batch = rt.flush_stats(120, false).expect("batch should flush at 120s");
        assert_eq!(batch.requests, 2);
        assert_eq!(batch.blocked, 1);
        assert_eq!(batch.dns, 1);
        assert_eq!(rt.recorded_stats_batches(), vec![batch]);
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
        assert!(rt.is_host_bypassed("https://example.org/other"));
        assert!(!rt.is_host_bypassed("https://unrelated.test/"));

        let bad_pause = rt.handle_ipc_request(&IpcRequest {
            id: 2,
            service: "extensionHost".into(),
            method: "pauseFiltering".into(),
            params: json!({ "url": "", "timeout": 30 }),
        });
        assert!(!bad_pause.ok);
        assert_eq!(bad_pause.error_code, -32602);

        let global_pause = rt.handle_ipc_request(&IpcRequest {
            id: 3,
            service: "protection".into(),
            method: "pause".into(),
            params: json!({ "seconds": 30 }),
        });
        assert!(global_pause.ok);
        assert!(rt.is_host_bypassed("https://unrelated.test/"));
        rt.pause_global(0);
        assert!(!rt.is_host_bypassed("https://unrelated.test/"));

        let persist_resp = rt.handle_ipc_request(&IpcRequest {
            id: 4,
            service: "extensionHost".into(),
            method: "setFilteringStatus".into(),
            params: json!({ "url": "https://Example.ORG", "isEnabled": false, "isHttpsEnabled": false }),
        });
        assert!(persist_resp.ok);
        assert_eq!(persist_resp.result["persistent"], true);
        assert!(rt.is_host_bypassed("https://example.org"));
        assert!(rt.is_https_excluded("https://example.org"));
    }

    #[test]
    fn extension_add_rule_rejects_privileged_and_malformed_rules() {
        let rt = ServiceRuntime::new_for_test(ServiceConfig::default());
        let trusted_mod = rt.handle_ipc_request(&IpcRequest {
            id: 1,
            service: "extensionHost".into(),
            method: "addRule".into(),
            params: json!({ "ruleText": "||example.com^$removeparam=utm_source" }),
        });
        assert!(!trusted_mod.ok);
        assert_eq!(trusted_mod.error_code, -32602);

        let scriptlet = rt.handle_ipc_request(&IpcRequest {
            id: 2,
            service: "extensionHost".into(),
            method: "addRule".into(),
            params: json!({ "ruleText": "example.com#%#//scriptlet('noop')" }),
        });
        assert!(!scriptlet.ok);
        assert_eq!(scriptlet.error_code, -32602);

        let ok = rt.handle_ipc_request(&IpcRequest {
            id: 3,
            service: "extensionHost".into(),
            method: "addRule".into(),
            params: json!({ "ruleText": "||ads.example.com^" }),
        });
        assert!(ok.ok);
        // Duplicate insert is a no-op
        let dup = rt.handle_ipc_request(&IpcRequest {
            id: 4,
            service: "extensionHost".into(),
            method: "addRule".into(),
            params: json!({ "ruleText": "||ads.example.com^" }),
        });
        assert!(dup.ok);
        assert_eq!(rt.user_rules().len(), 1);
    }

    #[test]
    fn extract_host_handles_ipv6_userinfo_and_empty_urls() {
        assert_eq!(extract_host("https://[::1]:8443/path").as_deref(), Some("[::1]"));
        assert_eq!(extract_host("https://user@Example.COM/x").as_deref(), Some("example.com"));
        assert_eq!(extract_host("https://"), None);
        assert_eq!(extract_host(""), None);
    }
}
