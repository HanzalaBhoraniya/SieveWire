//! Typed JSON-RPC / Named Pipe IPC contracts and push event definitions.
//! Replaces legacy WCF Named Pipes (specs/02 §2.2).

use serde::{Deserialize, Serialize};
use sievewire_core::ProtectionState;

/// Connected IPC client identity metadata (mirrors specs/02 §2.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientIdentity {
    pub id: String,
    pub sid: String,
    pub app_data_folder_path: String,
    pub local_app_data_folder_path: String,
    pub type_name: String,
    pub process_id: u32,
}

/// Envelope for typed RPC requests between UI / Extension Host and `sievewire-svc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcRequest {
    pub id: u64,
    pub service: String,
    pub method: String,
    pub params: serde_json::Value,
}

/// Envelope for typed RPC responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcResponse {
    pub id: u64,
    pub ok: bool,
    pub result: serde_json::Value,
    pub error_code: i32,
    pub error_description: Option<String>,
}

/// Clean-room in-scope push events emitted by `sievewire-svc` (specs/02 §2.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum ServiceEvent {
    ProtectionStateChanged { state: ProtectionState },
    ForcedFilteringStart,
    ForcedFilteringStop { ignore_clients: bool },
    DnsSettingsChanged,
    AdvancedSettingsChanged,
    AdvancedSettingsError,
    AnnoyancesSettingsChanged,
    ApplicationsChanged,
    FiltersChanged,
    FilterRuleChanged,
    GeneralSettingsChanged,
    NetworkSettingsChanged,
    ProtectionSettingsChanged,
    StatisticsSettingsChanged,
    TrackingProtectionPresetChanged,
    UserscriptsChanged,
    UserscriptsSettingsChanged,
    WindowsPrivacyChanged,
    WireGuardStateChanged { enabled: bool },
    HttpsFilteringStatusChanged {
        domain: String,
        site_enabled: bool,
        https_enabled: bool,
    },
    UnsafeRequestBlocked { request_url: String, safebrowsing_hit: bool },
    DriverFailed,
    DnsProxyInitializationFailed,
    WrongProxyPort { port: u16 },
    SettingsResetToDefault,
    ServiceStopped,
}

/// Default Windows Named Pipe endpoint for DACL-restricted local IPC.
pub const IPC_PIPE_NAME: &str = r"\\.\pipe\sievewire-ipc";

/// Default bounded capacity for per-client `DropOldest` event subscription queues.
pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;

/// Bounded FIFO event queue with `DropOldest` eviction policy (replaces WCF pull handle).
#[derive(Debug)]
pub struct BoundedEventQueue<T> {
    capacity: usize,
    items: std::collections::VecDeque<T>,
    dropped_count: u64,
}

impl<T> BoundedEventQueue<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            items: std::collections::VecDeque::with_capacity(capacity.max(1).min(64)),
            dropped_count: 0,
        }
    }

    /// Push an event, dropping the oldest entry when at capacity.
    pub fn push_drop_oldest(&mut self, item: T) {
        if self.items.len() >= self.capacity {
            let _ = self.items.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
        self.items.push_back(item);
    }

    pub fn pop_front(&mut self) -> Option<T> {
        self.items.pop_front()
    }

    pub fn drain_all(&mut self) -> Vec<T> {
        self.items.drain(..).collect()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }
}

/// Maximum allowed single Named Pipe JSON-RPC frame size (`1 MiB`).
pub const MAX_IPC_FRAME_BYTES: usize = 1 << 20;

/// Encode a JSON-RPC message as a single newline-delimited UTF-8 frame for Named Pipes.
pub fn encode_ipc_line<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    let mut buf = serde_json::to_vec(value)?;
    if buf.len() + 1 > MAX_IPC_FRAME_BYTES {
        return Err(serde::ser::Error::custom(format!(
            "IPC frame exceeds {MAX_IPC_FRAME_BYTES} byte limit"
        )));
    }
    buf.push(b'\n');
    Ok(buf)
}

/// Decode a single newline-delimited JSON-RPC frame.
pub fn decode_ipc_line<T: for<'de> Deserialize<'de>>(line: &[u8]) -> Result<T, serde_json::Error> {
    if line.len() > MAX_IPC_FRAME_BYTES {
        return Err(serde::de::Error::custom(format!(
            "IPC frame exceeds {MAX_IPC_FRAME_BYTES} byte limit"
        )));
    }
    let without_lf = line.strip_suffix(b"\n").unwrap_or(line);
    let trimmed = without_lf.strip_suffix(b"\r").unwrap_or(without_lf);
    serde_json::from_slice(trimmed)
}

/// Multi-subscriber event bus delivering cloned `ServiceEvent`s into bounded `DropOldest` queues.
#[derive(Debug, Clone)]
pub struct EventBus {
    inner: std::sync::Arc<std::sync::Mutex<EventBusInner>>,
}

#[derive(Debug)]
struct EventBusInner {
    next_id: u64,
    capacity: usize,
    subscribers: std::collections::HashMap<u64, BoundedEventQueue<ServiceEvent>>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(EventBusInner {
                next_id: 1,
                capacity: capacity.max(1),
                subscribers: std::collections::HashMap::new(),
            })),
        }
    }

    pub fn subscribe(&self) -> u64 {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        let cap = guard.capacity;
        guard.subscribers.insert(id, BoundedEventQueue::new(cap));
        id
    }

    pub fn unsubscribe(&self, client_id: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.subscribers.remove(&client_id);
    }

    pub fn publish(&self, event: ServiceEvent) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for queue in guard.subscribers.values_mut() {
            queue.push_drop_oldest(event.clone());
        }
    }

    pub fn poll(&self, client_id: u64) -> Vec<ServiceEvent> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .subscribers
            .get_mut(&client_id)
            .map(|q| q.drain_all())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_queue_drops_oldest_when_full() {
        let mut q = BoundedEventQueue::new(2);
        q.push_drop_oldest(1);
        q.push_drop_oldest(2);
        q.push_drop_oldest(3);
        assert_eq!(q.dropped_count(), 1);
        assert_eq!(q.drain_all(), vec![2, 3]);
    }

    #[test]
    fn ipc_line_roundtrip() {
        let req = IpcRequest {
            id: 7,
            service: "protection".into(),
            method: "getState".into(),
            params: serde_json::json!({}),
        };
        let encoded = encode_ipc_line(&req).unwrap();
        assert!(encoded.ends_with(b"\n"));
        let decoded: IpcRequest = decode_ipc_line(&encoded).unwrap();
        assert_eq!(decoded.id, 7);
        assert_eq!(decoded.service, "protection");
    }

    #[test]
    fn event_bus_delivers_to_subscribers_and_evicts_oldest() {
        let bus = EventBus::new(2);
        let id = bus.subscribe();
        bus.publish(ServiceEvent::FiltersChanged);
        bus.publish(ServiceEvent::DnsSettingsChanged);
        bus.publish(ServiceEvent::ServiceStopped);
        let events = bus.poll(id);
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], ServiceEvent::DnsSettingsChanged));
        assert!(matches!(events[1], ServiceEvent::ServiceStopped));
        bus.unsubscribe(id);
        assert!(bus.poll(id).is_empty());
    }

    #[test]
    fn ipc_frame_limit_rejects_oversized_messages() {
        let oversized = vec![b'a'; MAX_IPC_FRAME_BYTES + 1];
        assert!(decode_ipc_line::<IpcRequest>(&oversized).is_err());

        let big_req = IpcRequest {
            id: 1,
            service: "filters".into(),
            method: "test".into(),
            params: serde_json::json!({ "blob": "x".repeat(MAX_IPC_FRAME_BYTES) }),
        };
        assert!(encode_ipc_line(&big_req).is_err());
    }
}
