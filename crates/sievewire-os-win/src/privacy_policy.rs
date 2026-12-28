//! Windows privacy policy blocker covering all **8 HKLM registry/service keys**
//! from `specs/02 §2.3` with first-write baseline snapshot & restore (`INSERT OR IGNORE`),
//! AutoLogger `.etl` stop/truncate, native SCM control (zero `cmd.exe /c sc` shelling),
//! and explicit Defender Tamper Protection error reporting.

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const AUTOLOGGER_REG_PATH: &str =
    r"SYSTEM\CurrentControlSet\Control\WMI\Autologger\AutoLogger-Diagtrack-Listener";

pub const SNAPSHOT_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS registry_snapshots (
    id TEXT PRIMARY KEY,
    key_path TEXT NOT NULL,
    value_name TEXT NOT NULL,
    original_value INTEGER NULL
);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivacyToggleGroup {
    DisableWindowsTelemetry,
    TurnOffAdvertisingId,
    DisableWindowsDefender,
    DisableWapPushService,
    DisableWindowsRecall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HklmPrivacyTarget {
    pub group: PrivacyToggleGroup,
    pub key_path: &'static str,
    pub value_name: &'static str,
    pub blocked_value: u32,
    pub nominal_value: Option<u32>,
    pub create_if_missing: bool,
    pub service_name: Option<&'static str>,
    pub truncate_autologger_etl: bool,
    pub subject_to_tamper_protection: bool,
}

/// Exact 8 HKLM policy/service keys from `specs/02 §2.3`.
pub const PRIVACY_TARGETS: [HklmPrivacyTarget; 8] = [
    HklmPrivacyTarget {
        group: PrivacyToggleGroup::DisableWindowsTelemetry,
        key_path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        value_name: "AllowTelemetry",
        blocked_value: 0,
        nominal_value: None,
        create_if_missing: true,
        service_name: None,
        truncate_autologger_etl: false,
        subject_to_tamper_protection: false,
    },
    HklmPrivacyTarget {
        group: PrivacyToggleGroup::DisableWindowsTelemetry,
        key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
        value_name: "AllowTelemetry",
        blocked_value: 0,
        nominal_value: None,
        create_if_missing: true,
        service_name: None,
        truncate_autologger_etl: false,
        subject_to_tamper_protection: false,
    },
    HklmPrivacyTarget {
        group: PrivacyToggleGroup::DisableWindowsTelemetry,
        key_path: r"SYSTEM\CurrentControlSet\Services\DiagTrack",
        value_name: "Start",
        blocked_value: 4, // SERVICE_DISABLED
        nominal_value: Some(2), // SERVICE_AUTO_START
        create_if_missing: true,
        service_name: Some("DiagTrack"),
        truncate_autologger_etl: false,
        subject_to_tamper_protection: false,
    },
    HklmPrivacyTarget {
        group: PrivacyToggleGroup::TurnOffAdvertisingId,
        key_path: r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo",
        value_name: "DisabledByGroupPolicy",
        blocked_value: 1,
        nominal_value: None,
        create_if_missing: true,
        service_name: None,
        truncate_autologger_etl: false,
        subject_to_tamper_protection: false,
    },
    HklmPrivacyTarget {
        group: PrivacyToggleGroup::DisableWindowsDefender,
        key_path: r"SOFTWARE\Policies\Microsoft\Windows Defender\Spynet",
        value_name: "SubmitSamplesConsent",
        blocked_value: 2, // Never send
        nominal_value: None,
        create_if_missing: true,
        service_name: None,
        truncate_autologger_etl: false,
        subject_to_tamper_protection: true,
    },
    HklmPrivacyTarget {
        group: PrivacyToggleGroup::DisableWapPushService,
        key_path: r"SYSTEM\CurrentControlSet\Services\dmwappushservice",
        value_name: "Start",
        blocked_value: 4, // SERVICE_DISABLED
        nominal_value: Some(3), // SERVICE_DEMAND_START
        create_if_missing: false,
        service_name: Some("dmwappushservice"),
        truncate_autologger_etl: true,
        subject_to_tamper_protection: false,
    },
    HklmPrivacyTarget {
        group: PrivacyToggleGroup::DisableWapPushService,
        key_path: r"SYSTEM\CurrentControlSet\Services\dmwappushsvc",
        value_name: "Start",
        blocked_value: 4, // SERVICE_DISABLED
        nominal_value: Some(2), // SERVICE_AUTO_START
        create_if_missing: false,
        service_name: None,
        truncate_autologger_etl: false,
        subject_to_tamper_protection: false,
    },
    HklmPrivacyTarget {
        group: PrivacyToggleGroup::DisableWindowsRecall,
        key_path: r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        value_name: "AllowRecallEnablement",
        blocked_value: 0,
        nominal_value: Some(1),
        create_if_missing: true,
        service_name: None,
        truncate_autologger_etl: false,
        subject_to_tamper_protection: false,
    },
];

#[derive(Debug, Error)]
pub enum PrivacyPolicyError {
    #[error("snapshot database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("Windows Defender Tamper Protection blocked write to '{0}'")]
    TamperProtectionBlocked(String),
    #[error("registry access failed for '{key}': {reason}")]
    Registry { key: String, reason: String },
    #[error("SCM service control failed for '{service}': {reason}")]
    Scm { service: String, reason: String },
}

/// First-write baseline snapshot store backed by SQLite (`INSERT OR IGNORE`).
pub struct RegistrySnapshotStore {
    conn: Connection,
}

impl RegistrySnapshotStore {
    pub fn open_in_memory() -> Result<Self, PrivacyPolicyError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SNAPSHOT_DDL)?;
        Ok(Self { conn })
    }

    pub fn snapshot_id(key_path: &str, value_name: &str) -> String {
        format!("{key_path}-{value_name}")
    }

    /// First-write wins: inserts baseline only if no snapshot already exists.
    pub fn capture_if_absent(
        &self,
        key_path: &str,
        value_name: &str,
        original_value: Option<u32>,
    ) -> Result<bool, PrivacyPolicyError> {
        let id = Self::snapshot_id(key_path, value_name);
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO registry_snapshots (id, key_path, value_name, original_value)
             VALUES (?1, ?2, ?3, ?4)",
            params![id, key_path, value_name, original_value.map(|v| v as i64)],
        )?;
        Ok(changed > 0)
    }

    pub fn load(
        &self,
        key_path: &str,
        value_name: &str,
    ) -> Result<Option<Option<u32>>, PrivacyPolicyError> {
        let id = Self::snapshot_id(key_path, value_name);
        let mut stmt = self
            .conn
            .prepare("SELECT original_value FROM registry_snapshots WHERE id = ?1")?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            let val: Option<i64> = row.get(0)?;
            Ok(Some(val.map(|v| v as u32)))
        } else {
            Ok(None)
        }
    }

    pub fn delete(&self, key_path: &str, value_name: &str) -> Result<(), PrivacyPolicyError> {
        let id = Self::snapshot_id(key_path, value_name);
        self.conn
            .execute("DELETE FROM registry_snapshots WHERE id = ?1", params![id])?;
        Ok(())
    }
}

/// Cross-platform trait abstracting HKLM DWORD ops and native SCM service control.
pub trait RegistryPolicyBackend: Send + Sync {
    fn key_exists(&self, key_path: &str) -> bool;
    fn read_dword(&self, key_path: &str, value_name: &str) -> Option<u32>;
    fn write_dword(
        &self,
        key_path: &str,
        value_name: &str,
        value: u32,
        create_if_missing: bool,
        subject_to_tamper_protection: bool,
    ) -> Result<(), PrivacyPolicyError>;
    fn delete_value(&self, key_path: &str, value_name: &str) -> Result<(), PrivacyPolicyError>;
    fn stop_service_native(&self, service_name: &str) -> Result<(), PrivacyPolicyError>;
    fn start_service_native(&self, service_name: &str) -> Result<(), PrivacyPolicyError>;
    fn truncate_autologger_etl(&self) -> Result<(), PrivacyPolicyError>;
}

/// Apply or restore one privacy toggle group without failing other groups on Tamper Protection.
pub fn apply_privacy_group(
    group: PrivacyToggleGroup,
    block: bool,
    snapshots: &RegistrySnapshotStore,
    backend: &dyn RegistryPolicyBackend,
) -> Vec<PrivacyPolicyError> {
    let mut errors = Vec::new();
    for target in PRIVACY_TARGETS.iter().filter(|t| t.group == group) {
        if block {
            let orig = backend.read_dword(target.key_path, target.value_name);
            if let Err(e) = snapshots.capture_if_absent(target.key_path, target.value_name, orig) {
                errors.push(e);
                continue;
            }
            if !target.create_if_missing && !backend.key_exists(target.key_path) {
                continue;
            }
            if let Err(e) = backend.write_dword(
                target.key_path,
                target.value_name,
                target.blocked_value,
                target.create_if_missing,
                target.subject_to_tamper_protection,
            ) {
                errors.push(e);
                continue;
            }
            if let Some(svc) = target.service_name {
                if let Err(e) = backend.stop_service_native(svc) {
                    errors.push(e);
                }
            }
            if target.truncate_autologger_etl {
                if let Err(e) = backend.truncate_autologger_etl() {
                    errors.push(e);
                }
            }
        } else {
            match snapshots.load(target.key_path, target.value_name) {
                Ok(Some(Some(orig_val))) => {
                    if let Err(e) = backend.write_dword(
                        target.key_path,
                        target.value_name,
                        orig_val,
                        false,
                        target.subject_to_tamper_protection,
                    ) {
                        errors.push(e);
                    }
                    let _ = snapshots.delete(target.key_path, target.value_name);
                }
                Ok(Some(None)) => {
                    if let Err(e) = backend.delete_value(target.key_path, target.value_name) {
                        errors.push(e);
                    }
                    let _ = snapshots.delete(target.key_path, target.value_name);
                }
                Ok(None) => {}
                Err(e) => errors.push(e),
            }
            if let Some(svc) = target.service_name {
                if let Err(e) = backend.start_service_native(svc) {
                    errors.push(e);
                }
            }
        }
    }
    errors
}

/// Native Win32 SCM control (`OpenSCManagerW` / `ControlService` / `StartServiceW`).
/// Never shells out to `cmd.exe /c sc`.
#[cfg(windows)]
pub fn win32_scm_control(service_name: &str, stop: bool) -> Result<(), PrivacyPolicyError> {
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_STOP: u32 = 0x0020;
    const SERVICE_START: u32 = 0x0010;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;

    #[repr(C)]
    struct ServiceStatus {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(
            machine: *const u16,
            database: *const u16,
            desired_access: u32,
        ) -> *mut core::ffi::c_void;
        fn OpenServiceW(
            scm: *mut core::ffi::c_void,
            service_name: *const u16,
            desired_access: u32,
        ) -> *mut core::ffi::c_void;
        fn ControlService(
            service: *mut core::ffi::c_void,
            control: u32,
            status: *mut ServiceStatus,
        ) -> i32;
        fn StartServiceW(
            service: *mut core::ffi::c_void,
            num_args: u32,
            arg_vectors: *const *const u16,
        ) -> i32;
        fn CloseServiceHandle(object: *mut core::ffi::c_void) -> i32;
    }

    let scm = unsafe { OpenSCManagerW(core::ptr::null(), core::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(PrivacyPolicyError::Scm {
            service: service_name.to_string(),
            reason: "OpenSCManagerW failed".into(),
        });
    }
    let wide_name: Vec<u16> = service_name.encode_utf16().chain(Some(0)).collect();
    let access = SERVICE_QUERY_STATUS | if stop { SERVICE_STOP } else { SERVICE_START };
    let svc = unsafe { OpenServiceW(scm, wide_name.as_ptr(), access) };
    if svc.is_null() {
        unsafe {
            CloseServiceHandle(scm);
        }
        return Err(PrivacyPolicyError::Scm {
            service: service_name.to_string(),
            reason: "OpenServiceW failed".into(),
        });
    }
    let mut status = ServiceStatus {
        service_type: 0,
        current_state: 0,
        controls_accepted: 0,
        win32_exit_code: 0,
        service_specific_exit_code: 0,
        check_point: 0,
        wait_hint: 0,
    };
    let ok = if stop {
        unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) }
    } else {
        unsafe { StartServiceW(svc, 0, core::ptr::null()) }
    };
    unsafe {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    if ok == 0 {
        return Err(PrivacyPolicyError::Scm {
            service: service_name.to_string(),
            reason: if stop {
                "ControlService(STOP) failed".into()
            } else {
                "StartServiceW failed".into()
            },
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockRegistryBackend {
        keys: Mutex<HashSet<String>>,
        values: Mutex<HashMap<(String, String), u32>>,
        tamper_enabled: bool,
    }

    impl RegistryPolicyBackend for MockRegistryBackend {
        fn key_exists(&self, key_path: &str) -> bool {
            self.keys.lock().unwrap().contains(key_path)
        }
        fn read_dword(&self, key_path: &str, value_name: &str) -> Option<u32> {
            self.values
                .lock()
                .unwrap()
                .get(&(key_path.into(), value_name.into()))
                .copied()
        }
        fn write_dword(
            &self,
            key_path: &str,
            value_name: &str,
            value: u32,
            _create: bool,
            tamper: bool,
        ) -> Result<(), PrivacyPolicyError> {
            if tamper && self.tamper_enabled {
                return Err(PrivacyPolicyError::TamperProtectionBlocked(
                    key_path.to_string(),
                ));
            }
            self.keys.lock().unwrap().insert(key_path.into());
            self.values
                .lock()
                .unwrap()
                .insert((key_path.into(), value_name.into()), value);
            Ok(())
        }
        fn delete_value(&self, key_path: &str, value_name: &str) -> Result<(), PrivacyPolicyError> {
            self.values
                .lock()
                .unwrap()
                .remove(&(key_path.into(), value_name.into()));
            Ok(())
        }
        fn stop_service_native(&self, _svc: &str) -> Result<(), PrivacyPolicyError> {
            Ok(())
        }
        fn start_service_native(&self, _svc: &str) -> Result<(), PrivacyPolicyError> {
            Ok(())
        }
        fn truncate_autologger_etl(&self) -> Result<(), PrivacyPolicyError> {
            Ok(())
        }
    }

    #[test]
    fn contains_exact_eight_hklm_targets() {
        assert_eq!(PRIVACY_TARGETS.len(), 8);
    }

    #[test]
    fn first_write_snapshot_preserves_baseline_and_restores() {
        let store = RegistrySnapshotStore::open_in_memory().unwrap();
        let backend = MockRegistryBackend::default();
        let key = r"SOFTWARE\Policies\Microsoft\Windows\DataCollection";
        backend
            .values
            .lock()
            .unwrap()
            .insert((key.into(), "AllowTelemetry".into()), 3);

        assert!(apply_privacy_group(
            PrivacyToggleGroup::DisableWindowsTelemetry,
            true,
            &store,
            &backend
        )
        .is_empty());
        assert_eq!(backend.read_dword(key, "AllowTelemetry"), Some(0));

        // Second enable must NOT overwrite snapshot baseline 3.
        let _ = apply_privacy_group(
            PrivacyToggleGroup::DisableWindowsTelemetry,
            true,
            &store,
            &backend,
        );
        assert_eq!(store.load(key, "AllowTelemetry").unwrap(), Some(Some(3)));

        // Disable restores original baseline 3.
        assert!(apply_privacy_group(
            PrivacyToggleGroup::DisableWindowsTelemetry,
            false,
            &store,
            &backend
        )
        .is_empty());
        assert_eq!(backend.read_dword(key, "AllowTelemetry"), Some(3));
    }

    #[test]
    fn reports_defender_tamper_protection_explicitly() {
        let store = RegistrySnapshotStore::open_in_memory().unwrap();
        let backend = MockRegistryBackend {
            tamper_enabled: true,
            ..MockRegistryBackend::default()
        };
        let errs = apply_privacy_group(
            PrivacyToggleGroup::DisableWindowsDefender,
            true,
            &store,
            &backend,
        );
        assert_eq!(errs.len(), 1);
        assert!(matches!(
            errs[0],
            PrivacyPolicyError::TamperProtectionBlocked(_)
        ));
    }
}
