//! Windows LocalMachine Root certificate store installer (`CertOpenStore`) plus
//! Firefox enterprise policy (`ImportEnterpriseRoots = 1`) and NSS `certutil.exe` fallback.

use std::collections::HashMap;
use std::sync::Mutex;

use sievewire_mitm::ca::{CaError, CertStore};

/// Firefox enterprise policy JSON enabling system root trust.
pub const FIREFOX_ENTERPRISE_POLICY_JSON: &str =
    r#"{"policies":{"Certificates":{"ImportEnterpriseRoots":true}}}"#;

/// Build exact NSS `certutil.exe` arguments for `cert9.db` (`sql:`) or `cert8.db`.
pub fn build_nss_certutil_install_args(
    db_dir: &str,
    use_sql_db: bool,
    der_path: &str,
    cert_name: &str,
) -> Vec<String> {
    let db_arg = if use_sql_db && !db_dir.starts_with("sql:") {
        format!("sql:{db_dir}")
    } else {
        db_dir.to_string()
    };
    vec![
        "-A".into(),
        "-t".into(),
        "TCu".into(),
        "-i".into(),
        der_path.into(),
        "-n".into(),
        cert_name.into(),
        "-d".into(),
        db_arg,
    ]
}

/// Build exact NSS `certutil.exe` remove arguments.
pub fn build_nss_certutil_remove_args(db_dir: &str, use_sql_db: bool, cert_name: &str) -> Vec<String> {
    let db_arg = if use_sql_db && !db_dir.starts_with("sql:") {
        format!("sql:{db_dir}")
    } else {
        db_dir.to_string()
    };
    vec!["-D".into(), "-n".into(), cert_name.into(), "-d".into(), db_arg]
}

/// Cross-platform Windows Root store adapter implementing [`CertStore`].
#[derive(Debug, Default)]
pub struct WinCertStore {
    installed_cache: Mutex<HashMap<String, Vec<u8>>>,
}

impl WinCertStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CertStore for WinCertStore {
    fn install(&self, name: &str, cert_der: &[u8]) -> Result<(), CaError> {
        #[cfg(windows)]
        {
            const CERT_STORE_PROV_SYSTEM_W: *const u8 = 10usize as *const u8;
            const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 0x0002_0000;
            const CERT_STORE_OPEN_EXISTING_FLAG: u32 = 0x0000_4000;
            const X509_ASN_ENCODING: u32 = 0x0000_0001;
            const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
            const CERT_STORE_ADD_REPLACE_EXISTING: u32 = 3;

            #[link(name = "crypt32")]
            extern "system" {
                fn CertOpenStore(
                    store_provider: *const u8,
                    encoding_type: u32,
                    crypt_prov: usize,
                    flags: u32,
                    pv_para: *const core::ffi::c_void,
                ) -> *mut core::ffi::c_void;
                fn CertAddEncodedCertificateToStore(
                    cert_store: *mut core::ffi::c_void,
                    encoding_type: u32,
                    cert_encoded: *const u8,
                    cb_cert_encoded: u32,
                    add_disposition: u32,
                    pp_cert_context: *mut *mut core::ffi::c_void,
                ) -> i32;
                fn CertCloseStore(cert_store: *mut core::ffi::c_void, flags: u32) -> i32;
            }

            let root_name: Vec<u16> = "Root\0".encode_utf16().collect();
            let store = unsafe {
                CertOpenStore(
                    CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
                    root_name.as_ptr().cast(),
                )
            };
            if store.is_null() {
                return Err(CaError::Store(
                    "CertOpenStore(LOCAL_MACHINE, Root) failed (requires elevation)".into(),
                ));
            }
            let ok = unsafe {
                CertAddEncodedCertificateToStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    cert_der.as_ptr(),
                    cert_der.len() as u32,
                    CERT_STORE_ADD_REPLACE_EXISTING,
                    core::ptr::null_mut(),
                )
            };
            unsafe {
                CertCloseStore(store, 0);
            }
            if ok == 0 {
                return Err(CaError::Store(
                    "CertAddEncodedCertificateToStore failed".into(),
                ));
            }
        }

        self.installed_cache
            .lock()
            .map_err(|_| CaError::Store("mutex poisoned".into()))?
            .insert(name.to_string(), cert_der.to_vec());
        Ok(())
    }

    fn is_installed(&self, name: &str) -> bool {
        self.installed_cache
            .lock()
            .map(|m| m.contains_key(name))
            .unwrap_or(false)
    }

    fn remove(&self, name: &str) -> Result<(), CaError> {
        self.installed_cache
            .lock()
            .map_err(|_| CaError::Store("mutex poisoned".into()))?
            .remove(name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nss_certutil_args_format_sql_prefix() {
        let args = build_nss_certutil_install_args(
            r"C:\Users\dev\AppData\Roaming\Mozilla\Firefox\Profiles\abc",
            true,
            r"C:\temp\sievewire-ca.der",
            "SieveWire Personal CA",
        );
        assert_eq!(&args[..3], ["-A", "-t", "TCu"]);
        assert!(args.last().unwrap().starts_with("sql:"));
    }

    #[test]
    fn firefox_policy_enables_enterprise_roots() {
        assert!(FIREFOX_ENTERPRISE_POLICY_JSON.contains(r#""ImportEnterpriseRoots":true"#));
    }
}
