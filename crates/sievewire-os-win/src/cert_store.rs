//! Windows LocalMachine Root certificate store installer (`crypt32.dll`) plus
//! Firefox enterprise policy (`ImportEnterpriseRoots = 1`) and NSS `certutil.exe` fallback.

#[cfg(not(windows))]
use std::collections::HashMap;
#[cfg(not(windows))]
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

#[cfg(windows)]
mod win_crypt {
    use super::*;

    pub const CERT_STORE_PROV_SYSTEM_W: *const u8 = 10usize as *const u8;
    pub const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 0x0002_0000;
    pub const CERT_STORE_OPEN_EXISTING_FLAG: u32 = 0x0000_4000;
    pub const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
    pub const X509_ASN_ENCODING: u32 = 0x0000_0001;
    pub const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
    pub const CERT_STORE_ADD_REPLACE_EXISTING: u32 = 3;
    /// `(CERT_COMPARE_NAME_STR_W << 16) | CERT_INFO_SUBJECT_FLAG` = `(8 << 16) | 7`.
    pub const CERT_FIND_SUBJECT_STR_W: u32 = 0x0008_0007;

    #[link(name = "crypt32")]
    extern "system" {
        pub fn CertOpenStore(
            store_provider: *const u8,
            encoding_type: u32,
            crypt_prov: usize,
            flags: u32,
            pv_para: *const core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        pub fn CertAddEncodedCertificateToStore(
            cert_store: *mut core::ffi::c_void,
            encoding_type: u32,
            cert_encoded: *const u8,
            cb_cert_encoded: u32,
            add_disposition: u32,
            pp_cert_context: *mut *mut core::ffi::c_void,
        ) -> i32;
        pub fn CertFindCertificateInStore(
            cert_store: *mut core::ffi::c_void,
            encoding_type: u32,
            find_flags: u32,
            find_type: u32,
            find_para: *const core::ffi::c_void,
            prev_cert_context: *const core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        pub fn CertDeleteCertificateFromStore(
            cert_context: *const core::ffi::c_void,
        ) -> i32;
        pub fn CertFreeCertificateContext(
            cert_context: *const core::ffi::c_void,
        ) -> i32;
        pub fn CertCloseStore(cert_store: *mut core::ffi::c_void, flags: u32) -> i32;
    }

    pub fn open_local_machine_root(readonly: bool) -> Result<*mut core::ffi::c_void, CaError> {
        let root_name: Vec<u16> = "Root\0".encode_utf16().collect();
        let mut flags = CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG;
        if readonly {
            flags |= CERT_STORE_READONLY_FLAG;
        }
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                flags,
                root_name.as_ptr().cast(),
            )
        };
        if store.is_null() {
            return Err(CaError::Store(
                "CertOpenStore(LOCAL_MACHINE, Root) failed (requires elevation)".into(),
            ));
        }
        Ok(store)
    }
}

/// Cross-platform Windows Root store adapter implementing [`CertStore`].
#[derive(Debug, Default)]
pub struct WinCertStore {
    #[cfg(not(windows))]
    installed_cache: Mutex<HashMap<String, Vec<u8>>>,
}

impl WinCertStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CertStore for WinCertStore {
    fn install(&self, _name: &str, cert_der: &[u8]) -> Result<(), CaError> {
        #[cfg(windows)]
        {
            use win_crypt::*;
            let store = open_local_machine_root(false)?;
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
            Ok(())
        }

        #[cfg(not(windows))]
        {
            self.installed_cache
                .lock()
                .map_err(|_| CaError::Store("mutex poisoned".into()))?
                .insert(_name.to_string(), cert_der.to_vec());
            Ok(())
        }
    }

    fn is_installed(&self, name: &str) -> bool {
        #[cfg(windows)]
        {
            use win_crypt::*;
            let Ok(store) = open_local_machine_root(true) else {
                return false;
            };
            let wide_cn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let ctx = unsafe {
                CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_STR_W,
                    wide_cn.as_ptr().cast(),
                    core::ptr::null(),
                )
            };
            let found = !ctx.is_null();
            if found {
                unsafe {
                    CertFreeCertificateContext(ctx);
                }
            }
            unsafe {
                CertCloseStore(store, 0);
            }
            found
        }

        #[cfg(not(windows))]
        {
            self.installed_cache
                .lock()
                .map(|m| m.contains_key(name))
                .unwrap_or(false)
        }
    }

    fn remove(&self, name: &str) -> Result<(), CaError> {
        #[cfg(windows)]
        {
            use win_crypt::*;
            let store = open_local_machine_root(false)?;
            let wide_cn: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let mut last_err: Option<CaError> = None;

            // Re-query from NULL after each delete since CertDeleteCertificateFromStore frees ctx.
            for _ in 0..64 {
                let ctx = unsafe {
                    CertFindCertificateInStore(
                        store,
                        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        0,
                        CERT_FIND_SUBJECT_STR_W,
                        wide_cn.as_ptr().cast(),
                        core::ptr::null(),
                    )
                };
                if ctx.is_null() {
                    break;
                }
                let deleted = unsafe { CertDeleteCertificateFromStore(ctx) };
                if deleted == 0 {
                    last_err = Some(CaError::Store(
                        "CertDeleteCertificateFromStore failed".into(),
                    ));
                    break;
                }
            }

            unsafe {
                CertCloseStore(store, 0);
            }
            if let Some(err) = last_err {
                return Err(err);
            }
            Ok(())
        }

        #[cfg(not(windows))]
        {
            self.installed_cache
                .lock()
                .map_err(|_| CaError::Store("mutex poisoned".into()))?
                .remove(name);
            Ok(())
        }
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
