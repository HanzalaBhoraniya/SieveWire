//! Per-install ECDSA P-256 Root CA generation, ephemeral leaf cert minting with LRU cache,
//! `CertStore` trait, all 26 certificate verify codes (`0..25`), all 17 EV OIDs,
//! SQLite `evhosts` schema, and CRLite -> OCSP fallback decision engine.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use chrono::{Datelike, Duration, Utc};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_CA_COMMON_NAME: &str = "SieveWire Personal CA";
pub const DEFAULT_CA_ORG_NAME: &str = "SieveWire";
/// Per clean-room spec: Root CA lifetime <= 10 years.
pub const MAX_CA_VALIDITY_DAYS: i64 = 3650;

/// Exact 17 EV Policy OIDs table (verified from specs/03 §3.1 D).
pub const EV_POLICY_OIDS: [&str; 17] = [
    "1.3.6.1.4.1.6449.1.2.1.5.1",     // 0: Sectigo/Comodo
    "2.16.840.1.114413.1.7.23.3",     // 1: GoDaddy
    "2.16.840.1.114414.1.7.23.3",     // 2: Starfield
    "2.23.140.1.1",                   // 3: CA/B Forum EV
    "2.16.578.1.26.1.3.3",            // 4: Buypass
    "1.2.616.1.113527.2.5.1.1",       // 5: Certum
    "1.3.6.1.4.1.14777.6.1.1",        // 6: Izenpe
    "1.3.6.1.4.1.14777.6.1.2",        // 7: Izenpe
    "1.3.6.1.4.1.7879.13.24.1",       // 8: Camerfirma
    "1.3.6.1.4.1.40869.1.1.22.3",     // 9: TWCA
    "1.3.6.1.4.1.4788.2.202.1",       // 10: D-Trust
    "1.3.159.1.17.1",                 // 11: Actalis
    "2.16.840.1.114412.2.1",          // 12: DigiCert
    "1.3.6.1.4.1.8024.0.2.100.1.2",   // 13: QuoVadis
    "2.16.156.112554.3",              // 14: WoSign
    "2.16.756.5.14.7.4.8",            // 15: SwissSign
    "1.2.156.112559.1.1.6.1",         // 16: GDCA
];

/// SQLite DDL for the `evhosts` EV bypass cache table.
pub const EVHOSTS_DDL: &str =
    "CREATE TABLE IF NOT EXISTS evhosts ( id INTEGER PRIMARY KEY AUTOINCREMENT, host VARCHAR(255) UNIQUE );";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ValidateCaStatus {
    Valid = 0,
    InvalidCert = 1,
    InvalidKey = 2,
    Expired = 3,
    KeyMismatch = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CertVerifyAction {
    Allow = 0,
    Revoked = 1,
    Fail = 2,
}

/// Complete 26-value certificate verification code enum (`0..25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CertVerifyCode {
    Ok = 0,
    VerifierNotInitialized = 1,
    OutOfMemory = 2,
    HostNameMismatch = 3,
    NotYetValid = 4,
    Expired = 5,
    SelfSigned = 6,
    InvalidChain = 7,
    RevokedCrlsets = 8,
    RevokedOcsp = 9,
    RevokedCrlite = 10,
    SignedWithSha1 = 11,
    BlacklistedRoot = 12,
    PinningError = 13,
    CtSctConstraintsFailed = 14,
    OcspHaveUrl = 15,
    OcspInvalidResponse = 16,
    OcspRequestFailed = 17,
    AiaFetchHaveUrl = 18,
    AiaFetchFailed = 19,
    CtNoSct = 20,
    CtSctDecodeFailed = 21,
    CtSctVerificationFailed = 22,
    CtSctBadTimestamp = 23,
    CtSctBadLogId = 24,
    CtSctPolicyCheckFailed = 25,
}

impl CertVerifyCode {
    pub const ALL: [Self; 26] = [
        Self::Ok,
        Self::VerifierNotInitialized,
        Self::OutOfMemory,
        Self::HostNameMismatch,
        Self::NotYetValid,
        Self::Expired,
        Self::SelfSigned,
        Self::InvalidChain,
        Self::RevokedCrlsets,
        Self::RevokedOcsp,
        Self::RevokedCrlite,
        Self::SignedWithSha1,
        Self::BlacklistedRoot,
        Self::PinningError,
        Self::CtSctConstraintsFailed,
        Self::OcspHaveUrl,
        Self::OcspInvalidResponse,
        Self::OcspRequestFailed,
        Self::AiaFetchHaveUrl,
        Self::AiaFetchFailed,
        Self::CtNoSct,
        Self::CtSctDecodeFailed,
        Self::CtSctVerificationFailed,
        Self::CtSctBadTimestamp,
        Self::CtSctBadLogId,
        Self::CtSctPolicyCheckFailed,
    ];

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.get(code as usize).copied()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::VerifierNotInitialized => "VERIFIER_NOT_INITIALIZED",
            Self::OutOfMemory => "OUT_OF_MEMORY",
            Self::HostNameMismatch => "HOST_NAME_MISMATCH",
            Self::NotYetValid => "NOT_YET_VALID",
            Self::Expired => "EXPIRED",
            Self::SelfSigned => "SELF_SIGNED",
            Self::InvalidChain => "INVALID_CHAIN",
            Self::RevokedCrlsets => "REVOKED_CRLSETS",
            Self::RevokedOcsp => "REVOKED_OCSP",
            Self::RevokedCrlite => "REVOKED_CRLITE",
            Self::SignedWithSha1 => "SIGNED_WITH_SHA1",
            Self::BlacklistedRoot => "BLACKLISTED_ROOT",
            Self::PinningError => "PINNING_ERROR",
            Self::CtSctConstraintsFailed => "CT_SCT_CONSTRAINTS_FAILED",
            Self::OcspHaveUrl => "OCSP_HAVE_URL",
            Self::OcspInvalidResponse => "OCSP_INVALID_RESPONSE",
            Self::OcspRequestFailed => "OCSP_REQUEST_FAILED",
            Self::AiaFetchHaveUrl => "AIA_FETCH_HAVE_URL",
            Self::AiaFetchFailed => "AIA_FETCH_FAILED",
            Self::CtNoSct => "CT_NO_SCT",
            Self::CtSctDecodeFailed => "CT_SCT_DECODE_FAILED",
            Self::CtSctVerificationFailed => "CT_SCT_VERIFICATION_FAILED",
            Self::CtSctBadTimestamp => "CT_SCT_BAD_TIMESTAMP",
            Self::CtSctBadLogId => "CT_SCT_BAD_LOG_ID",
            Self::CtSctPolicyCheckFailed => "CT_SCT_POLICY_CHECK_FAILED",
        }
    }

    pub fn action(self) -> CertVerifyAction {
        match self {
            Self::Ok | Self::OcspHaveUrl => CertVerifyAction::Allow,
            Self::RevokedCrlsets | Self::RevokedOcsp | Self::RevokedCrlite => {
                CertVerifyAction::Revoked
            }
            _ => CertVerifyAction::Fail,
        }
    }
}

#[derive(Debug, Error)]
pub enum CaError {
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("cert store error: {0}")]
    Store(String),
}

/// Generated per-install ECDSA P-256 Root CA.
pub struct RootCa {
    cert: Certificate,
    key_pair: KeyPair,
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: Vec<u8>,
    pub not_after_unix: i64,
    pub common_name: String,
}

impl RootCa {
    /// Generate a fresh per-install ECDSA P-256 Root CA (`<= 10 yr`, `CA:TRUE, pathlen:0`).
    pub fn generate(common_name: &str, validity_days: i64) -> Result<Self, CaError> {
        let clamped_days = validity_days.clamp(1, MAX_CA_VALIDITY_DAYS);
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CountryName, "US");
        dn.push(DnType::OrganizationName, DEFAULT_CA_ORG_NAME);
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;

        let now = Utc::now();
        let nb = now - Duration::days(1);
        let na = now + Duration::days(clamped_days);
        params.not_before = rcgen::date_time_ymd(nb.year(), nb.month() as u8, nb.day() as u8);
        params.not_after = rcgen::date_time_ymd(na.year(), na.month() as u8, na.day() as u8);

        let cert = params.self_signed(&key_pair)?;
        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let cert_der = cert.der().to_vec();

        Ok(Self {
            cert,
            key_pair,
            cert_pem,
            key_pem,
            cert_der,
            not_after_unix: na.timestamp(),
            common_name: common_name.to_string(),
        })
    }

    /// Mint an ephemeral ECDSA P-256 leaf certificate for `host` signed by this Root CA.
    pub fn mint_leaf(&self, host: &str) -> Result<LeafCert, CaError> {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

        let now = Utc::now();
        let nb = now - Duration::days(1);
        let na = now + Duration::days(180);
        params.not_before = rcgen::date_time_ymd(nb.year(), nb.month() as u8, nb.day() as u8);
        params.not_after = rcgen::date_time_ymd(na.year(), na.month() as u8, na.day() as u8);

        let cert = params.signed_by(&leaf_key, &self.cert, &self.key_pair)?;
        Ok(LeafCert {
            host: host.to_string(),
            cert_der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            key_der: leaf_key.serialize_der(),
        })
    }

    /// Validate cert/key PEM pair and expiration against `now_unix`.
    pub fn validate_pem_pair(
        &self,
        cert_pem: &str,
        key_pem: &str,
        now_unix: i64,
    ) -> ValidateCaStatus {
        if !cert_pem.contains("BEGIN CERTIFICATE") {
            return ValidateCaStatus::InvalidCert;
        }
        let Ok(candidate_key) = KeyPair::from_pem(key_pem) else {
            return ValidateCaStatus::InvalidKey;
        };
        if now_unix > self.not_after_unix {
            return ValidateCaStatus::Expired;
        }
        if candidate_key.public_key_der() != self.key_pair.public_key_der() {
            return ValidateCaStatus::KeyMismatch;
        }
        ValidateCaStatus::Valid
    }
}

#[derive(Debug, Clone)]
pub struct LeafCert {
    pub host: String,
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    pub key_der: Vec<u8>,
}

/// Thread-safe LRU cache for ephemeral leaf certificates.
pub struct LeafCertCache {
    capacity: usize,
    entries: Mutex<(HashMap<String, LeafCert>, VecDeque<String>)>,
}

impl LeafCertCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new((HashMap::new(), VecDeque::new())),
        }
    }

    pub fn get_or_mint(&self, ca: &RootCa, host: &str) -> Result<LeafCert, CaError> {
        let key = host.to_ascii_lowercase();
        if let Ok(mut guard) = self.entries.lock() {
            if let Some(existing) = guard.0.get(&key).cloned() {
                if let Some(pos) = guard.1.iter().position(|k| k == &key) {
                    guard.1.remove(pos);
                }
                guard.1.push_front(key);
                return Ok(existing);
            }
        }
        let minted = ca.mint_leaf(host)?;
        if self.capacity > 0 {
            if let Ok(mut guard) = self.entries.lock() {
                while guard.0.len() >= self.capacity {
                    if let Some(old) = guard.1.pop_back() {
                        guard.0.remove(&old);
                    } else {
                        break;
                    }
                }
                guard.0.insert(key.clone(), minted.clone());
                guard.1.push_front(key);
            }
        }
        Ok(minted)
    }
}

/// OS certificate store abstraction (Windows CryptoAPI / Firefox enterprise roots in Phase 6).
pub trait CertStore: Send + Sync {
    fn install(&self, name: &str, cert_der: &[u8]) -> Result<(), CaError>;
    fn is_installed(&self, name: &str) -> bool;
    fn remove(&self, name: &str) -> Result<(), CaError>;
}

/// In-memory mock certificate store for cloud preview and tests.
#[derive(Debug, Default)]
pub struct MockCertStore {
    certs: Mutex<HashMap<String, Vec<u8>>>,
}

impl CertStore for MockCertStore {
    fn install(&self, name: &str, cert_der: &[u8]) -> Result<(), CaError> {
        self.certs
            .lock()
            .map_err(|_| CaError::Store("mutex poisoned".into()))?
            .insert(name.to_string(), cert_der.to_vec());
        Ok(())
    }

    fn is_installed(&self, name: &str) -> bool {
        self.certs
            .lock()
            .map(|m| m.contains_key(name))
            .unwrap_or(false)
    }

    fn remove(&self, name: &str) -> Result<(), CaError> {
        self.certs
            .lock()
            .map_err(|_| CaError::Store("mutex poisoned".into()))?
            .remove(name);
        Ok(())
    }
}

/// SQLite-backed `evhosts` cache for EV certificate bypass tracking.
pub struct EvHostsDb {
    conn: Connection,
}

impl EvHostsDb {
    pub fn open_in_memory() -> Result<Self, CaError> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn)
    }

    pub fn open(path: &str) -> Result<Self, CaError> {
        let conn = Connection::open(path)?;
        let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self, CaError> {
        conn.execute_batch(EVHOSTS_DDL)?;
        Ok(Self { conn })
    }

    pub fn insert(&self, host: &str) -> Result<(), CaError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO evhosts (host) VALUES (?1)",
            params![host.to_ascii_lowercase()],
        )?;
        Ok(())
    }

    pub fn contains(&self, host: &str) -> Result<bool, CaError> {
        let exists: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM evhosts WHERE host = ?1)",
            params![host.to_ascii_lowercase()],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }
}

pub fn is_ev_oid(oid: &str) -> bool {
    EV_POLICY_OIDS.contains(&oid)
}

/// Result returned by a local CRLite filter lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrliteStatus {
    /// Covered and NOT revoked (skip online OCSP).
    NotRevoked = 1,
    /// Covered and REVOKED (`REVOKED_CRLITE`).
    Revoked = 2,
    /// Not covered by CRLite filter (fall back to OCSP).
    Uncovered = 3,
}

pub trait CrliteChecker: Send + Sync {
    fn query(&self, issuer_spki_sha256: &[u8; 32], serial: &[u8]) -> CrliteStatus;
}

pub trait OcspChecker: Send + Sync {
    fn check(&self, issuer_spki_sha256: &[u8; 32], serial: &[u8]) -> CertVerifyCode;
}

/// Run the CRLite -> OCSP fallback decision pipeline.
pub fn evaluate_revocation(
    crlite: &Arc<dyn CrliteChecker>,
    ocsp: Option<&Arc<dyn OcspChecker>>,
    issuer_spki_sha256: &[u8; 32],
    serial: &[u8],
) -> CertVerifyCode {
    match crlite.query(issuer_spki_sha256, serial) {
        CrliteStatus::NotRevoked => CertVerifyCode::Ok,
        CrliteStatus::Revoked => CertVerifyCode::RevokedCrlite,
        CrliteStatus::Uncovered => match ocsp {
            Some(checker) => checker.check(issuer_spki_sha256, serial),
            None => CertVerifyCode::Ok,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubCrlite(CrliteStatus);
    impl CrliteChecker for StubCrlite {
        fn query(&self, _: &[u8; 32], _: &[u8]) -> CrliteStatus {
            self.0
        }
    }

    struct StubOcsp(CertVerifyCode);
    impl OcspChecker for StubOcsp {
        fn check(&self, _: &[u8; 32], _: &[u8]) -> CertVerifyCode {
            self.0
        }
    }

    #[test]
    fn generates_valid_ecdsa_root_ca_and_mints_cached_leaf() {
        let ca = RootCa::generate(DEFAULT_CA_COMMON_NAME, MAX_CA_VALIDITY_DAYS).unwrap();
        let now = Utc::now().timestamp();
        assert_eq!(
            ca.validate_pem_pair(&ca.cert_pem, &ca.key_pem, now),
            ValidateCaStatus::Valid
        );
        assert_eq!(
            ca.validate_pem_pair(&ca.cert_pem, &ca.key_pem, ca.not_after_unix + 60),
            ValidateCaStatus::Expired
        );
        let other_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        assert_eq!(
            ca.validate_pem_pair(&ca.cert_pem, &other_key.serialize_pem(), now),
            ValidateCaStatus::KeyMismatch
        );

        let cache = LeafCertCache::new(8);
        let leaf1 = cache.get_or_mint(&ca, "example.org").unwrap();
        let leaf2 = cache.get_or_mint(&ca, "EXAMPLE.ORG").unwrap();
        assert_eq!(leaf1.cert_der, leaf2.cert_der);
    }

    #[test]
    fn contains_all_26_verify_codes_and_all_17_ev_oids() {
        assert_eq!(CertVerifyCode::ALL.len(), 26);
        assert_eq!(CertVerifyCode::Ok.action(), CertVerifyAction::Allow);
        assert_eq!(
            CertVerifyCode::OcspHaveUrl.action(),
            CertVerifyAction::Allow
        );
        assert_eq!(
            CertVerifyCode::RevokedCrlite.action(),
            CertVerifyAction::Revoked
        );
        assert_eq!(
            CertVerifyCode::CtSctConstraintsFailed.as_str(),
            "CT_SCT_CONSTRAINTS_FAILED"
        );
        assert_eq!(
            CertVerifyCode::CtSctConstraintsFailed.action(),
            CertVerifyAction::Fail
        );

        assert_eq!(EV_POLICY_OIDS.len(), 17);
        assert!(is_ev_oid("2.23.140.1.1"));
        assert!(is_ev_oid("1.3.6.1.4.1.6449.1.2.1.5.1"));
        assert!(!is_ev_oid("1.2.3.4.5"));
    }

    #[test]
    fn evhosts_sqlite_and_crlite_ocsp_fallback() {
        let db = EvHostsDb::open_in_memory().unwrap();
        db.insert("Bank.Example").unwrap();
        assert!(db.contains("bank.example").unwrap());
        assert!(!db.contains("other.example").unwrap());

        let revoked: Arc<dyn CrliteChecker> = Arc::new(StubCrlite(CrliteStatus::Revoked));
        assert_eq!(
            evaluate_revocation(&revoked, None, &[0u8; 32], &[1]),
            CertVerifyCode::RevokedCrlite
        );

        let uncovered: Arc<dyn CrliteChecker> = Arc::new(StubCrlite(CrliteStatus::Uncovered));
        let ocsp_revoked: Arc<dyn OcspChecker> = Arc::new(StubOcsp(CertVerifyCode::RevokedOcsp));
        assert_eq!(
            evaluate_revocation(&uncovered, Some(&ocsp_revoked), &[0u8; 32], &[1]),
            CertVerifyCode::RevokedOcsp
        );
    }
}
