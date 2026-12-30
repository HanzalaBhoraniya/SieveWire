//! DNS Stamp (`sdns://`) binary parser/encoder and upstream URL parser.
//!
//! Protocol byte dispatch:
//! - `0` = Plain (UDP/TCP)
//! - `1` = DNSCrypt
//! - `2` = DoH (DNS-over-HTTPS / HTTP/3)
//! - `3` = DoT (DNS-over-TLS)
//! - `4` = DoQ (DNS-over-QUIC)

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Exact prefix required for binary DNS stamps.
pub const SDNS_PREFIX: &str = "sdns://";

/// Informal server properties bitmask flags.
pub const PROP_DNSSEC: u64 = 1;
pub const PROP_NO_LOG: u64 = 2;
pub const PROP_NO_FILTER: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum StampProto {
    Plain = 0,
    Dnscrypt = 1,
    Doh = 2,
    Dot = 3,
    Doq = 4,
}

impl StampProto {
    pub fn from_byte(b: u8) -> Result<Self, StampError> {
        match b {
            0 => Ok(Self::Plain),
            1 => Ok(Self::Dnscrypt),
            2 => Ok(Self::Doh),
            3 => Ok(Self::Dot),
            4 => Ok(Self::Doq),
            other => Err(StampError::UnknownProtocol(other)),
        }
    }

    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StampError {
    #[error("input is not an sdns:// stamp")]
    NotAStamp,
    #[error("stamp payload too short")]
    TooShort,
    #[error("invalid base64url encoding: {0}")]
    InvalidBase64(String),
    #[error("unknown stamp protocol byte: {0}")]
    UnknownProtocol(u8),
    #[error("invalid UTF-8 field in stamp")]
    InvalidUtf8,
    #[error("truncated field in stamp")]
    Truncated,
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("unsupported URL scheme: {0}")]
    UnsupportedScheme(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStamp {
    pub proto: StampProto,
    pub properties: Option<u64>,
    pub server_address: String,
    pub provider_name: String,
    pub path: String,
    pub public_key: Vec<u8>,
    pub hashes: Vec<Vec<u8>>,
}

impl DnsStamp {
    pub fn new(proto: StampProto, server_address: impl Into<String>) -> Self {
        Self {
            proto,
            properties: Some(0),
            server_address: server_address.into(),
            provider_name: String::new(),
            path: String::new(),
            public_key: Vec::new(),
            hashes: Vec::new(),
        }
    }

    /// Parse either an `sdns://` binary stamp or a standard upstream URL.
    pub fn from_str_or_url(input: &str) -> Result<Self, StampError> {
        let trimmed = input.trim();
        if trimmed
            .get(..SDNS_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(SDNS_PREFIX))
        {
            return Self::from_sdns(trimmed);
        }
        Self::from_url(trimmed)
    }

    /// Decode a binary `sdns://` stamp, stripping an optional `@` prefix segment.
    pub fn from_sdns(input: &str) -> Result<Self, StampError> {
        let after_scheme = match input.get(..SDNS_PREFIX.len()) {
            Some(p) if p.eq_ignore_ascii_case(SDNS_PREFIX) => &input[SDNS_PREFIX.len()..],
            _ => return Err(StampError::NotAStamp),
        };
        // Strip optional `@` prefix segment (e.g. `sdns://@<b64>` or `sdns://<tag>@<b64>`).
        let b64_part = match after_scheme.split_once('@') {
            Some((_, tail)) => tail,
            None => after_scheme,
        }
        .trim_end_matches('=');

        let raw = URL_SAFE_NO_PAD
            .decode(b64_part.as_bytes())
            .map_err(|e| StampError::InvalidBase64(e.to_string()))?;

        if raw.is_empty() {
            return Err(StampError::TooShort);
        }

        let proto = StampProto::from_byte(raw[0])?;
        let mut cursor = 1usize;

        let properties = read_u64_le(&raw, &mut cursor)?;
        let server_address = read_lp_string(&raw, &mut cursor)?;

        let mut stamp = Self {
            proto,
            properties: Some(properties),
            server_address,
            provider_name: String::new(),
            path: String::new(),
            public_key: Vec::new(),
            hashes: Vec::new(),
        };

        match proto {
            StampProto::Plain => {}
            StampProto::Dnscrypt => {
                stamp.public_key = read_lp_bytes(&raw, &mut cursor)?;
                stamp.provider_name = read_lp_string(&raw, &mut cursor)?;
            }
            StampProto::Doh => {
                stamp.hashes = read_vlp_bytes(&raw, &mut cursor)?;
                stamp.provider_name = read_lp_string(&raw, &mut cursor)?;
                stamp.path = read_lp_string(&raw, &mut cursor)?;
            }
            StampProto::Dot | StampProto::Doq => {
                stamp.hashes = read_vlp_bytes(&raw, &mut cursor)?;
                stamp.provider_name = read_lp_string(&raw, &mut cursor)?;
            }
        }

        Ok(stamp)
    }

    /// Encode to an `sdns://` binary stamp string.
    ///
    /// If `properties` is `None`, falls back to [`Self::pretty_url`] as specified.
    pub fn encode(&self) -> String {
        let Some(props) = self.properties else {
            return self.pretty_url(true);
        };

        let mut buf = Vec::with_capacity(64);
        buf.push(self.proto.as_byte());
        buf.extend_from_slice(&props.to_le_bytes());
        write_lp_bytes(&mut buf, self.server_address.as_bytes());

        match self.proto {
            StampProto::Plain => {}
            StampProto::Dnscrypt => {
                write_lp_bytes(&mut buf, &self.public_key);
                write_lp_bytes(&mut buf, self.provider_name.as_bytes());
            }
            StampProto::Doh => {
                write_vlp_bytes(&mut buf, &self.hashes);
                write_lp_bytes(&mut buf, self.provider_name.as_bytes());
                write_lp_bytes(&mut buf, self.path.as_bytes());
            }
            StampProto::Dot | StampProto::Doq => {
                write_vlp_bytes(&mut buf, &self.hashes);
                write_lp_bytes(&mut buf, self.provider_name.as_bytes());
            }
        }

        format!("{SDNS_PREFIX}{}", URL_SAFE_NO_PAD.encode(buf))
    }

    /// Parse standard upstream URLs (`udp:`, `tcp:`, `tls:`, `quic:`, `https:`, `h3:`, or bare IP/host).
    pub fn from_url(input: &str) -> Result<Self, StampError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(StampError::InvalidUrl("empty address".into()));
        }

        if !trimmed.contains("://") {
            return Ok(Self::new(StampProto::Plain, trimmed));
        }

        let parsed = Url::parse(trimmed).map_err(|e| StampError::InvalidUrl(e.to_string()))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| StampError::InvalidUrl("missing host".into()))?;
        let addr = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };

        match parsed.scheme() {
            "udp" | "tcp" => Ok(Self {
                proto: StampProto::Plain,
                properties: Some(0),
                server_address: addr,
                provider_name: String::new(),
                path: String::new(),
                public_key: Vec::new(),
                hashes: Vec::new(),
            }),
            "https" | "h3" => Ok(Self {
                proto: StampProto::Doh,
                properties: Some(0),
                server_address: addr,
                provider_name: host.to_string(),
                path: if parsed.path().is_empty() {
                    "/dns-query".to_string()
                } else {
                    parsed.path().to_string()
                },
                public_key: Vec::new(),
                hashes: Vec::new(),
            }),
            "tls" => Ok(Self {
                proto: StampProto::Dot,
                properties: Some(0),
                server_address: addr,
                provider_name: host.to_string(),
                path: String::new(),
                public_key: Vec::new(),
                hashes: Vec::new(),
            }),
            "quic" => Ok(Self {
                proto: StampProto::Doq,
                properties: Some(0),
                server_address: addr,
                provider_name: host.to_string(),
                path: String::new(),
                public_key: Vec::new(),
                hashes: Vec::new(),
            }),
            other => Err(StampError::UnsupportedScheme(other.to_string())),
        }
    }

    /// Format stamp as a canonical or compact (`prettier=true`) URL string.
    pub fn pretty_url(&self, prettier: bool) -> String {
        match self.proto {
            StampProto::Plain => {
                if prettier {
                    self.server_address.clone()
                } else {
                    format!("udp://{}", self.server_address)
                }
            }
            StampProto::Dnscrypt => format!("sdns://{}", self.provider_name),
            StampProto::Doh => {
                let host = if !self.provider_name.is_empty() {
                    &self.provider_name
                } else {
                    &self.server_address
                };
                format!("https://{host}{}", self.path)
            }
            StampProto::Dot => {
                let host = if !self.provider_name.is_empty() {
                    &self.provider_name
                } else {
                    &self.server_address
                };
                format!("tls://{host}")
            }
            StampProto::Doq => {
                let host = if !self.provider_name.is_empty() {
                    &self.provider_name
                } else {
                    &self.server_address
                };
                format!("quic://{host}")
            }
        }
    }
}

fn read_u64_le(buf: &[u8], cursor: &mut usize) -> Result<u64, StampError> {
    let end = cursor.checked_add(8).ok_or(StampError::Truncated)?;
    if end > buf.len() {
        return Err(StampError::Truncated);
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buf[*cursor..end]);
    *cursor = end;
    Ok(u64::from_le_bytes(bytes))
}

fn read_lp_bytes(buf: &[u8], cursor: &mut usize) -> Result<Vec<u8>, StampError> {
    if *cursor >= buf.len() {
        return Err(StampError::Truncated);
    }
    let len = buf[*cursor] as usize;
    *cursor += 1;
    let end = cursor.checked_add(len).ok_or(StampError::Truncated)?;
    if end > buf.len() {
        return Err(StampError::Truncated);
    }
    let out = buf[*cursor..end].to_vec();
    *cursor = end;
    Ok(out)
}

fn read_lp_string(buf: &[u8], cursor: &mut usize) -> Result<String, StampError> {
    let bytes = read_lp_bytes(buf, cursor)?;
    String::from_utf8(bytes).map_err(|_| StampError::InvalidUtf8)
}

fn read_vlp_bytes(buf: &[u8], cursor: &mut usize) -> Result<Vec<Vec<u8>>, StampError> {
    let mut items = Vec::new();
    loop {
        if *cursor >= buf.len() {
            return Err(StampError::Truncated);
        }
        let raw_len = buf[*cursor];
        *cursor += 1;
        let has_more = (raw_len & 0x80) != 0;
        let len = (raw_len & 0x7f) as usize;
        let end = cursor.checked_add(len).ok_or(StampError::Truncated)?;
        if end > buf.len() {
            return Err(StampError::Truncated);
        }
        if len > 0 {
            items.push(buf[*cursor..end].to_vec());
        }
        *cursor = end;
        if !has_more {
            break;
        }
    }
    Ok(items)
}

fn write_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let clamped = data.len().min(u8::MAX as usize);
    buf.push(clamped as u8);
    buf.extend_from_slice(&data[..clamped]);
}

fn write_vlp_bytes(buf: &mut Vec<u8>, items: &[Vec<u8>]) {
    if items.is_empty() {
        buf.push(0);
        return;
    }
    for (idx, item) in items.iter().enumerate() {
        let clamped = item.len().min(0x7f);
        let cont = if idx + 1 < items.len() { 0x80 } else { 0x00 };
        buf.push(cont | (clamped as u8));
        buf.extend_from_slice(&item[..clamped]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdns_roundtrip_all_five_protocols() {
        let plain = DnsStamp {
            proto: StampProto::Plain,
            properties: Some(PROP_NO_LOG),
            server_address: "9.9.9.9:53".into(),
            provider_name: String::new(),
            path: String::new(),
            public_key: Vec::new(),
            hashes: Vec::new(),
        };
        assert_eq!(DnsStamp::from_sdns(&plain.encode()).unwrap(), plain);

        let dnscrypt = DnsStamp {
            proto: StampProto::Dnscrypt,
            properties: Some(PROP_DNSSEC | PROP_NO_LOG),
            server_address: "198.51.100.10:443".into(),
            provider_name: "2.dnscrypt-cert.example.org".into(),
            path: String::new(),
            public_key: vec![0xab; 32],
            hashes: Vec::new(),
        };
        assert_eq!(DnsStamp::from_sdns(&dnscrypt.encode()).unwrap(), dnscrypt);

        let doh = DnsStamp {
            proto: StampProto::Doh,
            properties: Some(PROP_DNSSEC | PROP_NO_LOG | PROP_NO_FILTER),
            server_address: "192.0.2.53:443".into(),
            provider_name: "dns.example.org".into(),
            path: "/dns-query".into(),
            public_key: Vec::new(),
            hashes: vec![vec![0x11; 32], vec![0x22; 32]],
        };
        assert_eq!(DnsStamp::from_sdns(&doh.encode()).unwrap(), doh);

        let dot = DnsStamp {
            proto: StampProto::Dot,
            properties: Some(PROP_NO_LOG),
            server_address: "192.0.2.54:853".into(),
            provider_name: "dot.example.org".into(),
            path: String::new(),
            public_key: Vec::new(),
            hashes: vec![vec![0x33; 32]],
        };
        assert_eq!(DnsStamp::from_sdns(&dot.encode()).unwrap(), dot);

        let doq = DnsStamp {
            proto: StampProto::Doq,
            properties: Some(PROP_DNSSEC),
            server_address: "192.0.2.55:853".into(),
            provider_name: "doq.example.org".into(),
            path: String::new(),
            public_key: Vec::new(),
            hashes: vec![vec![0x44; 32]],
        };
        assert_eq!(DnsStamp::from_sdns(&doq.encode()).unwrap(), doq);
    }

    #[test]
    fn sdns_strips_optional_at_prefix() {
        let plain = DnsStamp::new(StampProto::Plain, "1.1.1.1:53");
        let encoded = plain.encode();
        let with_at = encoded.replacen("sdns://", "sdns://tag@", 1);
        assert_eq!(DnsStamp::from_sdns(&with_at).unwrap(), plain);
    }

    #[test]
    fn sdns_rejects_unknown_protocol_byte() {
        let mut raw = vec![99u8];
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.push(0);
        let stamp = format!("sdns://{}", URL_SAFE_NO_PAD.encode(raw));
        assert_eq!(
            DnsStamp::from_sdns(&stamp),
            Err(StampError::UnknownProtocol(99))
        );
    }

    #[test]
    fn parses_all_six_url_schemes_and_rejects_ftp() {
        assert_eq!(
            DnsStamp::from_str_or_url("https://dns.example.org/dns-query")
                .unwrap()
                .proto,
            StampProto::Doh
        );
        assert_eq!(
            DnsStamp::from_str_or_url("h3://dns.example.org/dns-query")
                .unwrap()
                .proto,
            StampProto::Doh
        );
        assert_eq!(
            DnsStamp::from_str_or_url("tls://dot.example.org")
                .unwrap()
                .proto,
            StampProto::Dot
        );
        assert_eq!(
            DnsStamp::from_str_or_url("quic://doq.example.org")
                .unwrap()
                .proto,
            StampProto::Doq
        );
        assert_eq!(
            DnsStamp::from_str_or_url("udp://192.0.2.1:53")
                .unwrap()
                .proto,
            StampProto::Plain
        );
        assert_eq!(
            DnsStamp::from_str_or_url("tcp://192.0.2.1:53")
                .unwrap()
                .proto,
            StampProto::Plain
        );
        assert!(matches!(
            DnsStamp::from_str_or_url("ftp://example.org"),
            Err(StampError::UnsupportedScheme(s)) if s == "ftp"
        ));
    }

    #[test]
    fn encode_without_properties_falls_back_to_pretty_url() {
        let mut stamp = DnsStamp::new(StampProto::Doh, "192.0.2.53:443");
        stamp.properties = None;
        stamp.provider_name = "dns.example.org".into();
        stamp.path = "/dns-query".into();
        assert_eq!(stamp.encode(), "https://dns.example.org/dns-query");
    }

    #[test]
    fn sdns_rejects_non_ascii_prefix_without_panicking() {
        assert!(DnsStamp::from_sdns("sdns:/éxyz").is_err());
        assert!(DnsStamp::from_str_or_url("sdns:/éxyz").is_err());
    }
}
