//! Bidirectional processing chain, HTTP/1.1/2/3 enums, 10 MiB body buffer cutoff,
//! compression codecs (`gzip`, `deflate` with raw `-15` fallback, `brotli`, `zstd`),
//! RFC 6455 WebSocket handshake/framing, and 8-state HAR 1.2 writer.

use std::io::{Read, Write};

use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use thiserror::Error;

/// Exact 10 MiB (`0xa00000`) streaming body buffer threshold.
pub const BODY_BUFFER_THRESHOLD_BYTES: usize = 0x00a0_0000;

/// Dual `8 KiB` (`0x2000`) codec I/O buffer size.
pub const CODEC_IO_BUFFER_BYTES: usize = 0x2000;

/// RFC 6455 WebSocket accept magic GUID.
pub const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// HTTP/2 idle stream timeout and request timeout (ms).
pub const H2_IDLE_TIMEOUT_MS: u64 = 30_000;
pub const H2_SEND_REQUEST_TIMEOUT_MS: u64 = 600_000;

/// QUIC CRYPTO reassembly packet cap.
pub const QUIC_CRYPTO_REASSEMBLY_CAP: usize = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum UnitStatus {
    Processed = 0,
    Done = 1,
    Async = 2,
    Shutdown = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProcessResult {
    Continue = 0,
    Block = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ChainDir {
    Forward = 0,
    Backward = 1,
}

/// Request blocked reason flags (`RBR_HTTP3_DISABLED = 8` triggers H2 downgrade).
pub const RBR_NONE: u32 = 0;
pub const RBR_RULE: u32 = 1;
pub const RBR_NETWORK_RULE: u32 = 2;
pub const RBR_ESTABLISHED_QUIC: u32 = 4;
pub const RBR_HTTP3_DISABLED: u32 = 8;
pub const RBR_APP_REJECTED: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum HttpVersion {
    Http09 = 9,
    Http10 = 256,
    Http11 = 257,
    Http20 = 512,
    Http30 = 768,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ContentEncoding {
    Identity = 0,
    Deflate = 1,
    Gzip = 2,
    Brotli = 3,
    Zstd = 4,
}

impl ContentEncoding {
    pub fn from_header(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "deflate" => Self::Deflate,
            "gzip" | "x-gzip" => Self::Gzip,
            "br" => Self::Brotli,
            "zstd" => Self::Zstd,
            _ => Self::Identity,
        }
    }
}

/// Hard upper bound on decompressed HTTP response body bytes (`32 MiB`) to prevent zip bombs.
pub const MAX_DECODED_BODY_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("codec I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("zstd decoder error: {0}")]
    Zstd(String),
    #[error("decompressed body exceeds {MAX_DECODED_BODY_BYTES} byte safety limit")]
    TooLarge,
    #[error("encoding is not supported for re-compression: {0:?}")]
    UnsupportedRecompress(ContentEncoding),
}

fn read_bounded<R: Read>(reader: R, out: &mut Vec<u8>) -> Result<(), CodecError> {
    out.clear();
    let mut limited = reader.take(MAX_DECODED_BODY_BYTES + 1);
    limited.read_to_end(out)?;
    if out.len() as u64 > MAX_DECODED_BODY_BYTES {
        out.clear();
        return Err(CodecError::TooLarge);
    }
    Ok(())
}

/// Returns `true` when buffering another chunk would hit or exceed the `10 MiB` cap.
pub fn is_over_10mib_threshold(total_len: usize) -> bool {
    total_len >= BODY_BUFFER_THRESHOLD_BYTES
}

/// Heuristic check for RFC 1950 zlib 2-byte header before choosing raw `-15` deflate.
pub fn has_zlib_header(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let cmf = data[0];
    let flg = data[1];
    (cmf & 0x0f) == 8 && (cmf >> 4) <= 7 && (((cmf as u16) << 8) + flg as u16) % 31 == 0
}

/// Decompress HTTP response body using `gzip`, `deflate` (raw `-15` fallback), `br`, or `zstd`.
/// Enforces [`MAX_DECODED_BODY_BYTES`] to protect against decompression bombs.
pub fn decompress_body(encoding: ContentEncoding, input: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    match encoding {
        ContentEncoding::Identity => {
            if input.len() as u64 > MAX_DECODED_BODY_BYTES {
                return Err(CodecError::TooLarge);
            }
            Ok(input.to_vec())
        }
        ContentEncoding::Gzip => {
            read_bounded(GzDecoder::new(input), &mut out)?;
            Ok(out)
        }
        ContentEncoding::Deflate => {
            if has_zlib_header(input) {
                match read_bounded(ZlibDecoder::new(input), &mut out) {
                    Ok(()) => return Ok(out),
                    Err(CodecError::TooLarge) => return Err(CodecError::TooLarge),
                    Err(_) => out.clear(),
                }
            }
            // Fallback to raw RFC 1951 deflate (-15 window bits).
            read_bounded(DeflateDecoder::new(input), &mut out)?;
            Ok(out)
        }
        ContentEncoding::Brotli => {
            read_bounded(brotli::Decompressor::new(input, CODEC_IO_BUFFER_BYTES), &mut out)?;
            Ok(out)
        }
        ContentEncoding::Zstd => {
            let decoder = ruzstd::StreamingDecoder::new(input)
                .map_err(|e| CodecError::Zstd(e.to_string()))?;
            read_bounded(decoder, &mut out)?;
            Ok(out)
        }
    }
}

/// Parse `Accept-Encoding` `q`-weights and select `gzip` or `deflate` for re-compression.
pub fn pick_recompress_encoding(accept_encoding: &str) -> Option<ContentEncoding> {
    let mut gzip_q = 0.0f32;
    let mut deflate_q = 0.0f32;

    for part in accept_encoding.split(',') {
        let mut iter = part.split(';').map(str::trim);
        let name = iter.next()?.to_ascii_lowercase();
        let mut q = 1.0f32;
        for param in iter {
            if let Some(val) = param.strip_prefix("q=") {
                q = val.trim().parse::<f32>().unwrap_or(0.0);
            }
        }
        match name.as_str() {
            "gzip" | "x-gzip" => gzip_q = gzip_q.max(q),
            "deflate" => deflate_q = deflate_q.max(q),
            _ => {}
        }
    }

    if gzip_q > 0.0 && gzip_q >= deflate_q {
        Some(ContentEncoding::Gzip)
    } else if deflate_q > 0.0 {
        Some(ContentEncoding::Deflate)
    } else {
        None
    }
}

/// Re-compress modified body as `gzip` or `deflate` (RFC 1950 zlib).
pub fn compress_body(encoding: ContentEncoding, input: &[u8]) -> Result<Vec<u8>, CodecError> {
    match encoding {
        ContentEncoding::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(input)?;
            Ok(encoder.finish()?)
        }
        ContentEncoding::Deflate => {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(input)?;
            Ok(encoder.finish()?)
        }
        other => Err(CodecError::UnsupportedRecompress(other)),
    }
}

/// Compute RFC 6455 `Sec-WebSocket-Accept` (`SHA-1(key + GUID)` -> Base64).
pub fn compute_ws_accept(sec_websocket_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_websocket_key.trim().as_bytes());
    hasher.update(WS_ACCEPT_GUID.as_bytes());
    BASE64_STD.encode(hasher.finalize())
}

/// Build an RFC 6455 `101 Switching Protocols` response.
pub fn build_ws_101_response(sec_websocket_key: &str) -> String {
    let accept = compute_ws_accept(sec_websocket_key);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Encode an unmasked RFC 6455 WebSocket frame.
pub fn ws_encode_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Decode a single RFC 6455 WebSocket frame (masked or unmasked).
pub fn ws_decode_frame(buf: &[u8]) -> Option<(WsFrame, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let fin = (buf[0] & 0x80) != 0;
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    let mut pos = 2usize;

    let payload_len = match buf[1] & 0x7f {
        126 => {
            if buf.len() < pos + 2 {
                return None;
            }
            let len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            pos += 2;
            len
        }
        127 => {
            if buf.len() < pos + 8 {
                return None;
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[pos..pos + 8]);
            pos += 8;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };

    let mask_key = if masked {
        if buf.len() < pos + 4 {
            return None;
        }
        let k = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(k)
    } else {
        None
    };

    let end = pos.checked_add(payload_len)?;
    if buf.len() < end {
        return None;
    }
    let mut payload = buf[pos..end].to_vec();
    if let Some(mask) = mask_key {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }

    Some((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        end,
    ))
}

/// 8-state (`0..7`) incremental HAR 1.2 writer state enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum HarState {
    InitHeader = 0,
    EntryRequest = 1,
    PostDataStart = 2,
    PostDataBody = 3,
    ResponseHeaders = 4,
    ResponseBodyStart = 5,
    ResponseBodyData = 6,
    Finalized = 7,
}

pub fn is_text_mime_type(mime: &str) -> bool {
    let lower = mime.to_ascii_lowercase();
    lower.starts_with("text/")
        || lower.starts_with("application/json")
        || lower.starts_with("application/javascript")
}

/// Minimal incremental HAR 1.2 writer enforcing plain text vs Base64 binary body encoding.
#[derive(Debug)]
pub struct HarWriter {
    pub state: HarState,
    entries: Vec<Value>,
}

impl Default for HarWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl HarWriter {
    pub fn new() -> Self {
        Self {
            state: HarState::InitHeader,
            entries: Vec::new(),
        }
    }

    pub fn record_entry(
        &mut self,
        method: &str,
        url: &str,
        status: u16,
        mime_type: &str,
        body: &[u8],
        timings_ms: [i64; 7],
    ) {
        self.state = HarState::EntryRequest;
        let total_time: i64 = timings_ms.iter().copied().filter(|&v| v >= 0).sum();
        self.state = HarState::ResponseBodyData;
        let (text, encoding) = if is_text_mime_type(mime_type) {
            (String::from_utf8_lossy(body).into_owned(), Value::Null)
        } else {
            (BASE64_STD.encode(body), json!("base64"))
        };
        self.entries.push(json!({
            "time": total_time,
            "request": { "method": method, "url": url },
            "response": {
                "status": status,
                "content": {
                    "size": body.len(),
                    "mimeType": mime_type,
                    "text": text,
                    "encoding": encoding
                }
            }
        }));
    }

    pub fn finalize(&mut self) -> Value {
        self.state = HarState::Finalized;
        json!({
            "log": {
                "version": "1.2",
                "creator": { "name": "SieveWire", "version": "0.1.0" },
                "entries": self.entries
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;

    #[test]
    fn enforces_10mib_threshold() {
        assert!(!is_over_10mib_threshold(BODY_BUFFER_THRESHOLD_BYTES - 1));
        assert!(is_over_10mib_threshold(BODY_BUFFER_THRESHOLD_BYTES));
        assert!(is_over_10mib_threshold(BODY_BUFFER_THRESHOLD_BYTES + 1));
    }

    #[test]
    fn raw_deflate_fallback_and_gzip_roundtrip() {
        let payload = b"SieveWire compression test payload 1234567890";
        let mut raw_enc = DeflateEncoder::new(Vec::new(), Compression::default());
        raw_enc.write_all(payload).unwrap();
        let raw_bytes = raw_enc.finish().unwrap();
        assert!(!has_zlib_header(&raw_bytes));
        assert_eq!(
            decompress_body(ContentEncoding::Deflate, &raw_bytes).unwrap(),
            payload
        );

        let gz = compress_body(ContentEncoding::Gzip, payload).unwrap();
        assert_eq!(decompress_body(ContentEncoding::Gzip, &gz).unwrap(), payload);
        assert_eq!(
            pick_recompress_encoding("br, deflate;q=0.5, gzip;q=0.9"),
            Some(ContentEncoding::Gzip)
        );
    }

    #[test]
    fn rfc6455_websocket_accept_vector_and_frame_roundtrip() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let frame = ws_encode_frame(true, 1, b"hello");
        let (decoded, used) = ws_decode_frame(&frame).unwrap();
        assert_eq!(used, frame.len());
        assert!(decoded.fin);
        assert_eq!(decoded.opcode, 1);
        assert_eq!(decoded.payload, b"hello");
    }

    #[test]
    fn har_writer_base64_encodes_binary_body() {
        let mut har = HarWriter::new();
        har.record_entry(
            "GET",
            "https://example.org/img.png",
            200,
            "image/png",
            &[0x89, 0x50, 0x4e, 0x47],
            [1, 2, -1, 4, 5, 6, -1],
        );
        let doc = har.finalize();
        assert_eq!(har.state, HarState::Finalized);
        assert_eq!(doc["log"]["entries"][0]["time"], 18);
        assert_eq!(
            doc["log"]["entries"][0]["response"]["content"]["encoding"],
            "base64"
        );
    }

    #[test]
    fn gzip_decompression_enforces_size_limit() {
        let oversized = vec![b'A'; (MAX_DECODED_BODY_BYTES as usize) + 1024];
        let gz = compress_body(ContentEncoding::Gzip, &oversized).unwrap();
        assert!(gz.len() < 1024 * 1024);
        assert!(matches!(
            decompress_body(ContentEncoding::Gzip, &gz),
            Err(CodecError::TooLarge)
        ));
    }
}
