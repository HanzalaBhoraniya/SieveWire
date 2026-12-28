//! SieveWire TLS MITM, HTTP/1.1/2/3 pipeline, compression codecs, WebSockets,
//! HAR 1.2 writer, Anti-DPI packet transforms, outbound proxy client, and FakeDNS.

pub mod antidpi;
pub mod ca;
pub mod oproxy;
pub mod pipeline;
pub mod tls;

pub use antidpi::{
    http_space_juggling, increase_first_packet_size, resolve_split_pos, split_tls_client_hello,
    AntiDpiConfig, SplitPosition, SplitResult, DEFAULT_COOKIE_PREFIX, DEFAULT_PAD_COOKIES,
    DEFAULT_PAD_VALUE_LEN,
};
pub use ca::{
    evaluate_revocation, is_ev_oid, CaError, CertStore, CertVerifyAction, CertVerifyCode,
    CrliteChecker, CrliteStatus, EvHostsDb, LeafCert, LeafCertCache, MockCertStore, OcspChecker,
    RootCa, ValidateCaStatus, DEFAULT_CA_COMMON_NAME, DEFAULT_CA_ORG_NAME, EVHOSTS_DDL,
    EV_POLICY_OIDS, MAX_CA_VALIDITY_DAYS,
};
pub use oproxy::{
    build_http_connect_request, build_socks4_connect_request, build_socks5_auth_request,
    build_socks5_request, parse_socks4_response, validate_socks5_udp_atyp, FakeDnsMap,
    OproxyError, OproxyState, OutboundProxyMode, ReachabilityCoalescer, ReachabilityResult,
    H2_CONNECT_MAX_HEADER_BYTES, REACHABILITY_COALESCE_NS,
};
pub use pipeline::{
    build_ws_101_response, compress_body, compute_ws_accept, decompress_body, has_zlib_header,
    is_over_10mib_threshold, is_text_mime_type, pick_recompress_encoding, ws_decode_frame,
    ws_encode_frame, ChainDir, CodecError, ContentEncoding, HarState, HarWriter, HttpVersion,
    ProcessResult, UnitStatus, WsFrame, BODY_BUFFER_THRESHOLD_BYTES, CODEC_IO_BUFFER_BYTES,
    RBR_APP_REJECTED, RBR_ESTABLISHED_QUIC, RBR_HTTP3_DISABLED, RBR_NETWORK_RULE, RBR_NONE,
    RBR_RULE, WS_ACCEPT_GUID,
};
pub use tls::{
    build_downstream_server_config, clamp_alpn, mirror_pq_groups, tls12_h2_cipher_suite,
    EchConfigCache, EchConfigFetcher, SfsState, TlsConfigError, TlsConfigOptions, TlsInfoEvent,
    CLASSICAL_GROUPS, GROUP_X25519_KYBER768_DRAFT00, GROUP_X25519_MLKEM768,
};
