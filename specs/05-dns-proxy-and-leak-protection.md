# Track 5 — DNS Proxy, Transports & Leak Firewall (`AdguardDns.dll`)

> **Binaries:** `x64\AdguardDns.dll`, `Adguard.Dns.dll`, `Adguard.DnsApi.dll`, `x64\AdguardCore.dll` (FakeDNS + DoH/DNS units), `Adguard.Service.dll` (`SystemDnsService`, `DnsSettingsService`)

---

## Micro-Phase `5.1` — DNS Listeners (UDP/TCP/`Tcp4ForEch`), CoreLibs DNS Interception & FakeDNS
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardDns.dll` — SHA-256: `9B45888B898374BE17D133431A218D0097558DF819E027B601E09DD830CDA590`
  - `x64\AdguardCore.dll` — SHA-256: `46326C682C582DB162B452774FC226DABDC0218161A7270B40192A00096FA3AC`
  - `Adguard.DnsApi.dll` — SHA-256: `86BD755F7D17F0B0C94409283625602632505CAF11B506B167AE155FCE713B77`

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `ag_dnsproxy_init` | `ag_dnsproxy_init` | `AdguardDns.dll` | C API entry @ `0x180036ef0`: converts settings & callbacks, runs `dns_proxy_init`, frees proxy on failure | Decompile |
| `ag_dnsproxy_deinit` | `ag_dnsproxy_deinit` | `AdguardDns.dll` | C API entry @ `0x180036cb0`: stops loop/listeners and frees `DnsProxy` (`8`-byte wrapper) | Decompile |
| `ag_dnsproxy_reapply_settings` | `ag_dnsproxy_reapply_settings` | `AdguardDns.dll` | C API entry @ `0x1800371d0`: applies `ag_dnsproxy_reapply_options` bitmask (`1=SETTINGS`, `2=FILTERS`) | Decompile |
| `ag_dnsproxy_handle_message` | `ag_dnsproxy_handle_message` | `AdguardDns.dll` | Sync C API entry @ `0x180036d10`: decodes `ag_dns_message_info`, forwards wire DNS bytes, returns response buffer | Decompile |
| `ag_dnsproxy_handle_message_async` | `ag_dnsproxy_handle_message_async` | `AdguardDns.dll` | Async C API entry @ `0x180036e00`: copies wire packet, allocates `0x100`-byte coroutine frame (`0x10002`), invokes callback | Decompile |
| `ag_dnsproxy_settings_get_default` | `ag_dnsproxy_settings_get_default` | `AdguardDns.dll` | Returns default `ag_dnsproxy_settings` struct (`0x180037480`) | Decompile |
| `ag_dnsproxy_get_settings` | `ag_dnsproxy_get_settings` | `AdguardDns.dll` | Returns active `ag_dnsproxy_settings` snapshot (`0x180036cf0`) | Decompile |
| `ag_dnsproxy_version` | `ag_dnsproxy_version` | `AdguardDns.dll` | Returns `"2.10.1"` (`0x18032e4b0`) | Decompile + PE bytes |
| `ag_get_capi_version` | `ag_get_capi_version` | `AdguardDns.dll` | Returns `"318280e660e933360e2bdf95f263a87341e68f83ae2006124f180879c23cb64c"` (`0x18032d720`) | Decompile + PE bytes |
| `FUN_18003bd20` | `dns_proxy_init` | `AdguardDns.dll` | Creates event loop, filter engine (`+0x1910`), forwarder (`+0x38`), listeners (`0x48` B stride at `+0x1690`), starts loop | Decompile |
| `FUN_1800396f0` | `dns_proxy_deinit_internal` | `AdguardDns.dll` | Tears down listeners vector (`+0x18f8`), forwarder (`+0x15e0`), filter (`+0x1910`), stops event loop (`+0x28`) | Decompile |
| `FUN_18003d090` | `dns_proxy_reapply_internal` | `AdguardDns.dll` | Atomic filter-engine rebuild on `AGDPRO_FILTERS (2)` + forwarder restart/reload on `AGDPRO_SETTINGS (1)` | Decompile |
| `FUN_1800678f0` | `dns_listener_create_and_listen` | `AdguardDns.dll` | Checks `proxy != nullptr` (`err 3`); creates `UdpListener` (`200` B, proto `0`) or `TcpListener` (`272` B, proto `1`); rejects others (`err 4`) | Decompile |
| `FUN_180066820` | `tcp_listener_before_run` | `AdguardDns.dll` | `uv_tcp_init` + `uv_tcp_open` (if fd != `-1`) or `uv_tcp_bind` + `uv_listen(backlog=128)` + ephemeral port readback | Decompile |
| `FUN_180066d10` | `udp_listener_before_run` | `AdguardDns.dll` | `uv_udp_init` + `uv_udp_open` (if fd != `-1`) or `uv_udp_bind(flags=4)` + `uv_udp_recv_start` + ephemeral port readback | Decompile |
| `FUN_1800672b0` | `tcp_listener_conn_cb` | `AdguardDns.dll` | Increments connection ID (`+0xc8`), allocates `TcpDnsConnection`, calls `uv_accept`, tracks active conns (`+0xd0`) | Decompile |
| `FUN_180067f70` | `tcp_conn_idle_timeout_cb` | `AdguardDns.dll` | Logs `"Idle timer expired, disconnecting"` and closes idle TCP DNS connection | Decompile |
| `FUN_18003dff0` | `dns_event_loop_submit` | `AdguardDns.dll` | Locks `+0x60` queue mutex, rejects submission if stopped, appends task & signals wakeup | Decompile |
| `FUN_18005e240` / `FUN_18005e780` | `dns_filter_init` / `dns_forwarder_init` | `AdguardDns.dll` | Initializes DNS filter engine and upstream forwarder (internals in `5.2`–`5.4`) | Decompile (caller) |
| `AGCApiFakeDnsCreate` | `AGCApiFakeDnsCreate` | `AdguardCore.dll` | Allocates `0x1e8`-byte `AGFakeDns`, calls `fakedns_start(port)`, returns `AGCFakeDnsResult` | Decompile |
| `AGCApiFakeDnsDestroy` | `AGCApiFakeDnsDestroy` | `AdguardCore.dll` | Calls `fakedns_stop`, releases ref-counted `AGFakeDns`, frees `0x10`-byte handle | Decompile |
| `AGCApiFakeDnsGetListenPort` | `AGCApiFakeDnsGetListenPort` | `AdguardCore.dll` | Returns bound `uint16` port at `AGFakeDns + 0x70` | Decompile |
| `AGNFHandlerSetWarpDnsWorkaround` | `AGNFHandlerSetWarpDnsWorkaround` | `AdguardCore.dll` | Thread-safely sets global `DAT_1809740ca` WARP DNS workaround flag | Decompile |
| `AGProxyUtils_setFakeDnsForOutboundProxy` | `AGProxyUtils_setFakeDnsForOutboundProxy` | `AdguardCore.dll` | Installs/clears global FakeDNS resolver callback for outbound proxies (`0x180976240`) | Decompile |
| `adg_proxy_handle_dns_message` | `adg_proxy_handle_dns_message` | `AdguardCore.dll` | Copies wire DNS payload vector and forwards to proxy DNS handler (`0x1800c5e60`) | Decompile |
| `ag_dns_changed_notify` | `ag_dns_changed_notify` | `AdguardCore.dll` | Notifies registered DNS-change listener callback under mutex (`0x180950220`) | Decompile |
| `FUN_180158a90` | `fakedns_start` | `AdguardCore.dll` | Binds UDP `127.0.0.1:<port>` (fatal `4` on fail), sets non-blocking, saves port, best-effort binds `[::1]:<same_port>` | Decompile |
| `FUN_180159290` | `fakedns_stop` | `AdguardCore.dll` | Stops event loop, joins thread, destroys IPv4 (`+0x58`) & IPv6 (`+0x60`) sockets (`0xe8` B each) | Decompile |
| `FUN_180159da0` | `dns_proxy_resolver_resolve` | `AdguardCore.dll` | Fires parallel `ldns` `A` (`1`) and `AAAA` (`0x1c`) queries (default mask `3`), joins on `pending == completed` | Decompile |
| `FUN_1800fcec0` | `doh_unit_handle_message` | `AdguardCore.dll` | Matches DNS TXID to HTTP stream, caches `ECHConfigList` + TTL (if QR=1 & `+0x19f`), handles DoH POST & GET (`dns=`) | Decompile + PE bytes |
| `FUN_1800fe500` | `doh_unit_check_request` | `AdguardCore.dll` | Gates DoH filtering by secure-DNS enabled flag (`+0x19e`) and loopback check | Decompile |
| `FUN_1800fcdb0` / `FUN_1800fce30` | `doh_fmt_prefix` / `doh_fmt_stream_prefix` | `AdguardCore.dll` | Formats `"[id={}-doh]"` / `"[id={}-doh-{}]"` log prefixes | Decompile + PE bytes |

> **Version & Export Summary (`AdguardDns.dll`):**
> - `ag_dnsproxy_version` = **`"2.10.1"`**; `ag_get_capi_version` = **`"318280e660e933360e2bdf95f263a87341e68f83ae2006124f180879c23cb64c"`**.
> - **`66` total exports:** `33` `ag_*` DNS proxy / firewall / stamp / rule APIs + `33` embedded `llhttp_*` HTTP parser APIs.

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `ag_dnsproxy_init_result` (`0..13`, `14` values, `Adguard.Dns.dll` + `AdguardDns.dll`)

| Value | Hex | Name | Exact Error String (`0x18032de00..0x18032dfa8`) |
|---:|---|---|---|
| `0` | `0x00` | `AGDPIR_PROXY_NOT_SET` | `"Proxy is not set"` |
| `1` | `0x01` | `AGDPIR_EVENT_LOOP_NOT_SET` | `"Event loop is not set"` |
| `2` | `0x02` | `AGDPIR_INVALID_ADDRESS` | `"Invalid address"` |
| `3` | `0x03` | `AGDPIR_EMPTY_PROXY` | `"DnsProxy is nullptr"` |
| `4` | `0x04` | `AGDPIR_PROTOCOL_ERROR` | `"Protocol is not implemented"` |
| `5` | `0x05` | `AGDPIR_LISTENER_INIT_ERROR` | `"Error was occured in DnsProxyListener initializing"` |
| `6` | `0x06` | `AGDPIR_INVALID_IPV4` | `"Invalid custom blocking IPv4 address"` |
| `7` | `0x07` | `AGDPIR_INVALID_IPV6` | `"Invalid custom blocking IPv6 address"` |
| `8` | `0x08` | `AGDPIR_UPSTREAM_INIT_ERROR` | `"Failed to initialize any upstream"` |
| `9` | `0x09` | `AGDPIR_FALLBACK_FILTER_INIT_ERROR` | `"Failed to initialize the fallback filtering module"` |
| `10` | `0x0a` | `AGDPIR_FILTER_LOAD_ERROR` | `"Failed to load Filter"` |
| `11` | `0x0b` | `AGDPIR_MEM_LIMIT_REACHED` | `"Filter added partially (reached memory limit)"` |
| `12` | `0x0c` | `AGDPIR_NON_UNIQUE_FILTER_ID` | `"Non unique filter id"` |
| `13` | `0x0d` | `AGDPIR_OK` | *(success)* |

#### 2.2 Listener, Blocking & Reapply Enums

| Enum | Value | Name | Meaning |
|---|---:|---|---|
| `ag_listener_protocol` | `0` / `1` | `AGLP_UDP` / `AGLP_TCP` | UDP (`200` B) vs TCP (`272` B) libuv listener |
| `ag_dnsproxy_reapply_options` | `0` / `1` / `2` | `AGDPRO_NONE` / `AGDPRO_SETTINGS` / `AGDPRO_FILTERS` | Bitmask controlling live reload |
| `ag_dnsproxy_blocking_mode` | `0` / `1` / `2` / `3` | `AGBM_REFUSED` / `AGBM_NXDOMAIN` / `AGBM_ADDRESS` / `AGBM_UNSPECIFIED_ADDRESS` | Response synthesis mode (`5.4`) |
| `ag_dns_blocking_reason` | `0..7` | `AGDBR_NONE (0)`, `AGDBR_MOZILLA_DOH_DETECTION (1)`, `AGDBR_DDR (2)`, `AGDBR_IPV6 (3)`, `AGDBR_QUERY_MATCHED_BY_RULE (4)`, `AGDBR_CNAME_MATCHED_BY_RULE (5)`, `AGDBR_IP_MATCHED_BY_RULE (6)`, `AGDBR_HTTPS_MATCHED_BY_RULE (7)` | Filtering log reason |
| `AGCFakeDnsResult` | `0..4` | `AGCFDNS_SUCCESS (0)`, `AGCFDNS_ALREADY_RUNNING (1)`, `AGCFDNS_BIND (2)`, `AGCFDNS_MAKE_NON_BLOCKING (3)`, `AGCFDNS_SOCKET_INIT (4)` | FakeDNS start status |
| `SecureDnsFilteringMethod` | `0` / `1` / `2` | `Unknown (0)`, `FilterTransparently (1)`, `RedirectToChosenDnsServer (2)` | DoH filtering mode |

#### 2.3 `ag_listener_settings` (`6` fields) & `DnsProxyPorts` (`4` ports)

| Struct | Field | Type | Notes |
|---|---|---|---|
| `ag_listener_settings` | `address` | `IntPtr` | Bind IP (`127.0.0.1` / `::1`) |
| `ag_listener_settings` | `port` | `UInt16` | `0` = ephemeral (written back to `listener+0x20`) |
| `ag_listener_settings` | `Protocol` | `ag_listener_protocol` | `AGLP_UDP (0)` or `AGLP_TCP (1)` |
| `ag_listener_settings` | `IsPersistent` | `Boolean` | Keep TCP connection open across queries |
| `ag_listener_settings` | `IdleTimeoutMs` | `UInt32` | Idle disconnect timer for TCP (`tcp_conn_idle_timeout_cb`) |
| `ag_listener_settings` | `settings_overrides` | `ag_proxy_settings_overrides` | Contains `pBlock_ech (IntPtr)` per-listener override |
| `DnsProxyPorts` | `Tcp4`, `Tcp6`, `Tcp4ForEch`, `Udp` | `UInt16` × 4 | Dedicated `Tcp4ForEch` listener disables/overrides `BlockEch` for ECH lookups |
| `ag_dns_message_info` | `transparent` | `Boolean` | `true` for intercepted plain DNS packets |
| `AGPSCProxyHttpsFilteringSecureDnsConfig` | `enabled`, `localDnsProxyTcpPort` | `Boolean`, `UInt16` | Routes browser DoH traffic into local DNS proxy TCP port |

#### 2.4 `ag_dnsproxy_settings` (`26` fields, `Adguard.Dns.dll`)

`upstreams (ag_buffer)`, `fallbacks (ag_buffer)`, `fallbackDomains (ag_buffer)`, `pDns64 (IntPtr)`, `BlockedResponseTtlSec (UInt32)`, `FilterParams (ag_filter_engine_params)`, `listeners (ag_buffer)`, `outbound_proxy (IntPtr)`, `BlockIpv6 (Boolean)`, `Ipv6Available (Boolean)`, `AdblockRulesBlockingMode (ag_dnsproxy_blocking_mode)`, `HostsRulesBlockingMode (ag_dnsproxy_blocking_mode)`, `CustomBlockingIpv4 (IntPtr)`, `CustomBlockingIpv6 (IntPtr)`, `DnsCacheSize (UInt32)`, `UpstreamTimeoutMs (UInt32)`, `OptimisticCache (Boolean)`, `EnableDNSSECOK (Boolean)`, `EnableRetransmissionHandling (Boolean)`, `BlockEch (Boolean)`, `BlockH3Alpn (Boolean)`, `EnableParallelUpstreamQueries (Boolean)`, `EnableFallbackOnUpstreamsFailure (Boolean)`, `EnableServfailOnUpstreamsFailure (Boolean)`, `EnableHttp3 (Boolean)`, `EnablePostQuantumCryptography (Boolean)`.

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    APP["App / Browser DNS Traffic"] --> PATH{"Traffic Type"}
    PATH -- "Plain UDP/TCP :53 (WFP)" --> LIST["DnsProxyListener (libuv)"]
    PATH -- "Browser DoH (HTTPS)" --> DOH["AGDohProcessingUnit (AdguardCore)"]
    PATH -- "Outbound Proxy Hostname" --> FDNS["AGFakeDns (127.0.0.1 / ::1 UDP)"]

    LIST --> LTYPE{"ag_listener_protocol"}
    LTYPE -- "0 (UDP)" --> UL["UdpListener (200 B): uv_udp_bind(REUSEADDR=4) + recv_start"]
    LTYPE -- "1 (TCP)" --> TL["TcpListener (272 B): uv_tcp_bind + listen(128) + idle timer"]
    UL --> MSG["ag_dnsproxy_handle_message(_async)"]
    TL --> MSG

    DOH --> DCHK{"QR bit == 1 (Response)?"}
    DCHK -- Yes --> ECH["Extract & cache ECHConfigList + TTL (if +0x19f)"]
    DCHK -- "No (Query)" --> DMODE{"Method"}
    DMODE -- POST --> DPOST["Preserve 2B TXID; HTTP 200 application/dns-message"]
    DMODE -- GET --> DGET["Base64url (strip '=') -> rewrite dns= query param"]
    ECH --> MSG
    DPOST --> MSG
    DGET --> MSG

    FDNS --> RES["AGDnsProxyResolver: parallel A (1) + AAAA (28) ldns queries"]
    RES --> MSG

    MSG --> FWD["DnsProxy Forwarder & Filter Engine (5.2 - 5.4)"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function dns_proxy_init(settings, events):
    event_loop = create_libuv_event_loop()
    if event_loop == null: return AGDPIR_EVENT_LOOP_NOT_SET (1)
    filter = dns_filter_init(settings.filter_params)
    if filter.err: cleanup(); return filter.err
    forwarder = dns_forwarder_init(event_loop, filter, settings, events)
    if forwarder.err: cleanup(); return forwarder.err
    for ls in settings.listeners:
        listener = create_and_listen(ls, proxy, event_loop)
        if listener.err:
            stop_and_free_all_listeners()
            return listener.err           // rollback on partial listener failure
        ls.port = listener.bound_port     // write back ephemeral port
        listeners.append(listener)
    start_event_loop(event_loop)
    return AGDPIR_OK (13)

function dns_proxy_reapply(new_settings, flags):
    if flags == 0: return AGDPIR_OK (13)
    if flags & AGDPRO_FILTERS:
        new_filter = dns_filter_init(new_settings.filter_params)
        if new_filter.err: return new_filter.err   // old filter stays live!
        swap_filter_engine(new_filter)
    if flags & AGDPRO_SETTINGS:
        restart_forwarder(new_settings)
    return AGDPIR_OK (13)

function fakedns_start(requested_port):
    if loop != null: return AGCFDNS_ALREADY_RUNNING (1)
    ipv4_sock = create_udp_socket("127.0.0.1", requested_port)
    if ipv4_sock == null: return AGCFDNS_SOCKET_INIT (4)
    set_nonblocking(ipv4_sock, true)
    bound_port = getsockname_port(ipv4_sock)
    ipv6_sock = create_udp_socket("::1", bound_port)
    if ipv6_sock != null: set_nonblocking(ipv6_sock, true) // best-effort IPv6
    start_loop_thread()
    return AGCFDNS_SUCCESS (0)
```

#### 3.2 Thread Safety, Locking & Lifetime
- `dns_event_loop_submit` locks mutex `loop + 0x60`; submitting to a stopped event loop logs `"Attempted to submit on already stopped event loop"` and aborts.
- `AGNFHandlerSetWarpDnsWorkaround` guards `warp_dns_workaround_flag` (`0x1809740ca`) with mutex `0x180950010` (recursion cap `0x7FFFFFFF`).
- `AGProxyUtils_setFakeDnsForOutboundProxy` guards global resolver callback (`0x180976240`) with mutex `0x180950490` and atomic ref-counting.
- `ag_dns_changed_notify` locks `0x180950220` before invoking the registered listener.
- `TcpDnsConnection` uses `weak_ptr`-style atomic ref-count CAS inside `tcp_conn_idle_timeout_cb` to prevent use-after-free when idle timer races with close.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| One listener fails to bind during `dns_proxy_init` | Full rollback: destroys previously created listeners, forwarder, and filter | Orphaned sockets / port leak |
| `reapply_settings` with bad filter rules (`AGDPRO_FILTERS`) | Builds new filter off-line first; leaves old engine running on failure | DNS outage on malformed filter update |
| `port = 0` (ephemeral listener) | Reads bound port via `getsockname` and writes back to `listener+0x20` | Caller doesn't know which port to redirect WFP to |
| Pre-bound socket fd passed (`fd != -1`) | Uses `uv_tcp_open` / `uv_udp_open` instead of `bind`, resets fd to `-1` | Double-bind / fd ownership leak |
| IPv6 loopback unavailable in `AGFakeDns` | Logs failure, continues running IPv4-only (`127.0.0.1`) | FakeDNS fails to start on IPv4-only systems |
| DoH GET response with `=` base64 padding | Strips all trailing `'='` bytes before writing `dns=` query param | Invalid RFC 8484 base64url encoding |
| DoH message missing HTTP stream ID | Logs `"Bypassing message without stream id"` and passes through | Crash on unpaired DNS frame |
| Non-persistent TCP DNS connection | Closes connection after sending reply (`closing non-persistent connection`) | Exhausts file descriptors under high query rate |
| Idle persistent TCP DNS connection | `idle_timeout_cb` disconnects after `IdleTimeoutMs` | Stale socket leak |
| `DNS` proxy address is not loopback | `AGDohProcessingUnit` logs `"DNS proxy address is not loopback"` & bypasses | Accidental forwarding loop / security exposure |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `dns_listener`: async `tokio` UDP + TCP listener manager supporting ephemeral ports (`0`), optional pre-bound fd adoption, `SO_REUSEADDR`, TCP backlog `128`, persistent vs one-shot mode, and `idle_timeout_ms`.
  2. `dns_proxy_runtime`: owns event loop, atomic filter engine swap (`ArcSwap`), listener rollback on partial init failure, and sync/async `handle_message` API matching `ag_dnsproxy_*`.
  3. `doh_interceptor`: HTTP/1.1/2/3 DoH filter supporting POST (`application/dns-message`) and GET (unpadded base64url `dns=`), TXID preservation, and in-stream `ECHConfigList` extraction into the TLS ECH cache.
  4. `fake_dns`: loopback UDP server (`127.0.0.1` required, `[::1]` best-effort) resolving parallel `A` + `AAAA` queries via DNS proxy for outbound proxies lacking remote hostname resolution.
- **Intentional Redesigns:** Use `ArcSwap` lock-free snapshot replacement for filter reloads; require explicit opt-in for `Tcp4ForEch` override listener with clear UI indicator.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `dns_listener_create_and_listen` with `proxy = nullptr` | Returns `AGDPIR_EMPTY_PROXY (3)` |
| 2 | `dns_listener_create_and_listen` with `protocol = 99` | Returns `AGDPIR_PROTOCOL_ERROR (4)` |
| 3 | `dns_proxy_init` with `listener.port = 0` | Ephemeral port bound and written back to `listener+0x20` |
| 4 | `dns_proxy_init` with listener #2 bind failure | Listener #1, forwarder, and filter engine all torn down cleanly |
| 5 | `reapply_settings(AGDPRO_FILTERS)` with corrupt filter | Returns error; previous filter engine remains active |
| 6 | `AGCApiFakeDnsCreate(0)` called twice | Second call returns `AGCFDNS_ALREADY_RUNNING (1)` |
| 7 | `AGCApiFakeDnsCreate(0)` on IPv4-only host | Returns `AGCFDNS_SUCCESS (0)`; IPv6 error logged non-fatally |
| 8 | DoH response with `QR=1` and valid `HTTPS` ECH RR | Extracts & caches `ECHConfigList` with TTL |
| 9 | DoH GET request with base64url payload ending in `==` | Trailing `=` stripped before rewriting `dns=` param |
| 10 | Non-persistent TCP DNS client completes 1 query | Server sends response then closes TCP socket |

**Checklist:**
- [ ] All `14` `ag_dnsproxy_init_result` codes (`0..13`) matched.
- [ ] Atomic filter swap on `AGDPRO_FILTERS` implemented without dropping live traffic.
- [ ] Best-effort IPv6 loopback handling in `AGFakeDns`.
- [ ] RFC 8484 unpadded base64url GET & POST `application/dns-message` DoH support.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `dns.proxy_version` | string | `"2.10.1"` | read-only | `ag_dnsproxy_version()` |
| `dns.secure_filtering_enabled` | `bool` | `false` | `true` / `false` | Controls `AGDohProcessingUnit` |
| `dns.secure_filtering_method` | enum | `FilterTransparently (1)` | `0..2` | `Unknown`, `FilterTransparently`, `RedirectToChosenDnsServer` |
| `dns.listener_protocol` | enum | `AGLP_UDP (0)` | `0` (UDP), `1` (TCP) | Per-listener protocol |
| `dns.listener_idle_timeout_ms` | `uint32` | — | `>= 0` | TCP idle disconnect |
| `dns.fake_dns_enabled` | `bool` | `false` | `true` / `false` | Loopback FakeDNS for outbound proxies |
| `dns.init_error` | enum | `AGDPIR_OK (13)` | `0..13` | Displayed when DNS proxy fails to start |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — `AGTcpDnsFilteringUnit.cpp` & `AGUdpDnsFilteringUnit.cpp` inner packet loops:** Source paths and `AGUdpProcessingUnit` logger confirmed (`0x1805db380..0x1805db4a8`); exact plain-DNS frame parsing/length-prefix loops were not decompiled in this batch.
- **`UNVERIFIED` — Default numeric values returned by `ag_dnsproxy_settings_get_default`:** Function entry verified (`0x180037480`), but inner struct initializer (`0x18003b280` / `0x180033fa0`) was not dumped (runtime defaults vary by OS/service config).
- **`UNVERIFIED` — Exact `ECH` RR extraction parser (`0x18010e070`):** Caller contract `(raw_dns) -> (name, ech_config_list, ttl)` verified in `doh_unit_handle_message`; SVCB/HTTPS wire parsing is covered in Micro-Phase `5.3`.
- **Cross-Phase References:** Upstream protocols, bootstrapping & fallback → **`5.2`**; cache, DNS64, SVCB/ECH stripping → **`5.3`**; adblock/hosts blocking modes & WFP DNS leak firewall → **`5.4`**.

---

## Micro-Phase `5.2` — Upstream Protocols (Plain, DoH, DoT, DoQ, DNSCrypt, `sdns://`), Bootstrapping & Fallback
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardDns.dll` — SHA-256: `9B45888B898374BE17D133431A218D0097558DF819E027B601E09DD830CDA590`
  - `Adguard.Dns.dll` — *(managed wrapper)*
  - `Adguard.Commons.dll` — *(shared enums: `DnsFallbackMode`)*

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `ag_dns_stamp_from_str` | `ag_dns_stamp_from_str` | `AdguardDns.dll` | C API @ `0x180035f90`: parses `sdns://` stamp or URL into `0x48`-byte `ag_dns_stamp` | Decompile |
| `ag_dns_stamp_to_str` | `ag_dns_stamp_to_str` | `AdguardDns.dll` | C API @ `0x180036520`: encodes `ag_dns_stamp` to `sdns://` (falls back to `pretty_url` if `Properties == null`) | Decompile |
| `ag_dns_stamp_pretty_url` | `ag_dns_stamp_pretty_url` | `AdguardDns.dll` | C API @ `0x180036410`: formats stamp as canonical URL (`prettier=false`) | Decompile |
| `ag_dns_stamp_prettier_url` | `ag_dns_stamp_prettier_url` | `AdguardDns.dll` | C API @ `0x180036300`: formats stamp as compact display URL (`prettier=true`) | Decompile |
| `ag_test_upstream` | `ag_test_upstream` | `AdguardDns.dll` | C API @ `0x1800375a0`: tests reachability of `UpstreamOptions` with timeout, IPv6 flag, cert verifier, offline flag | Decompile |
| `FUN_1800f1800` | `server_stamp_from_string` | `AdguardDns.dll` | Tries binary `sdns://` decoder first; falls back to URL parser (`https:`, `h3:`, `tls:`, `quic:`, `tcp:`, `udp:`) | Decompile + PE bytes |
| `FUN_1800f48a0` | `server_stamp_to_string` | `AdguardDns.dll` | Dispatches binary stamp encoding for `PLAIN (0)`, `DNSCRYPT (1)`, `DOH (2)`, `TLS (3)`, `DOQ (4)` | Decompile |
| `FUN_1800f1450` | `server_stamp_from_sdns` | `AdguardDns.dll` | Decodes base64url `sdns://` binary DNS stamp payload (internals `UNVERIFIED`) | Decompile (caller) |
| `FUN_1800f32c0` | `server_stamp_pretty_url_impl` | `AdguardDns.dll` | Shared URL formatter (`prettier=0\|1`) | Decompile (caller) |
| `FUN_1800f43c0` / `FUN_1800f3ee0` / `FUN_1800f4010` / `FUN_1800f4290` / `FUN_1800f4160` | `encode_stamp_plain` / `encode_stamp_dnscrypt` / `encode_stamp_doh` / `encode_stamp_tls` / `encode_stamp_doq` | `AdguardDns.dll` | Per-protocol binary `sdns://` stamp encoders | Decompile (caller) |
| `FUN_1800ef6f0` | `dnscrypt_create_cipher` | `AdguardDns.dll` | Instantiates `X_SALSA_20_POLY_1305 (1)` or `X_CHACHA_20_POLY_1305 (2)` cipher via `libsodium` | Decompile + PE table |
| `FUN_180045280` | `proxy_bootstrapper_ctor` | `AdguardDns.dll` | Constructs `"Proxy bootstrapper"` using `DirectOProxy` (`0x10` B) or `HttpOProxy`/`SocksOProxy` (`0x48` B) | Decompile |
| `FUN_180046d20` | `bootstrapper_resolve_coro` | `AdguardDns.dll` | C++20 coroutine resolving hostname to first IP; logs `"Bootstrap failure"` or `"Bootstrapped to empty list"` | Decompile |
| `FUN_1800497f0` | `apply_fallback_filter` | `AdguardDns.dll` | Matches `(domain, qtype)` against compiled fallback domain filter (`+0x38`) and logs matching rule | Decompile |
| `FUN_18008b070` | `test_upstream_internal` | `AdguardDns.dll` | Coroutine performing test query against candidate upstream (body `UNVERIFIED`) | Decompile (caller) |
| `FUN_180054a00` | `finalize_dnssec_log_logic` | `AdguardDns.dll` | Logs `"Server uses DNSSEC: YES/NO"` and scrubs DNSSEC records when requested | Decompile |
| `FUN_18004e850` | `create_negative_soa_record` | `AdguardDns.dll` | Synthesizes SOA (`fake-for-negative-caching.adguard.com.`, `hostmaster.`, refresh `1800s`, expire `604800s`, minTTL `86400s`) | Decompile + PE bytes |
| `FUN_180054b60` | `finalize_processed_event` | `AdguardDns.dll` | Populates `DnsRequestProcessedEvent` (domain, qtype, status, answers, elapsed ms, error) | Decompile |

> **Verified `.rdata` Transport & Outbound Proxy RTTI Anchors (`AdguardDns.dll`):**
> - **Upstreams (`5`):** `PlainUpstream` (`0x18033b130`), `DohUpstream` (`0x180336e50`, uses `llhttp_*` + HTTP/2 + `h3://` HTTP/3), `DotUpstream` (`0x18033acb0`), `DoqUpstream` (`0x180339600`, uses `ngtcp2`), `DnscryptUpstream` (`0x180336420`, uses `libsodium`).
> - **Outbound Proxies (`3`):** `DirectOProxy` (`0x1803e9398`), `HttpOProxy` (`0x1803e9660`), `SocksOProxy` (`0x1803e9f38`, SOCKS4/5 + UDP association `on_udp_association_established`).

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `ag_stamp_proto_type` (`0..4`) & URL Scheme Mapping (`server_stamp_from_string`)

| Enum Value | Name | Accepted URL Scheme(s) | Key Stamp Fields Populated |
|---:|---|---|---|
| `0` | `PLAIN` | `udp:`, `tcp:`, *(no scheme)* | `ServerAddress` (+ optional `:port`) |
| `1` | `DNSCRYPT` | `sdns://` *(only)* | `ServerAddress`, `ProviderName`, `server_public_key` |
| `2` | `DOH` | `https:`, `h3:` | `ServerAddress`, `ProviderName` (host), `DoHPath` (path), `hashes` |
| `3` | `TLS` | `tls:` | `ServerAddress`, `ProviderName` (host), `hashes` |
| `4` | `DOQ` | `quic:` | `ServerAddress`, `ProviderName` (host), `hashes` |

#### 2.2 `ag_server_informal_properties` (`Int32` flags) & DNSCrypt `CryptoConstruction` (`0..2`)

| Enum | Value | Name | Meaning |
|---|---:|---|---|
| `ag_server_informal_properties` | `1` | `AGSIP_DNSSEC` | Server validates DNSSEC |
| `ag_server_informal_properties` | `2` | `AGSIP_NO_LOG` | Server claims no-logging policy |
| `ag_server_informal_properties` | `4` | `AGSIP_NO_FILTER` | Server performs no ad/content filtering |
| `CryptoConstruction` (`0x18033c878`) | `0` | `UNDEFINED` | Invalid / unsupported |
| `CryptoConstruction` (`0x18033c878`) | `1` | `X_SALSA_20_POLY_1305` | Legacy DNSCrypt v1 cipher (`libsodium`) |
| `CryptoConstruction` (`0x18033c878`) | `2` | `X_CHACHA_20_POLY_1305` | Modern DNSCrypt v2 cipher (`libsodium`) |

#### 2.3 `DnsFallbackMode` (`Adguard.Commons`) & `ag_outbound_proxy_protocol` (`Adguard.Dns.dll`)

| Enum | Value | Name |
|---|---:|---|
| `DnsFallbackMode` | `0` / `1` / `2` | `None (0)`, `System (1)`, `Custom (2)` |
| `ag_outbound_proxy_protocol` | `0..4` | `AGOPP_HTTP_CONNECT (0)`, `AGOPP_HTTPS_CONNECT (1)`, `AGOPP_SOCKS4 (2)`, `AGOPP_SOCKS5 (3)`, `AGOPP_SOCKS5_UDP (4)` |

#### 2.4 Core Structs (`Adguard.Dns.dll`)

| Struct | Fields |
|---|---|
| `ag_dns_stamp` (`0x48` B native) | `ProtoType (ag_stamp_proto_type)`, `ServerAddress (IntPtr)`, `ProviderName (IntPtr)`, `DoHPath (IntPtr)`, `server_public_key (ag_buffer)`, `hashes (ag_buffer)`, `Properties (uint32*)` |
| `ag_upstream_options` | `Address (IntPtr)`, `bootstrap (ag_buffer)`, `resolved_ip_address (ag_buffer)`, `Id (Int32)`, `OutboundInterfaceIndex (UInt32)`, `fingerprints (ag_buffer)` |
| `ag_outbound_proxy_settings` | `Protocol (ag_outbound_proxy_protocol)`, `Address (IntPtr)`, `Port (UInt16)`, `bootstrap (ag_buffer)`, `auth_info (ag_outbound_proxy_auth_info*)`, `TrustAnyCertificate (Boolean)` |
| `ag_outbound_proxy_auth_info` | `Username (IntPtr)`, `Password (IntPtr)` |

#### 2.5 Fallback Domain Pattern Alphabet (`0x180330650`)
Allowed characters in `make_fallback_filter_params`: `a-z`, `A-Z`, `0-9`, `_`, `-`, `.`, `*`. Trailing wildcard at end of pattern is rejected (`"Wildcard at the end of pattern '{}'"`).

#### 2.6 Synthetic Negative-Cache SOA Record (`create_negative_soa_record`)
- **MNAME:** `fake-for-negative-caching.adguard.com.`
- **RNAME:** `hostmaster.<qname>` (or `hostmaster.` fallback)
- **Serial:** `unix_now + 100500` (`0x18894`)
- **Refresh:** `1800 s` (`0x708`) | **Retry:** caller `param_3` | **Expire:** `604800 s` (`0x93a80`, 7 days) | **Minimum TTL:** `86400 s` (`0x15180`, 1 day).

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    IN["Upstream Address String"] --> ST{"Starts with sdns://?"}
    ST -- Yes --> SDNS["Decode binary stamp -> PLAIN(0)/DNSCRYPT(1)/DOH(2)/TLS(3)/DOQ(4)"]
    ST -- No --> URL["Parse URL scheme: https:/h3:->DOH, tls:->TLS, quic:->DOQ, tcp:/udp:->PLAIN"]
    SDNS --> FACT["Create Upstream Transport"]
    URL --> FACT

    FACT --> TRANS{"Transport Type"}
    TRANS -- "PLAIN" --> U1["PlainUpstream (UDP/TCP)"]
    TRANS -- "DOH" --> U2["DohUpstream (llhttp + H2 + H3)"]
    TRANS -- "TLS" --> U3["DotUpstream (TLS)"]
    TRANS -- "DOQ" --> U4["DoqUpstream (ngtcp2 QUIC)"]
    TRANS -- "DNSCRYPT" --> U5["DnscryptUpstream (XSalsa20 / XChaCha20-Poly1305)"]

    U2 --> BOOT{"Hostname needs resolution?"}
    U3 --> BOOT
    U4 --> BOOT
    BOOT -- Yes --> BS["Bootstrapper (DirectOProxy / HttpOProxy / SocksOProxy)"]
    BOOT -- No --> EXC
    BS --> EXC["DnsForwarder Exchange (parallel or sequential)"]

    Q["Incoming DNS Query"] --> FBF{"apply_fallback_filter match?"}
    FBF -- Yes --> FB["Route to Fallback Upstreams"]
    FBF -- No --> EXC
    EXC -- "Success" --> OUT["DNSSEC check/scrub + Cache + Reply"]
    EXC -- "All Failed" --> FE{"EnableFallbackOnUpstreamsFailure?"}
    FE -- Yes --> FB
    FE -- No --> SF{"EnableServfailOnUpstreamsFailure?"}
    SF -- Yes --> SERVFAIL["Synthesize SERVFAIL"]
    SF -- No --> DROP["Return Error / No Reply"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function parse_upstream_stamp(input):
    res = try_decode_sdns(input)
    if res.ok: return res.stamp
    if res.err != NOT_A_STAMP: return ERROR(res.err)
    url = parse_url(input)
    if not url.ok: return ERROR("Invalid URL")
    addr = url.host if url.port == "" else url.host + ":" + url.port
    switch url.scheme:
        "https:", "h3:": return Stamp { DOH, addr, ProviderName: url.host, DoHPath: url.path }
        "tls:":          return Stamp { TLS, addr, ProviderName: url.host }
        "quic:":         return Stamp { DOQ, addr, ProviderName: url.host }
        "tcp:", "udp:", "": return Stamp { PLAIN, addr }
        default:         return ERROR("Unsupported URL format")

function dnscrypt_create_cipher(construction):
    match construction:
        1: return XSalsa20Poly1305()
        2: return XChaCha20Poly1305()
        _: return ERROR("Unsupported crypto construction")

function stamp_to_string(stamp):
    if stamp.properties == null:
        return format_pretty_url(stamp, prettier=true)
    return encode_binary_sdns(stamp.proto, stamp)
```

#### 3.2 Thread Safety, Locking & Lifetime
- All 5 upstream transports execute asynchronously as C++20 coroutines (`ag::coro::Task`) on the shared `libuv` `EventLoop` owned by `DnsProxy` — no blocking socket I/O on the loop thread.
- `Bootstrapper` holds weak/shared references to resolver tasks and completes via continuation callback (`try_get_ready_result`), logging `"Bootstrap failure"` or `"Bootstrapped to empty list"` cleanly without crashing.
- `dnscrypt_create_cipher` uses thread-safe MSVC static initialization for cipher vtable singletons after `SodiumInitializer` initializes `libsodium`.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| `sdns://` stamp missing `Properties` flag | `ag_dns_stamp_to_str` falls back to `ag_dns_stamp_pretty_url(prettier=true)` | Emits invalid stamp or crashes reading null pointer |
| Bootstrapper resolves to empty IP list | Logs `"Bootstrapped to empty list"` and fails connection gracefully | Dereferences empty vector / crashes |
| Fallback domain pattern has invalid char or trailing `*` | Rejected by `make_fallback_filter_params` (alphabet `a-zA-Z0-9_-.*`) | Malformed rule silently disables fallback matching |
| `libsodium` initialization failure | `SodiumInitializer` logs `"Failed to initialize libsodium"` | DNSCrypt crashes during key exchange |
| Unknown DNSCrypt `CryptoConstruction` (`!= 1, 2`) | Returns typed error with construction name from `0x18033c878` | Undefined cipher dispatch |
| Upstream cert verification failure | Delegated to `application_verifier` (or `default_verifier`); `TrustAnyCertificate` bypasses only when configured on outbound proxy | Broken DoH/DoT/DoQ against custom CAs |
| `ag_test_upstream` called with invalid URL | Returns localized error string; caller must free with `ag_str_free` | Native heap leak |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `dns_stamp`: RFC/DNSCrypt-spec `sdns://` base64url encoder/decoder + URL scheme parser supporting `udp://`, `tcp://`, `tls://`, `quic://`, `https://`, `h3://`, and `ag_server_informal_properties`.
  2. `bootstrapper`: resolves upstream hostnames using configured bootstrap IPs (never routing through itself — cycle guard!) and optional outbound proxy (`Direct`, `HTTP/HTTPS CONNECT`, `SOCKS4`, `SOCKS5(+UDP)`).
  3. `upstream_transports`: common async `Upstream::exchange(pkt)` trait implemented for `Plain`, `DoH` (H2/H3), `DoT`, `DoQ`, and `DNSCrypt` (`XSalsa20-Poly1305`, `XChaCha20-Poly1305`).
  4. `fallback_router`: wildcard-validated fallback domain matcher (`a-zA-Z0-9_-.*`, no trailing `*`) + failure fallback + optional `SERVFAIL` synthesis + parallel upstream racing mode.
  5. `upstream_tester`: implements `ag_test_upstream` probe sending a lightweight query with configurable timeout, IPv6 flag, and cert verifier.
- **Intentional Redesigns:** Prefer `XChaCha20-Poly1305` for DNSCrypt where available; expose clear diagnostics distinguishing bootstrap failure vs TLS failure vs query timeout.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `server_stamp_from_string("https://dns.adguard.com/dns-query")` | `DOH (2)`, `ProviderName="dns.adguard.com"`, `DoHPath="/dns-query"` |
| 2 | `server_stamp_from_string("h3://dns.adguard.com/dns-query")` | `DOH (2)` (HTTP/3 preferred) |
| 3 | `server_stamp_from_string("tls://dns.adguard.com")` | `TLS (3)`, `ProviderName="dns.adguard.com"` |
| 4 | `server_stamp_from_string("quic://dns.adguard.com")` | `DOQ (4)`, `ProviderName="dns.adguard.com"` |
| 5 | `server_stamp_from_string("udp://94.140.14.14:53")` | `PLAIN (0)`, `ServerAddress="94.140.14.14:53"` |
| 6 | `server_stamp_from_string("ftp://example.com")` | Rejected (`Unsupported URL format`) |
| 7 | `ag_dns_stamp_to_str` with `Properties == null` | Falls back to `pretty_url` (`prettier=true`) |
| 8 | `dnscrypt_create_cipher(1)` / `(2)` / `(99)` | `X_SALSA_20_POLY_1305` / `X_CHACHA_20_POLY_1305` / Error |
| 9 | Fallback domain pattern `"example.*"` | Rejected (`Wildcard at the end of pattern`) |
| 10 | Fallback domain pattern `"*.local"` | Accepted (valid alphabet, non-trailing wildcard) |

**Checklist:**
- [ ] All `5` upstream transports (`Plain`, `DoH`, `DoT`, `DoQ`, `DNSCrypt`) supported behind unified async interface.
- [ ] All `6` URL schemes (`udp:`, `tcp:`, `tls:`, `quic:`, `https:`, `h3:`) + `sdns://` decoded.
- [ ] Fallback domain pattern validation matches `a-zA-Z0-9_-.*` with no trailing `*`.
- [ ] `ag_test_upstream` reports exact failure reason and cleans up resources.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `dns.upstreams` | array | `[]` | `UpstreamOptions[]` | `Address`, `Bootstrap[]`, `ResolvedIpAddress`, `OutboundInterfaceIndex`, `Fingerprints[]` |
| `dns.fallbacks` | array | `[]` | `UpstreamOptions[]` | Used when fallback filter matches or upstreams fail |
| `dns.fallback_mode` | enum | `System (1)` | `DnsFallbackMode (0..2)` | `None`, `System`, `Custom` |
| `dns.fallback_domains` | array | `[]` | wildcard patterns | Alphabet `a-zA-Z0-9_-.*`, no trailing `*` |
| `dns.enable_parallel_queries` | `bool` | `false` | `true` / `false` | Race all configured upstreams |
| `dns.enable_fallback_on_failure` | `bool` | `true` | `true` / `false` | Try fallback upstreams if primary fails |
| `dns.enable_servfail_on_failure` | `bool` | `false` | `true` / `false` | Emit `SERVFAIL` if all upstreams fail |
| `dns.enable_http3` | `bool` | `false` | `true` / `false` | Enables `h3://` / DoH over HTTP/3 |
| `dns.enable_pqc` | `bool` | `false` | `true` / `false` | Post-quantum TLS key shares |
| `dns.upstream_timeout_ms` | `uint32` | — | `>= 100` | Per-query upstream timeout |
| `dns.outbound_proxy` | object | `null` | `OutboundProxySettings` | `HTTP/HTTPS CONNECT`, `SOCKS4`, `SOCKS5(+UDP)` |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — `DnsForwarder::do_upstreams_exchange` parallel racing tie-breaker & retry backoff:** Function signature confirmed in `.rdata` (`0x180331900`), and `EnableParallelUpstreamQueries` / `EnableFallbackOnUpstreamsFailure` / `EnableServfailOnUpstreamsFailure` flags verified in `ag_dnsproxy_settings`, but the full coroutine body (`size > 9000`) was not decompiled in this batch.
- **Verified — `sdns://` Stamp Parser Dispatch (`server_stamp_from_sdns` @ `0x1800f1450`):** Checks `"sdns://"` prefix (`len >= 7`), strips optional `'@'` prefix segment, base64url-decodes (`0x18024e0f0`), and dispatches exact proto byte `0` (Plain), `1` (DNSCrypt), `2` (DoH), `3` (DoT), `4` (DoQ); unknown proto returns error `4`.
- **Verified — `DoQ` & `DoH/H3` ALPN Strings (`AdguardDns.dll` `.rdata`):** `DoQ` ALPN string @ `0x337898` is **`"doq"`** (`len = 3`); DoH/H3 wire ALPN token @ `0x336ac8` is **`\x02h3`**.
- **`UNVERIFIED` — `DoH` HTTP/3 Connection Pool & Retry Thresholds:** `DoqUpstream` uses `ngtcp2` (`0x180339fa0`) and `DohUpstream` uses `llhttp` + H2/H3, but exact pool size / retry count constants were not dumped.
- **Cross-Phase References:** `ResponseCache`, `OptimisticCache`, DNS64 (`ipv4only.arpa.`), and SVCB/HTTPS ECH/H3 stripping → **`5.3`**.

---

## Micro-Phase `5.3` — ResponseCache, Optimistic Cache, DNS64, SVCB/HTTPS ECH & H3 ALPN Stripping
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardDns.dll` — SHA-256: `9B45888B898374BE17D133431A218D0097558DF819E027B601E09DD830CDA590`
  - `Adguard.Dns.dll` — *(managed wrapper: `ag_dns64_settings`, `Dns64Settings`, `ag_proxy_settings_overrides`, `ag_dnsproxy_settings`)*

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_180055690` | `response_cache_make_key` | `AdguardDns.dll` | Builds cache key `"{}\|{}\|{}{}\|<lowercase_qname>"` from question RR + `CD`/`DO` flags | Decompile + `.rdata` |
| `FUN_1800623d0` | `response_cache_put` | `AdguardDns.dll` | Validates eligibility (TC/QDCOUNT/RCODE/extensions/A-AAAA match/`min_ttl`), strips metadata, stores entry with expiry | Decompile |
| `FUN_1800550e0` | `response_cache_get` | `AdguardDns.dll` | Looks up key, computes remaining TTL; on expiry moves LRU node to front and returns `ttl=1`, `expired=true` | Decompile + `.rdata` |
| `FUN_180054330` | `response_cache_remove` | `AdguardDns.dll` | Computes key via `response_cache_make_key` and erases entry from cache vtable slot `+0x18` | Decompile |
| `FUN_18005e200` | `dns_msg_has_unsupported_ext` | `AdguardDns.dll` | Returns `true` if request has Authority, Additional, or extra unsupported header/EDNS fields | Decompile |
| `FUN_1800614f0` | `steady_clock_now_ns` | `AdguardDns.dll` | Monotonic nanosecond clock (QPF/QPC fast paths for `10 MHz` & `24 MHz`, generic fallback) | Decompile |
| `FUN_1800615e0` | `optimistic_cache_bg_resolve` | `AdguardDns.dll` | Async coroutine refreshing expired cache entry upstream; calls `cache_put` on success, `cache_remove` on failure, notifies in-flight tracker | Decompile + `.rdata` |
| `FUN_180062fa0` | `dns_scrub_dnssec_rrs` | `AdguardDns.dll` | Strips `5` DNSSEC RR types (`43, 48, 47, 50, 46`) from Answer (`1`) & Authority (`2`), keeping Answer RR matching `qtype` | Decompile + `.rdata` |
| `FUN_18006be50` | `dns64_discover_prefixes` | `AdguardDns.dll` | Coroutine querying `ipv4only.arpa.` (`AAAA=28`) and extracting unique Pref64 prefixes against well-known IPv4s | Decompile + `.rdata` |
| `FUN_18006c470` | `dns64_extract_prefix_from_aaaa` | `AdguardDns.dll` | Matches 16-byte AAAA against RFC 7050 table (`192.0.0.170`, `192.0.0.171`) and returns matching prefix bytes | Decompile + `.rdata` |
| `FUN_18006caa0` | `dns64_is_valid_pref64_len` | `AdguardDns.dll` | Validates Pref64 length: `4 <= len <= 8` or `(len == 12 && prefix[8] == 0)` | Decompile |
| `FUN_18006d280` | `dns64_synthesize_ipv6` | `AdguardDns.dll` | `ag::dns::dns64::synthesize_ipv4_embedded_ipv6_address`: embeds 4-byte IPv4 into 16-byte IPv6 skipping byte index `8` | Decompile + `.rdata` |
| `FUN_18006bc60` | `dns64_make_synth_error` | `AdguardDns.dll` | Allocates `0x68`-byte `Result` error wrapper holding `Ipv6SynthError` (`0=InvalidPref64`, `1=InvalidIpv4`) | Decompile |
| `FUN_1800639e0` | `try_dns64_aaaa_synthesis` | `AdguardDns.dll` | Issues internal `A (1)` query preserving `CD`/`AD` bits; synthesizes `AAAA (28)` for every `(A RR × Pref64)` pair | Decompile + `.rdata` |
| `FUN_1800649a0` | `spawn_dns64_aaaa_synthesis` | `AdguardDns.dll` | Allocates `0x270`-byte coroutine frame (`0x10002`) running `try_dns64_aaaa_synthesis` | Decompile |
| `FUN_18008a960` | `dns64_make_ipv4only_a_query` | `AdguardDns.dll` | Builds `ipv4only.arpa.` `A (1)` query with incrementing 16-bit TXID (`0x1804aa0b8`) | Decompile |
| `FUN_18005c8b0` | `forwarder_handle_response` | `AdguardDns.dll` | Coroutine driving CNAME/IP/HTTPS filtering, DNS64 fallback synthesis, and SVCB/HTTPS ECH & `h3` ALPN stripping | Decompile + `.rdata` |
| `FUN_1800621d0` | `for_each_svcb_https_param` | `AdguardDns.dll` | Iterates Answer `TYPE64 (SVCB)` / `TYPE65 (HTTPS)` RRs with `rdf_count == 3` & `rdf[2].type == 0x28`, parses `SvcParams` TLVs | Decompile |
| `FUN_180053cd0` | `remove_ech_on_param` | `AdguardDns.dll` | `RemoveEchAction::on_param` (vtable `0x180330558+0x08`): deletes TLV when `key == 5` (`ECH`) via `memmove` + resize | Decompile + `.rdata` |
| `FUN_180053d30` | `remove_h3_alpn_on_param` | `AdguardDns.dll` | `RemoveH3AlpnAction::on_param` (vtable `0x180330578+0x08`): strips length-prefixed `"h3"` (`0x3368`) from `key == 1` (`ALPN`) | Decompile + `.rdata` |
| `DAT_180737400` | `cache_clock_offset_ns` | `AdguardDns.dll` | Global nanosecond bias added on `cache_put` expiry and subtracted on `cache_get` remaining-TTL calculation | Decompile |
| `DAT_1804aa0b8` | `dns64_query_txid_counter` | `AdguardDns.dll` | Monotonic counter masked `& 0xffff` for `ipv4only.arpa.` discovery queries | Decompile |
| `llhttp_get_errno` *(Ghidra misidentification)* | `ldns_rr_get_type` | `AdguardDns.dll` | Identical thunk signature tricked Ghidra FLIRT/name matcher; returns DNS RR type (`1=A`, `5=CNAME`, `28=AAAA`, `64=SVCB`, `65=HTTPS`) | Decompile (call sites) |

> **Verified `.rdata` Constants (`AdguardDns.dll`):**
> - Cache key format (`0x180330458`): `"{}|{}|{}{}|"` followed by lowercase dot-separated `qname`; boolean digits `"1"` (`0x18033044c`) and `"0"` (`0x180330450`).
> - DNSSEC scrub table (`0x180330468..0x18033047c`): `uint32[5] = { 43, 48, 47, 50, 46 }` (`DS`, `DNSKEY`, `NSEC`, `NSEC3`, `RRSIG`).
> - RFC 7050 `ipv4only.arpa.` (`0x180332c90`) well-known IPv4 addresses: `192.0.0.170` (`0x180332b98`) and `192.0.0.171` (`0x180332b9c`).
> - DNS64 error strings: `"Invalid Pref64::/n"` (`0x180332ca0`), `"Invalid IPv4 addr"` (`0x180332cb8`), processed-event reason `"DNS64 synthesized response"` (`0x180331320`).
> - SVCB/HTTPS log strings: `"{}: [{}] Removed ECH parameters from SVCB/HTTPS RR"` (`0x1803312a8`), `"{}: [{}] Removed h3 from ALPN parameter in SVCB/HTTPS RR"` (`0x1803312e0`).

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 `ResponseCache` Key Format & Entry Layout

```text
Cache Key Wire String: "<qtype>|<qclass>|<CD><DO>|<lowercase_qname>"
  qtype            : decimal uint16 (e.g., "1" for A, "28" for AAAA, "65" for HTTPS)
  qclass           : decimal uint16 (e.g., "1" for IN)
  CD               : '1' if Checking Disabled bit set, else '0'
  DO               : '1' if DNSSEC OK (EDNS0) bit set, else '0'
  lowercase_qname  : ASCII-lowercased dot-separated labels ("." if wire length == 1)
```

| Offset (Native) | Size | Type | Field | Meaning / Constraints |
|---|---:|---|---|---|
| `node + 0x30` | `8` B | `ldns_pkt*` | `cached_pkt` | Cloned DNS reply with question metadata, Authority, Additional, and query ID zeroed |
| `node + 0x38` | `8` B | `int64` | `expiry_ns` | `now_ns + (min_ttl_sec * 1_000_000_000) + cache_clock_offset_ns` |
| `node + 0x40` | `8` B | `uint64` | `upstream_id` | Stored upstream identifier returned alongside cache hit |
| `cache + 0x28` | `8` B | `vtable*` | `lru_map` | Backing cache map (`+0x08` put, `+0x10` get, `+0x18` erase) |
| `cache + 0x30` | `8` B | `uint64` | `max_size` | `0` disables caching completely (both `put` and `get` fast-return) |
| `cache + 0x38` | `0x4c` B | `mutex` | `lru_mutex` | Guards LRU doubly-linked list splice to front (`cache + 0x88`) |

#### 2.2 DNSSEC Scrubbed RR Types (`0x180330468..0x18033047c`)

| Index | RR Type Code | Name | Scrubbed Sections | Exception |
|---:|---:|---|---|---|
| `0` | `43` | `DS` | Answer (`1`), Authority (`2`) | Kept in Answer if `rr.type == qtype` |
| `1` | `48` | `DNSKEY` | Answer (`1`), Authority (`2`) | Kept in Answer if `rr.type == qtype` |
| `2` | `47` | `NSEC` | Answer (`1`), Authority (`2`) | Kept in Answer if `rr.type == qtype` |
| `3` | `50` | `NSEC3` | Answer (`1`), Authority (`2`) | Kept in Answer if `rr.type == qtype` |
| `4` | `46` | `RRSIG` | Answer (`1`), Authority (`2`) | Kept in Answer if `rr.type == qtype` |

#### 2.3 DNS64 Structs, `Ipv6SynthError` & RFC 6052 Rules

| Struct / Enum | Field / Value | Type | Meaning / Constraints |
|---|---|---|---|
| `ag_dns64_settings` | `upstreams` | `ag_buffer` | Dedicated DNS64 discovery upstream list (`Dns64Settings.Upstreams`) |
| `ag_dns64_settings` | `MaxTries` | `uint32` | Max discovery attempts (`Dns64Settings.MaxTries`) |
| `ag_dns64_settings` | `WaitTimeMs` | `uint32` | Delay between discovery attempts in ms (`Dns64Settings.WaitTimeMs`) |
| `Ipv6SynthError` | `0` | enum | `InvalidPref64` — `"Invalid Pref64::/n"` (length not in `4..8`, and not `12` with `prefix[8] == 0`) |
| `Ipv6SynthError` | `1` | enum | `InvalidIpv4` — `"Invalid IPv4 addr"` (IPv4 slice length `!= 4`) |
| Well-known IPv4s | `192.0.0.170`, `192.0.0.171` | `uint8[4]` × 2 | RFC 7050 `ipv4only.arpa.` sentinel addresses used to extract Pref64 |

#### 2.4 Per-Listener Overrides & `ag_dnsproxy_settings` Flags (Relevant to `5.3`)

| Container | Field / Offset | Type | Meaning |
|---|---|---|---|
| `ag_dnsproxy_settings` | `DnsCacheSize` | `uint32` | Maximum cached entries (`0` disables `ResponseCache`) |
| `ag_dnsproxy_settings` | `OptimisticCache` | `bool` | Return expired entry with `ttl=1` while refreshing asynchronously |
| `ag_dnsproxy_settings` | `EnableDNSSECOK` (`+0x1c1`) | `bool` | Controls DNSSEC probing / scrubbing when client did not request `DO` |
| `ag_dnsproxy_settings` | `BlockEch` (`+0x1c3`) | `bool` | Global default: strip `ECH` (`key=5`) from `SVCB`/`HTTPS` answers |
| `ag_dnsproxy_settings` | `BlockH3Alpn` (`+0x1c4`) | `bool` | Global flag: strip `"h3"` from `ALPN` (`key=1`) in `SVCB`/`HTTPS` answers |
| `ag_proxy_settings_overrides` | `pBlock_ech` (native `+0x20` `block_ech`, `+0x21` `has_override`) | `IntPtr` / `bool` pair | Overrides global `BlockEch` per listener (used by `Tcp4ForEch`). No override observed for `BlockH3Alpn` |

#### 2.5 SVCB/HTTPS (`TYPE64`/`TYPE65`) `SvcParams` TLV Wire Format & Visitor Context

```text
SvcParams RDF (RDF index == 2, RDF type == 0x28 / 40, big-endian network order):
  +--------+--------+-------------------+
  | Key    | Len    | Value (Len bytes) |
  | 2 B BE | 2 B BE | variable          |
  +--------+--------+-------------------+
  Key = 1 (alpn): sequence of [ uint8 proto_len | char proto[proto_len] ]
                  Matches "h3" when proto_len == 2 && bytes == { 'h' (0x68), '3' (0x33) }
  Key = 5 (ech) : opaque ECHConfigList bytes (excised wholesale)
```

| Offset | Size | Type | Field | Meaning |
|---|---:|---|---|---|
| `+0x00` | `8` B | `ldns_rr*` | `rr` | Current `SVCB (64)` or `HTTPS (65)` Answer RR |
| `+0x08` | `8` B | `ldns_rdf*` | `svc_params_rdf` | Raw `SvcParams` RDF buffer (`rdf_type == 0x28`) |
| `+0x10` | `8` B | `uint8*` | `param_ptr` | Start of current 4-byte `[Key][Len]` TLV header |
| `+0x18` | `8` B | `uint8*` | `next_ptr` | Start of next TLV header (tail source for `memmove`) |
| `+0x20` | `8` B | `size_t` | `remaining_bytes` | Bytes remaining after current TLV in `svc_params_rdf` |
| `+0x28` | `2` B | `uint16` | `key` | Host-order `SvcParamKey` (`ntohs`) |
| `+0x2a` | `2` B | `uint16` | `value_len` | Host-order TLV value length (`ntohs`) |

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    Q["Incoming DNS Query"] --> CGET{"ResponseCache.get (max_size > 0 & no ext)"}
    CGET -- "Miss" --> UP["Forwarder Exchange -> handle_response"]
    CGET -- "Fresh Hit (ttl >= 1)" --> RET["Clone pkt, restore TXID/RD/EDNS, rewrite all RR TTLs -> Reply"]
    CGET -- "Expired Hit (ttl < 1)" --> OPT{"OptimisticCache enabled?"}
    OPT -- Yes --> STALE["Move LRU node to front; reply ttl=1 (expired=true)"]
    STALE --> BGR["Spawn optimistic_cache_bg_resolve"]
    BGR -- "OK" --> PUT["response_cache_put (refresh)"]
    BGR -- "Fail" --> DEL["response_cache_remove + notify tracker"]
    OPT -- No --> UP

    UP --> D64{"DNS64 active & qtype==AAAA & no AAAA in answer?"}
    D64 -- Yes --> AQ["Internal A (1) query (keep CD/AD)"]
    AQ -- "A RRs found" --> SYN["Embed IPv4 x Pref64 (skip byte 8) -> synthesize AAAA"]
    SYN --> SVCB
    D64 -- No --> SVCB{"Check ECH & H3 Stripping"}

    SVCB --> ECHK{"override.has_block_ech ? override.block_ech : BlockEch"}
    ECHK -- true --> RECH["for_each_svcb_https_param: delete key=5 (ECH) TLV"]
    ECHK -- false --> ALPN
    RECH --> ALPN{"BlockH3Alpn == true?"}
    ALPN -- true --> RH3["key=1 (ALPN): remove 'h3' (drop TLV if empty)"]
    ALPN -- false --> DSEC
    RH3 --> DSEC["Optional dns_scrub_dnssec_rrs (strip 43,48,47,50,46)"]
    DSEC --> RET2["Cache (if eligible) & Reply"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function response_cache_put(cache, req, resp, upstream_id):
    if cache.max_size == 0 or resp == null: return
    if resp.tc or resp.qdcount != 1 or resp.rcode != NOERROR: return
    if dns_msg_has_unsupported_ext(resp): return
    q = resp.question[0]
    if q.type in {A (1), AAAA (28)}:
        if not any(rr.type == q.type for rr in resp.answer): return
    clear_question_section(resp)
    clear_authority_and_additional_metadata(resp) // preserves RRs, zeroes ID/EDNS
    min_ttl = min(rr.ttl for rr in (resp.answer + resp.authority + resp.additional), default=0)
    if min_ttl == 0: return
    expiry_ns = steady_clock_now_ns() + min_ttl * 1_000_000_000 + clock_offset_ns
    cache.map.put(make_key(req), CacheEntry { resp, expiry_ns, upstream_id })

function response_cache_get(cache, req):
    if cache.max_size == 0 or dns_msg_has_unsupported_ext(req): return MISS
    entry = cache.map.get(make_key(req))
    if entry == null: return MISS
    rem_ns = (entry.expiry_ns - steady_clock_now_ns()) - clock_offset_ns
    ttl = ceil_div(rem_ns, 1_000_000_000)
    expired = false
    if ttl < 1:
        with lock(cache.lru_mutex):
            move_to_lru_front(entry)        // prevent premature eviction during bg refresh
        ttl = 1
        expired = true
    pkt = clone(entry.cached_pkt)
    pkt.id = req.id
    if pkt.ad: clear_ad_bit(pkt)            // clears flag bit 0x1000
    pkt.rd = req.rd
    pkt.additional = clone_edns_if_present(req)
    for rr in (pkt.answer + pkt.authority + pkt.additional):
        rr.ttl = ttl
    return HIT(pkt, entry.upstream_id, expired)

function dns64_synthesize_ipv6(pref64, ipv4):
    if not ((4 <= pref64.len <= 8) or (pref64.len == 12 and pref64[8] == 0)):
        return ERR(InvalidPref64)
    if ipv4.len != 4: return ERR(InvalidIpv4)
    out = zero_bytes(16)
    copy(out[0..pref64.len], pref64)
    pos = pref64.len
    i = 0
    while pos < 16 and i < 4:
        if pos != 8:                        // RFC 6052 reserved 'u' octet skipped
            out[pos] = ipv4[i]; i += 1
        pos += 1
    return OK(out)

function remove_h3_alpn_on_param(ctx, state):
    if ctx.key != 1: return                 // ALPN only
    rebuilt = []
    pos = 0
    while pos < ctx.value_len:
        plen = ctx.param_ptr[4 + pos]
        if pos + 1 + plen > ctx.value_len: break
        proto = ctx.param_ptr[4 + pos + 1 .. 4 + pos + 1 + plen]
        if plen == 2 and proto == b"h3":
            state.modified = true           // drop "h3"
        else:
            rebuilt.append(plen, proto)
        pos += 1 + plen
    if not state.modified: return
    if rebuilt.empty:
        memmove(ctx.param_ptr, ctx.next_ptr, ctx.remaining_bytes)
        resize_rdf(ctx.rdf, len(ctx.rdf) - (4 + ctx.value_len))
    else:
        write_be16(ctx.param_ptr + 2, rebuilt.len)
        memcpy(ctx.param_ptr + 4, rebuilt)
        memmove(ctx.param_ptr + 4 + rebuilt.len, ctx.next_ptr, ctx.remaining_bytes)
        resize_rdf(ctx.rdf, len(ctx.rdf) + (rebuilt.len - ctx.value_len))
```

#### 3.2 Thread Safety, Locking & Lifetime
- `response_cache_get` acquires `cache.lru_mutex` (`+0x38`) only when splicing an expired entry to the head of the LRU list (throws on mutex error or recursion count `0x7fffffff`).
- `optimistic_cache_bg_resolve` holds a `weak_ptr`/atomic ref-count to the forwarder (`+0xb0`); if the forwarder shuts down before upstream completes, the coroutine skips cache mutation and event notification cleanly.
- On completion, `optimistic_cache_bg_resolve` unconditionally invokes tracker slot `+0x10` (when `*(proxy+0x40)+0x138 != null`) to remove the key from the in-flight refresh set.
- `for_each_svcb_https_param` mutates the `ldns_rdf` buffer **in place**; callers must pass a uniquely owned response packet (never a shared cached pointer).

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| `DnsCacheSize == 0` | Both `put` and `get` return immediately | Unbounded memory or unnecessary key formatting overhead |
| Truncated (`TC=1`), `QDCOUNT!=1`, `RCODE!=NOERROR`, or `min_ttl==0` reply | `response_cache_put` drops response silently | Caches broken/partial/uncacheable responses |
| `A`/`AAAA` reply containing only `CNAME` (no matching `A`/`AAAA` RR) | Skipped by `response_cache_put` | Caches incomplete chain without final address |
| Query with Authority/Additional/unsupported extensions | `response_cache_get` logs `"Request has unsupported extensions"` and returns `MISS` | Serves wrong response for zone transfers/updates/custom options |
| Optimistic background upstream exchange fails | Calls `response_cache_remove` and logs failure | Perpetually serves stale/dead DNS entry |
| Expired entry hit while refresh is running | LRU move-to-front keeps slot warm; returns `ttl=1` | Client sees `TTL=0` or entry evicted mid-refresh |
| `Pref64` `/32../64` vs `/96` | Byte index `8` skipped during IPv4 embedding; `/96` requires `prefix[8] == 0` | Violates RFC 6052 byte layout (corrupt synthesized IPv6) |
| DNS64 `A` query returns 0 A records or fails | Returns `null` (original empty/NODATA AAAA reply preserved) | Breaks dual-stack fallback or causes spurious `SERVFAIL` |
| `HTTPS` RR has `"h3"` as the **only** ALPN token | Removes entire `alpn` TLV (`key=1`) instead of leaving empty 0-length TLV | Malformed SVCB/HTTPS wire encoding rejected by browsers |
| `Tcp4ForEch` listener receiving ECH lookup | Per-listener `pBlock_ech` override disables `BlockEch` for that listener | Strips the very ECH config the proxy needs for TLS interception |
| `SvcParams` TLV truncated (`remaining < 2` or `< value_len`) | Loop breaks cleanly without reading past end of `rdf` | Out-of-bounds heap read on malformed DNS responses |
| Client did not set `DO` bit / DNSSEC scrub | Preserves Answer RR if `rr.type == qtype` (e.g., direct `RRSIG` or `DNSKEY` query) | Breaks explicit DNSSEC diagnostic queries |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `response_cache`: thread-safe LRU cache keyed by `(qtype, qclass, cd, do, lowercase_qname)` with monotonic clock TTL tracking, strict eligibility filter, metadata stripping, TTL rewriting, and optimistic-refresh hook (`on_stale_hit` + single-flight deduplication).
  2. `dnssec_scrubber`: section-aware RR filter removing `{DS, DNSKEY, NSEC, NSEC3, RRSIG}` from Answer/Authority except direct `qtype` matches.
  3. `dns64_synthesizer`: RFC 7050 `ipv4only.arpa.` Prefix64 discoverer (`192.0.0.170`/`192.0.0.171`), RFC 6052 byte-8-skipping synthesizer (`/32, /40, /48, /56, /64, /96`), and A→AAAA fallback orchestrator.
  4. `svcb_https_rewriter`: bounds-checked `TYPE64`/`TYPE65` `SvcParams` TLV mutator supporting `RemoveEch (key=5)` (with per-listener override) and `RemoveH3Alpn (key=1)` (removing entire TLV if ALPN becomes empty).
- **Intentional Redesigns:** Strictly allow only the 6 standard RFC 6052 prefix lengths (`4, 5, 6, 7, 8, 12` bytes — matching `/32,/40,/48,/56,/64,/96`) and emit a clean error on invalid lengths. Keep per-listener overrides extensible for both `BlockEch` and `BlockH3Alpn`.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | `make_key(qtype=28, qclass=1, CD=0, DO=1, "Example.COM.")` | `"28\|1\|01\|example.com."` |
| 2 | `make_key(qtype=1, qclass=1, CD=1, DO=0, ".")` | `"1\|1\|10\|."` |
| 3 | `cache_put` with `min_ttl=0` or `TC=1` or `RCODE=NXDOMAIN` | Not stored in cache |
| 4 | `cache_get` when `rem_ns = -500ms` & `OptimisticCache=true` | Returns cloned packet with `ttl=1`, `expired=true`, LRU moved to front |
| 5 | `optimistic_cache_bg_resolve` fails upstream | Entry deleted from cache & in-flight tracker notified |
| 6 | `dns_scrub_dnssec_rrs` on `A` query containing `A + RRSIG + NSEC` | `RRSIG (46)` and `NSEC (47)` removed; `A` kept |
| 7 | `dns_scrub_dnssec_rrs` on `DNSKEY (48)` query containing `DNSKEY + RRSIG` | `DNSKEY` kept (`rr.type == qtype`); `RRSIG` removed |
| 8 | `dns64_synthesize_ipv6(64:ff9b:: (len=12, byte[8]=0), 192.0.2.33)` | `64:ff9b::c000:221` |
| 9 | `dns64_synthesize_ipv6(2001:db8:122:344:: (len=8), 192.0.2.33)` | Byte `8` stays `0x00`; IPv4 bytes placed at `9, 10, 11, 12` |
| 10 | `dns64_synthesize_ipv6(len=12, byte[8]=0x01, 192.0.2.33)` | `ERR(InvalidPref64)` (`"Invalid Pref64::/n"`) |
| 11 | `HTTPS` RR with `SvcParams = [alpn(1)="h3,h2", ech(5)=<blob>]`, `BlockEch=true, BlockH3Alpn=true` | `ech(5)` deleted; `alpn(1)` rewritten to `"h2"` (`len=3`) |
| 12 | `HTTPS` RR with `SvcParams = [alpn(1)="h3"]`, `BlockH3Alpn=true` | Entire `alpn(1)` TLV removed cleanly |

**Checklist:**
- [ ] Cache key format includes `CD` and `DO` flags plus lowercased QNAME.
- [ ] Optimistic cache returns `ttl=1`, promotes entry in LRU, refreshes async, and deletes on failure.
- [ ] DNS64 skips byte `8` per RFC 6052 and validates `Pref64` & `IPv4` lengths.
- [ ] SVCB/HTTPS rewriter drops `ECH (5)` and `"h3"` from `ALPN (1)` (deleting empty `ALPN` TLV) with full bounds checks.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `dns.cache_size` | `uint32` | — | `>= 0` | `0` disables `ResponseCache` |
| `dns.optimistic_cache` | `bool` | — | `true` / `false` | Serve expired entry (`ttl=1`) + refresh async |
| `dns.enable_dnssec_ok` | `bool` | — | `true` / `false` | Controls DNSSEC OK handling & scrubbing |
| `dns.block_ech` | `bool` | — | `true` / `false` | Global default; overridable per listener (`Tcp4ForEch`) |
| `dns.block_h3_alpn` | `bool` | — | `true` / `false` | Strips `"h3"` from `SVCB`/`HTTPS` `ALPN` |
| `dns.dns64.upstreams` | `array` | `[]` | `UpstreamOptions[]` | Discovery upstreams for `ipv4only.arpa.` |
| `dns.dns64.max_tries` | `uint32` | — | `>= 1` | Discovery retry limit |
| `dns.dns64.wait_time_ms` | `uint32` | — | `>= 0` | Delay between discovery retries |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — `GetCustomResponseAction` & `GetIpHintsAction` in `SvcbHttpsHelpers`:** Observed in `.rdata` anchors during initial surface scan, while `5.3` directly verified `RemoveEchAction` (`0x180053cd0`) and `RemoveH3AlpnAction` (`0x180053d30`). Custom HTTPS/SVCB rule blocking & IP hints (`key=4`/`key=6`) belong to Micro-Phase **`5.4`** (`apply_https_filter_rr` @ `0x18004bbc0`, called in `forwarder_handle_response` case `10`).
- **`UNVERIFIED` — Exact `cache_put` eviction policy inside backing LRU map vtable (`cache + 0x28`):** Standard LRU doubly-linked list splice confirmed in `response_cache_get`; backing hash/map container insertion & capacity eviction body was not decompiled.
- **Verified — `dns64_extract_prefix_from_aaaa` (`0x18006c600`):** Rejects if RFC 6052 byte `8 != 0`; fast-paths `/96` when `192.0.0.170`/`.171` sits at offset `12`; otherwise removes byte `8` (forming `15`-byte slice), requires **unique** IPv4 match (`first == last`) at offset `4..8` (`/32`, `/40`, `/48`, `/56`, `/64`), and returns the exact prefix bytes.
- **`UNVERIFIED` — Exact meaning of `cache_clock_offset_ns` (`0x180737400`):** Verified symmetric `+offset` in `cache_put` and `-offset` in `cache_get`; initializer site was not traced (used as a monotonic clock/test-clock shift).
- **Cross-Phase References:** `apply_cname_filter` (`0x180049330`), `apply_filter` (`0x1800499c0` + `$dnsrewrite`), `apply_https_filter` (`0x18004b020`), `apply_ip_filter` (`0x18004bc70`), and WFP DNS leak firewall (`ag_dns_wfpfirewall_*`) → **`5.4`**.

---

## Micro-Phase `5.4` — DNS Adblock/Hosts Matching, Blocking Modes & WFP DNS Leak Firewall
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:**
  - `x64\AdguardDns.dll` — SHA-256: `9B45888B898374BE17D133431A218D0097558DF819E027B601E09DD830CDA590`
  - `Adguard.Dns.dll` — *(P/Invoke wrapper: `AGDnsApi`, `ag_dnsproxy_blocking_mode`, `ag_rule_generation_options`, `ag_dns_filtering_log_action`)*
  - `Adguard.Commons.dll` — *(`AdblockRuleBlockingMode`, `HostsRuleBlockingMode`)*
  - `Adguard.Service.dll` — *(`SystemDnsService`, `DnsRuleGenerationFacade`)*

### 1. Observed Anchors & Symbol Map

Every native symbol referenced by this micro-phase is mapped below. All remaining sections use semantic names (with raw VAs only once where helpful).

| Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `ag_is_valid_dns_rule` | `ag_is_valid_dns_rule` | `AdguardDns.dll` | Export @ `0x1800374f0`: validates DNS rule text via `dns_rule_is_valid` | Decompile |
| `ag_dns_filtering_log_action_from_event` | `ag_dns_filtering_log_action_from_event` | `AdguardDns.dll` | Export @ `0x180035a80`: builds `0x20`-byte `ag_dns_filtering_log_action` (templates + allowed/required options + `IsBlocking`) | Decompile |
| `ag_dns_generate_rule_with_options` | `ag_dns_generate_rule_with_options` | `AdguardDns.dll` | Export @ `0x180035be0`: applies `AGRGO_IMPORTANT (1)` / `AGRGO_DNSTYPE (2)` modifiers to rule template | Decompile |
| `ag_dns_get_if_nameserver` | `ag_dns_get_if_nameserver` | `AdguardDns.dll` | Export @ `0x180035d80`: reads `NameServer` (`REG_SZ`) for IPv4/IPv6 adapter GUID | Decompile |
| `ag_dns_set_if_nameserver` | `ag_dns_set_if_nameserver` | `AdguardDns.dll` | Export @ `0x180035e90`: writes `NameServer` (`REG_SZ`) for IPv4/IPv6 adapter GUID | Decompile |
| `ag_dns_get_preferred_adapter_guid` | `ag_dns_get_preferred_adapter_guid` | `AdguardDns.dll` | Export @ `0x180035de0`: picks active interface with lowest IPv4/IPv6 metric and returns GUID string | Decompile |
| `ag_dns_wfpfirewall_init` | `ag_dns_wfpfirewall_init` | `AdguardDns.dll` | Export @ `0x180036690`: allocates `0x48`-byte `WfpFirewall` handle, opens dynamic WFP session, permits self/`excludePid` | Decompile |
| `ag_dns_wfpfirewall_restrict_dns_to` | `ag_dns_wfpfirewall_restrict_dns_to` | `AdguardDns.dll` | Export @ `0x180036710`: splits CSV IPv4/IPv6 CIDR lists (`,` = `0x2c`), skips invalid entries, calls `wfp_restrict_dns_to` | Decompile |
| `ag_dns_wfpfirewall_deinit` | `ag_dns_wfpfirewall_deinit` | `AdguardDns.dll` | Export @ `0x180036660`: calls `FwpmEngineClose0` (auto-deletes dynamic objects) and frees handle | Decompile |
| `FUN_180049330` | `apply_cname_filter` | `AdguardDns.dll` | Strips trailing `.` from CNAME target and re-invokes filter engine with `qtype = 5 (CNAME)` | Decompile |
| `FUN_1800499c0` | `apply_filter` | `AdguardDns.dll` | Evaluates matched rules, resolves `$dnsrewrite` (incl. secondary CNAME query), checks allowlist, calls `synthesize_blocked_response` | Decompile + `.rdata` |
| `FUN_18004bbc0` | `spawn_apply_https_filter` | `AdguardDns.dll` | Allocates `0x150`-byte coroutine running `apply_https_filter` (`0x18004b020`) on `TYPE65 (HTTPS)` RRs | Decompile |
| `FUN_180054400` | `record_applied_rules` | `AdguardDns.dll` | Deduplicates & records matched rule strings/filter IDs on processed event (`+0xc0`/`+0xd8`) and sets terminal flag (`+0xf0`) | Decompile |
| `FUN_180075b90` | `select_dnsrewrite_rules` | `AdguardDns.dll` | Filters & sorts `$dnsrewrite` candidates; keeps 1st rule unless high-priority/multiple merge bit (`& 1`) | Decompile |
| `FUN_18004deb0` | `synthesize_blocked_response` | `AdguardDns.dll` | Applies `$dnsrewrite` RRs or dispatches `AdblockRulesBlockingMode (+0x164)` / `HostsRulesBlockingMode (+0x168)` | Decompile |
| `FUN_18004e260` | `make_nxdomain_response` | `AdguardDns.dll` | Sets `RCODE = 3 (NXDOMAIN)` + negative-cache SOA (`retry/ttl = 900 s`) | Decompile |
| `FUN_18004ea10` | `make_nodata_response` | `AdguardDns.dll` | Sets `RCODE = 0 (NOERROR)` + negative-cache SOA (`retry/ttl = 900 s`) | Decompile |
| `FUN_18004d670` | `make_address_or_unspec_response` | `AdguardDns.dll` | Builds `A`/`AAAA` answer (`"0.0.0.0"`/`"::"` or custom IP) or strips `HTTPS (65)` IP hints via vtable `0x1803305b8` | Decompile + `.rdata` |
| `FUN_18004e3e0` | `make_hosts_ip_response` | `AdguardDns.dll` | Builds `A`/`AAAA` answer from hosts-rule IP list or strips `HTTPS (65)` IP hints via vtable `0x1803305b8` | Decompile |
| `FUN_180070e90` | `dns_rule_is_valid` | `AdguardDns.dll` | Parses rule text via `0x1800712e0`, returns validity byte at `parsed + 0xf8` | Decompile |
| `FUN_180073840` | `build_filtering_log_action` | `AdguardDns.dll` | Generates `"{}\|\|{}^"` / `"@@\|\|{}^"` / `"{},badfilter"` templates and computes `AllowedOptions`/`RequiredOptions` | Decompile + `.rdata` |
| `FUN_1800735c0` | `format_rule_with_options` | `AdguardDns.dll` | Appends `",dnstype=<type>"` and `",important"`, converts leading `,` → `$` (`0x24`) | Decompile + `.rdata` |
| `FUN_180239b60` | `reg_get_if_nameserver` | `AdguardDns.dll` | `RegOpenKeyExA` + `RegGetValueA(RRF_RT_REG_SZ=2)` on `Tcpip`/`Tcpip6\Parameters\Interfaces\<guid>\NameServer` | Decompile + `.rdata` |
| `FUN_18023a020` | `reg_set_if_nameserver` | `AdguardDns.dll` | `RegOpenKeyExA` + `RegSetKeyValueA(REG_SZ=1)` on `Tcpip`/`Tcpip6\Parameters\Interfaces\<guid>\NameServer` | Decompile + `.rdata` |
| `FUN_180239d80` | `get_preferred_adapter_guid_impl` | `AdguardDns.dll` | `GetAdaptersAddresses(0, 0x82e)` (`15 KiB` initial), selects `IfOperStatusUp (1)` with min IPv4/IPv6 metric | Decompile |
| `FUN_1802451a0` | `wfp_firewall_ctor` | `AdguardDns.dll` | Creates random provider+sublayer GUIDs, opens dynamic WFP session (`flags=1`), runs base + allow-self transactions | Decompile + `.rdata` |
| `FUN_180245750` | `wfp_firewall_dtor` | `AdguardDns.dll` | Closes WFP engine handle (`FwpmEngineClose0`) and frees `0x48`-byte object | Decompile |
| `FUN_180245d60` | `wfp_register_base_objects` | `AdguardDns.dll` | `FwpmProviderAdd0` (`"{} provider"`) + `FwpmSubLayerAdd0` (`"{} sublayer"`, weight `0`) | Decompile + `.rdata` |
| `FUN_180247be0` | `wfp_allow_self_filters` | `AdguardDns.dll` | Resolves exe via `GetModuleFileNameW` or `OpenProcess(0x1000)`+`QueryFullProcessImageNameW`, adds 4 `PERMIT` filters (weight `15`) | Decompile + `.rdata` |
| `FUN_18024bd70` | `wfp_restrict_dns_to` | `AdguardDns.dll` | Rejects closed engine (`-1`), runs transaction wrapper (`0x18023d880`) calling `wfp_add_restrict_dns_filters` | Decompile |
| `FUN_1802462f0` | `wfp_add_restrict_dns_filters` | `AdguardDns.dll` | Adds 4 port-53 TCP/UDP `BLOCK` filters (weight `1`) + up to 4 allowed-CIDR `PERMIT` filters (weight `2`) | Decompile + `.rdata` |
| `llhttp_get_errno` *(Ghidra misidentification)* | `ldns_rr_get_type` | `AdguardDns.dll` | Identical thunk signature; returns DNS RR type (`1=A`, `5=CNAME`, `28=AAAA`, `65=HTTPS`) | Decompile (call sites) |

---

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### 2.1 Blocking Mode & Rule Generation Enums (`Adguard.Dns.dll` + `Adguard.Commons.dll`)

| Enum | Value | Name | Response / Behavior |
|---|---:|---|---|
| `ag_dnsproxy_blocking_mode` / `AdblockRuleBlockingMode` / `HostsRuleBlockingMode` | `0` | `AGBM_REFUSED` / `Refused` | `RCODE = 5 (REFUSED)` (no answer RRs) |
| 〃 | `1` | `AGBM_NXDOMAIN` / `NxDomain` | `RCODE = 3 (NXDOMAIN)` + negative SOA (`retry/ttl = 900 s`) |
| 〃 | `2` | `AGBM_ADDRESS` / `Address` | `CustomBlockingIpv4`/`Ipv6` (fallback `"0.0.0.0"`/`"::"` or empty `NOERROR`+SOA); `HTTPS (65)` strips IP hints |
| 〃 | `3` | `AGBM_UNSPECIFIED_ADDRESS` / `UnspecifiedAddress` | `"0.0.0.0"` (`A`), `"::"` (`AAAA`), empty `NOERROR`+SOA (`900 s`) for other types |
| `ag_rule_generation_options` | `1` | `AGRGO_IMPORTANT` | Appends `,important` (leading `,` → `$`) |
| 〃 | `2` | `AGRGO_DNSTYPE` | Appends `,dnstype=<qtype>` (leading `,` → `$`) |

#### 2.2 `ag_dns_filtering_log_action` (`0x20` B native) & Template Formats

| Offset | Size | Type | Field | Meaning |
|---|---:|---|---|---|
| `+0x00` | `8` B | `char**` | `Templates.data` | Null-terminated UTF-8 template strings |
| `+0x08` | `4` B | `uint32` | `Templates.size` | Number of templates |
| `+0x10` | `4` B | `uint32` | `AllowedOptions` | Bitmask of `AGRGO_*` toggles user may enable |
| `+0x14` | `4` B | `uint32` | `RequiredOptions` | Bitmask of `AGRGO_*` toggles forced on |
| `+0x18` | `1` B | `bool` | `IsBlocking` | `true` for block rule, `false` for allowlist/`badfilter` |

- **Format Strings (`.rdata` `0x180333544..0x180333578`):** `"{}{}"` (append modifiers), `"{},badfilter"` (disable rule), `"{}||{}^"` (`""` or `"@@"` prefix), `",dnstype="`, `",important"`.

#### 2.3 WFP Firewall Object (`0x48` B native), Layer GUIDs & Condition GUIDs

| Offset | Size | Type | Field | Meaning |
|---|---:|---|---|---|
| `+0x00` | `8` B | `HANDLE` | `engine_handle` | `FwpmEngineOpen0` dynamic session (`-1` = invalid/closed) |
| `+0x08` | `16` B | `GUID` | `provider_key` | Random GUID generated at init (`"{} provider"`) |
| `+0x18` | `16` B | `GUID` | `sublayer_key` | Random GUID generated at init (`"{} sublayer"`, weight `0`) |
| `+0x28` | `32` B | `std::wstring` | `name` | Base display name prefix |

| Role | Constant Name | Exact Verified GUID (`0x18044ea30..0x18044eaa0`) |
|---|---|---|
| Layer (Inbound v4) | `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` | `{E1CD9FE7-F4B5-4273-96C0-592E487B8650}` |
| Layer (Inbound v6) | `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6` | `{A3B42C97-9F04-4672-B87E-CEE9C483257F}` |
| Layer (Outbound v4) | `FWPM_LAYER_ALE_AUTH_CONNECT_V4` | `{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}` |
| Layer (Outbound v6) | `FWPM_LAYER_ALE_AUTH_CONNECT_V6` | `{4A72393B-319F-44BC-84C3-BA54DCB3B6B4}` |
| Condition (Remote IP) | `FWPM_CONDITION_IP_REMOTE_ADDRESS` | `{B235AE9A-1D64-49B8-A44C-5FF3D9095045}` |
| Condition (Protocol) | `FWPM_CONDITION_IP_PROTOCOL` | `{3971EF2B-623E-4F9A-8CB1-6E79B806B9A7}` |
| Condition (Remote Port) | `FWPM_CONDITION_IP_REMOTE_PORT` | `{C35A604D-D22B-4E1A-91B4-68F674EE674B}` |
| Condition (App ID) | `FWPM_CONDITION_ALE_APP_ID` | `{D78E1E87-8644-4EA5-9437-D809ECEFC971}` |

#### 2.4 WFP Filter Priority Matrix (`FWP_UINT8` weight)

| Priority | Weight | Action | Layers | Conditions |
|---|---:|---|---|---|
| **1 (Highest)** | `15` (`0x0f`) | `FWP_ACTION_PERMIT` (`0x1002`) | All 4 ALE layers | `ALE_APP_ID == <self or exclude_pid exe>` |
| **2 (Middle)** | `2` (`0x02`) | `FWP_ACTION_PERMIT` (`0x1002`) | v4 pair / v6 pair | `(remote_port == 53) AND (proto == 6 OR 17) AND (remote_addr IN allowed_cidrs)` |
| **3 (Lowest)** | `1` (`0x01`) | `FWP_ACTION_BLOCK` (`0x1001`) | All 4 ALE layers | `(remote_port == 53) AND (proto == 6 OR 17)` |

#### 2.5 System DNS Nameserver Registry Contract (`ag_dns_*_if_nameserver`)

| Family | Hive & Path | Value Name | Value Type | Format |
|---|---|---|---|---|
| IPv4 (`ipv6=false`) | `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\<ifGuid>` | `NameServer` | `REG_SZ (1)` | Comma/space-separated DNS IP list |
| IPv6 (`ipv6=true`) | `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\<ifGuid>` | `NameServer` | `REG_SZ (1)` | Comma/space-separated DNS IPv6 list |

---

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    Q["DNS Query / CNAME / IP / HTTPS RR"] --> AF["apply_filter (match rules)"]
    AF --> RW{"$dnsrewrite rule(s)?"}
    RW -- Yes --> RWS["select_dnsrewrite_rules"]
    RWS --> RWC{"CNAME rewrite target?"}
    RWC -- Yes --> SEC["Secondary upstream query ('Rewritten cname request')"]
    SEC --> SYN
    RWC -- No --> SYN
    RW -- No --> AL{"Allowlist / exception rule?"}
    AL -- Yes --> PASS["Pass through (no block)"]
    AL -- No --> SYN{"synthesize_blocked_response"}
    SYN --> MODE{"Adblock (+0x164) or Hosts (+0x168) mode"}
    MODE -- "0 (REFUSED)" --> R0["RCODE = 5"]
    MODE -- "1 (NXDOMAIN)" --> R1["RCODE = 3 + SOA (900 s)"]
    MODE -- "2 (ADDRESS)" --> R2["Custom IPv4/v6 (fallback 0.0.0.0/:: or NODATA) / strip HTTPS hints"]
    MODE -- "3 (UNSPEC)" --> R3["0.0.0.0 / :: / NODATA + SOA (900 s)"]

    WFP["ag_dns_wfpfirewall_init(name, excludePid)"] --> ENG["FwpmEngineOpen0(FWPM_SESSION_FLAG_DYNAMIC=1)"]
    ENG --> TX1["TX1: Add random Provider + SubLayer (weight 0)"]
    TX1 --> TX2["TX2: Add 4x PERMIT filters for self/excludePid AppID (weight 15)"]
    TX2 --> REST["restrict_dns_to(v4_csv, v6_csv)"]
    REST --> TX3["TX3: 4x BLOCK port 53 TCP/UDP (w=1) + v4/v6 CIDR PERMIT (w=2)"]
```

#### 3.1 Key Algorithms (Language-Agnostic Pseudocode)

```text
function wfp_firewall_init(name, exclude_pid):
    fw = alloc(provider=rand_guid(), sublayer=rand_guid(), name=name, handle=-1)
    if FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT(10), NULL, {flags: DYNAMIC(1), name: name + " dynamic session"}, &fw.handle) != 0:
        return fw (handle=-1)
    run_transaction(fw.handle, () => {
        FwpmProviderAdd0(fw.provider, name + " provider")
        FwpmSubLayerAdd0(fw.sublayer, name + " sublayer", weight=0)
    })
    exe_path = (exclude_pid == 0) ? GetModuleFileNameW(NULL)
                                  : QueryFullProcessImageNameW(OpenProcess(0x1000, exclude_pid))
    app_id = FwpmGetAppIdFromFileName0(exe_path)
    run_transaction(fw.handle, () => {
        for layer in [CONNECT_V4, RECV_ACCEPT_V4, CONNECT_V6, RECV_ACCEPT_V6]:
            FwpmFilterAdd0(layer, fw.sublayer, action=PERMIT(0x1002), weight=15, [ALE_APP_ID == app_id])
    })
    return fw

function wfp_restrict_dns_to(fw, allowed_v4_csv, allowed_v6_csv):
    if fw.handle == -1: return ERROR("engine not open")
    v4_cidrs = parse_valid_cidrs(allowed_v4_csv.split(','))
    v6_cidrs = parse_valid_cidrs(allowed_v6_csv.split(','))
    run_transaction(fw.handle, () => {
        base_conds = [REMOTE_PORT == 53, IP_PROTOCOL == TCP(6), IP_PROTOCOL == UDP(17)]
        for layer in [CONNECT_V4, RECV_ACCEPT_V4, CONNECT_V6, RECV_ACCEPT_V6]:
            FwpmFilterAdd0(layer, fw.sublayer, action=BLOCK(0x1001), weight=1, base_conds)
        if v4_cidrs not empty:
            conds = base_conds + [REMOTE_ADDRESS == v4_mask(c) for c in v4_cidrs]
            for layer in [CONNECT_V4, RECV_ACCEPT_V4]:
                FwpmFilterAdd0(layer, fw.sublayer, action=PERMIT(0x1002), weight=2, conds)
        if v6_cidrs not empty:
            conds = base_conds + [REMOTE_ADDRESS == v6_mask(c) for c in v6_cidrs]
            for layer in [CONNECT_V6, RECV_ACCEPT_V6]:
                FwpmFilterAdd0(layer, fw.sublayer, action=PERMIT(0x1002), weight=2, conds)
    })

function get_preferred_adapter_guid():
    adapters = GetAdaptersAddresses(AF_UNSPEC=0, flags=0x82e, init_buf=0x3c00, retry_double_on=ERROR_BUFFER_OVERFLOW(0x6f))
    best_idx = 0; best_metric = UINT32_MAX
    for a in adapters where a.OperStatus == IfOperStatusUp(1):
        if a.IfIndex != 0 and a.Ipv4Metric <= best_metric:
            best_metric = a.Ipv4Metric; best_idx = a.IfIndex
        if a.Ipv6IfIndex != 0 and a.Ipv6Metric <= best_metric:
            best_metric = a.Ipv6Metric; best_idx = a.Ipv6IfIndex
    if best_idx == 0: return ""
    return guid_to_str(ConvertInterfaceLuidToGuid(ConvertInterfaceIndexToLuid(best_idx)))
```

#### 3.2 Thread Safety, Locking & Lifetime
- WFP mutations execute inside atomic `FwpmTransactionBegin0` / `FwpmTransactionCommit0` blocks; any error triggers `FwpmTransactionAbort0` so half-applied firewall rules are never left active.
- `FWPM_SESSION_FLAG_DYNAMIC (1)` guarantees the Windows kernel removes the provider, sublayer, and all filters immediately when `FwpmEngineClose0` runs **or** if the service crashes unexpectedly (preventing permanent DNS lockout).
- `wfp_restrict_dns_to` is safe to invoke on a live session without tearing down the self-permit (`weight=15`) rules.

---

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Service crashes while WFP DNS firewall active | `FWPM_SESSION_FLAG_DYNAMIC (1)` auto-clears all filters on handle death | Permanent system-wide DNS outage until reboot/manual cleanup |
| `FwpmProviderAdd0` / `FwpmSubLayerAdd0` / `FwpmFilterAdd0` fails mid-way | `FwpmTransactionAbort0` rolls back entire transaction atomically | Partial rules block legitimate DNS without allowing loopback |
| Invalid CIDR string in `allowed_v4_csv`/`allowed_v6_csv` | Skipped silently by `ag_dns_wfpfirewall_restrict_dns_to` | Entire firewall update fails on one bad entry |
| `AGBM_ADDRESS` blocking mode with missing custom IP | Falls back to `"0.0.0.0"`/`"::"` (or empty `NOERROR`+SOA if opposite family configured) | Null pointer dereference or malformed RR |
| `HTTPS (65)` RR blocked in `ADDRESS` / hosts mode | Mutates/strips IP hints (`ipv4hint`/`ipv6hint`) via `SvcbParams` visitor (`0x1803305b8`) | Browser connects directly via hint bypassing block |
| CNAME `$dnsrewrite` target has trailing `.` | Trims trailing dot before issuing secondary upstream request | Filter rule mismatch on rewritten domain |
| `GetAdaptersAddresses` returns `ERROR_BUFFER_OVERFLOW (0x6f)` | Doubles buffer from `0x3c00` (15 KiB) and retries | Fails to find preferred adapter on multi-NIC/VPN hosts |
| `OpenProcess` or `QueryFullProcessImageNameW` fails for `exclude_pid` | Aborts TX2 cleanly, closes engine, returns invalid handle (`-1`) | Firewall blocks AdGuard's own upstream queries (deadlock) |

---

### 5. Clean-Room Open-Source Design Spec

- **Module Boundaries:**
  1. `dns_rule_matcher`: evaluates adblock/hosts/CNAME/IP/HTTPS rules, resolves `$dnsrewrite` (with secondary upstream lookup for CNAME targets), and produces `BlockingAction`.
  2. `dns_response_synthesizer`: implements `Refused (0)`, `NxDomain (1)` (+ `900 s` SOA), `Address (2)` (custom IP or `HTTPS` hint stripping), and `UnspecifiedAddress (3)` (`0.0.0.0`/`::`).
  3. `dns_rule_generator`: validates rule syntax (`is_valid_dns_rule`) and generates `||domain^` / `@@||domain^` / `,badfilter` templates with `$dnstype` & `$important` modifiers.
  4. `wfp_dns_firewall`: RAII dynamic-session WFP engine (`DYNAMIC=1`) with atomic transactions, 3-tier weight hierarchy (`15 > 2 > 1`), self-PID AppID exclusion, and CSV CIDR allowlists.
  5. `system_dns_manager`: adapter metric selection (`GetAdaptersAddresses`) and transactional `HKLM\...\Tcpip[6]\Parameters\Interfaces\<guid>\NameServer` backup/write/restore (integrating with `SystemDnsService`).
- **Intentional Redesigns:** Always save original `NameServer` values (including DHCP-assigned state) before overriding so shutdown/crash recovery cleanly restores DNS; validate CIDRs with typed error reporting instead of silently dropping malformed entries.

---

### 6. Verification Test Vectors & Acceptance Criteria

| # | Input | Expected Output |
|---:|---|---|
| 1 | Adblock rule match, `AdblockRulesBlockingMode = REFUSED (0)` | `RCODE = 5`, 0 answers |
| 2 | Adblock rule match, `AdblockRulesBlockingMode = NXDOMAIN (1)` | `RCODE = 3`, synthetic SOA with `900 s` retry/TTL |
| 3 | Hosts rule match `A`, `HostsRulesBlockingMode = UNSPECIFIED (3)` | `A 0.0.0.0` with `BlockedResponseTtlSec` |
| 4 | Adblock rule match `AAAA`, `ADDRESS (2)`, custom IPv6 `::1` | `AAAA ::1` with `BlockedResponseTtlSec` |
| 5 | `HTTPS (65)` rule match, `ADDRESS (2)` with IP hints present | Strips/rewrites `ipv4hint`/`ipv6hint` in `SvcParams` |
| 6 | `ag_dns_generate_rule_with_options("\|\|ad.example^", evt(qtype=AAAA), AGRGO_IMPORTANT\|AGRGO_DNSTYPE)` | `"\|\|ad.example^$dnstype=AAAA,important"` |
| 7 | `ag_dns_wfpfirewall_init("AG", 0)` + `restrict_dns_to("127.0.0.1/32", "::1/128")` | Weight `15` self-permit, weight `2` loopback permit, weight `1` port-53 TCP/UDP block |
| 8 | Process holding dynamic WFP handle killed (`TerminateProcess`) | Windows automatically removes provider, sublayer, and all filters |
| 9 | `ag_dns_wfpfirewall_restrict_dns_to(fw, "not-an-ip,127.0.0.1/32", "")` | Invalid entry skipped; `127.0.0.1/32` permit added |
| 10 | `ag_dns_set_if_nameserver("127.0.0.1", guid, false)` | Writes `REG_SZ` `NameServer="127.0.0.1"` under IPv4 `Interfaces\<guid>` |

**Checklist:**
- [ ] All `4` blocking modes (`0..3`) honored separately for adblock vs hosts rules.
- [ ] `$dnsrewrite` supports CNAME secondary resolution and TTL = `BlockedResponseTtlSec`.
- [ ] WFP dynamic session uses exact weight hierarchy (`15 > 2 > 1`) across all 4 ALE layers with atomic rollback.
- [ ] System DNS override saves & restores original `Tcpip`/`Tcpip6` `NameServer` values.

---

### 7. UI / AI Studio Contract

| Key / Control | Type | Default | Valid Range / Enum | Notes / Error States |
|---|---|---|---|---|
| `dns.adblock_blocking_mode` | enum | `Refused (0)` | `0..3` | `Refused`, `NxDomain`, `Address`, `UnspecifiedAddress` |
| `dns.hosts_blocking_mode` | enum | `UnspecifiedAddress (3)` | `0..3` | Same enum values as adblock mode |
| `dns.custom_blocking_ipv4` | string | `""` | valid IPv4 | Used when mode = `Address (2)` |
| `dns.custom_blocking_ipv6` | string | `""` | valid IPv6 | Used when mode = `Address (2)` |
| `dns.blocked_response_ttl_sec` | `uint32` | — | `>= 0` | TTL applied to synthesized blocked / rewrite answers |
| `dns.block_ipv6` | `bool` | `false` | `true` / `false` | Blocks `AAAA` lookups (`AGDBR_IPV6 = 3`) |
| `dns.wfp_leak_protection` | `bool` | — | `true` / `false` | Controls `WfpFirewall` dynamic port-53 restriction |
| `dns.rule_gen.important` | `bool` | `false` | `AGRGO_IMPORTANT (1)` | Adds `$important` |
| `dns.rule_gen.dnstype` | `bool` | `false` | `AGRGO_DNSTYPE (2)` | Adds `$dnstype=<qtype>` |

---

### 8. Open Questions, Known Gaps & Hand-Off Notes

- **`UNVERIFIED` — `WfpFirewallErrorCode` numeric enum table:** Native template instantiations (`ag::ErrorImpl<enum ag::WfpFirewallErrorCode, void>`) were verified, and all `Fwpm*` error messages are formatted with `{:#x}` Win32/WFP codes; exact internal enum values were not exported to managed metadata.
- **Verified — `SvcbHttpsHelpers` vtable `0x1803305b8` (`0x18004cd00`, `0x180053ab0`, `0x180049240`):** Begin clones the RR; visitor intercepts TLV `key == 4` (`ipv4hint`) & `key == 6` (`ipv6hint`) replacing both with the configured blocking IP while copying all other TLVs verbatim (`valueLen + 4` B); finish replaces the RR's `LDNS_RDF_TYPE_SVCPARAMS` (`0x28`) field.
- **`UNVERIFIED` — `SystemDnsService` backup/restore orchestration in `Adguard.Service.dll`:** Managed method/field shapes verified (`SystemDnsAddresses`, `SystemDnsServer`, `UpdateSystemDnsSettings`), while obfuscated internal helper bodies (`A`/`a`/`B`/`b`/`C`/`c`) were not decompiled.
- **Track 5 Complete!** All `4` Track 5 micro-phases (`5.1`–`5.4`) are now `[x] Verified` | `Spec Ready`. Proceed next to Track 6 (**`6.1`** — FLM SQLite Schema, Diff Updates (`rcs_diff`) & Filter Integrity Signatures).
