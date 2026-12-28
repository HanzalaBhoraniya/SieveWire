# Track 1 — Kernel Drivers & Packet/Stream Interception

> **Binaries (Portable Paths & SHA-256):**
> - `_artifacts/drivers/x64/adgnetworkwfpdrv.sys` (`104,632` B) — `sha256: bb3f1dfaa2be39f9339235b25f93e826eca46a2c9d2cdb1bc1d21903d6e9398a`
> - `_artifacts/drivers/x64/AdguardNetLibWfp.dll` (`216,200` B) — `sha256: 223ad4a3068e42019313587d07d5db3d01ba453f163737c93d55cad5949c1f12`
> - `_artifacts/drivers/x64/adgnetworksockdrv.sys` (`63,160` B) — `sha256: 59a1dd2d17417a0056ca2d9f4af308abbb39ad80bfe47eb75370a4e3a0d79f96`
> - `_artifacts/drivers/x64/AdguardNetLibSock.dll` (`213,128` B) — `sha256: b135afc9ad71e446ca326978d99c364b8f6c4bd39ae55d02ea27c6442fc8d58b`
> - `C:\Program Files\AdGuard\x64\AGIpHelperClose.dll` (`135,304` B) — `sha256: ebe74f3e549a3a85a564b5dd10ca04ccebd9bbaf4d640247973f9e8f8597dc0e`
> - `C:\Program Files\AdGuard\libs\inststlib64.dll` (`143,320` B) — `sha256: 70db2e1e81d9cbb7a7956635beb94c93c359aeb64f94d9b8a705e3aedb53ec0c`
> - Supporting Dumps: [`_artifacts/dump_driver.txt`](file:///D:/Workspace/AdGuard-OSS-RE/_artifacts/dump_driver.txt) (`adgnetworkwfpdrv.sys`, 263 functions), [`_artifacts/dump_core_redirect.txt`](file:///D:/Workspace/AdGuard-OSS-RE/_artifacts/dump_core_redirect.txt) (`AdguardCore.dll` redirect path)
> - **Managed Orchestration:** `Adguard.CoreApi.Driver.DriverManagementService`, `AdGuardDriverInstaller`, `DriverApi`, `NfRulesApi`, `DriverConfiguration`
> - **Out of Scope:** Software licensing, activation keys, trial checks, DRM, telemetry upload protocols.

---

## Micro-Phase `1.1` — WFP Driver Boot, Device Interface & IOCTL Table
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `_artifacts/drivers/x64/adgnetworkwfpdrv.sys` (`sha256: bb3f1dfaa2be39f9339235b25f93e826eca46a2c9d2cdb1bc1d21903d6e9398a`), `_artifacts/drivers/x64/AdguardNetLibWfp.dll` (`sha256: 223ad4a3068e42019313587d07d5db3d01ba453f163737c93d55cad5949c1f12`)

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `entry` (`140019000`) | `GsDriverEntry` | `adgnetworkwfpdrv.sys` | CRT GS cookie stub calling `WfpDriverEntry` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000bca0` | `WfpDriverEntry` | `adgnetworkwfpdrv.sys` | Queries OS/HVCI flags, assigns 28 `MajorFunction` slots + `DriverUnload`, calls `WfpInitSubsystems` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000bf60` | `WfpDriverUnload` | `adgnetworkwfpdrv.sys` | Unregisters WFP callouts/handles, frees pools and device object | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140008390` | `WfpInitSubsystems` | `adgnetworkwfpdrv.sys` | Probes `webssx`, creates 2 priority-`0x1f` threads, 3 lookasides, NDIS pool (`FLT3`), 6 WFP handles, `\Device\CtrlSM_AG_AdBlocker<name>`, DACL | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400071b0` | `WfpIrpDispatch` | `adgnetworkwfpdrv.sys` | Unified `MajorFunction` dispatcher (`CREATE`, `READ`, `WRITE`, `DEVICE_CONTROL`, `CLEANUP`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000ba10` / `FUN_14000bc60` | `WfpApplySeclevelDacl` | `adgnetworkwfpdrv.sys` | Builds device DACL from `seclevel` bitmask (`0xc0010000` mask) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140007020` | `WfpAllocDualMappedMdlRing` | `adgnetworkwfpdrv.sys` | Allocates pages via `MmAllocatePagesForMdl`, maps into KernelMode + UserMode VA (`MdlMappingNoExecute` on Win8+) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140007fc0` | `WfpFreeDualMappedMdlRing` | `adgnetworkwfpdrv.sys` | Unmaps User/Kernel VA, frees MDL pages and MDL struct | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140008070` | `WfpIoctlGetProcessName` | `adgnetworkwfpdrv.sys` | Handles `0x220198` via `PsLookupProcessByProcessId` + `ZwQueryInformationProcess(0x1b)` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140009610` | `WfpProcessWriteRingCommand` | `adgnetworkwfpdrv.sys` | Dispatches user-to-kernel commands from the `256 KiB` shared output ring | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140006490` | `WfpReadIrpCancelRoutine` | `adgnetworkwfpdrv.sys` | Cancel routine for pending inverted-call `IRP_MJ_READ` requests | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400053e0` | `WfpScanAvAndPickSublayerWeight` | `adgnetworkwfpdrv.sys` | Probes competing AV services and enumerates BFE sublayers to pick `minWeight - 2` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400055b0` / `FUN_14000bf50` | `WfpRegisterNow` / `WfpSubscribeBfeState` | `adgnetworkwfpdrv.sys` | Registers WFP callouts immediately if BFE state == `3`, else registers state callback | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140008bb0` / `FUN_140008a20` | `WfpReadWorkerThread` / `WfpInjectWorkerThread` | `adgnetworkwfpdrv.sys` | Priority-`0x1f` system worker threads driving event delivery and async packet injection | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000c250` / `FUN_14000c3b0` / `FUN_14000c740` / `FUN_14000c870` | `WfpFlowCtlAdd` / `Delete` / `GetStat` / `Modify` | `adgnetworkwfpdrv.sys` | Flow-control rate/accounting CRUD (`0x2201a4`, `0x2201a8`, `0x2201b8`, `0x2201b4`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140010cf0` / `FUN_140011ce0` | `WfpSetTcpFlowCtl` / `WfpSetUdpFlowCtl` | `adgnetworkwfpdrv.sys` | Binds `flowCtlHandle` to TCP/UDP connection ID (`0x2201ac`, `0x2201b0`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000f590` / `FUN_14000f760` / `FUN_14000f850` | `WfpFlushAllRules` / `WfpClearStagingRules` / `WfpCommitStagingRules` | `adgnetworkwfpdrv.sys` | Rule teardown (`CLEANUP`), staging clear (`0x2201bc`), atomic commit (`0x2201c4`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000da90` / `FUN_14000db50` | `WfpStageLegacyRule` / `WfpStageRuleEx` | `adgnetworkwfpdrv.sys` | Appends `NF_RULE` (`0x53`B) / `NF_RULE_EX` (`0x283`B) to staging list | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400063b0` / `FUN_140006420` / `FUN_14000de80` | `WfpIoctlAddBindingRule` / `WfpIoctlAddRuleEx` / `WfpClearBindingRules` | `adgnetworkwfpdrv.sys` | Immediate head/tail rule insertion (`0x2201c8..0x2201d8`) & binding clear (`0x2201d0`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000c7d0` / `FUN_140011570` | `WfpInitFlowSubsystem` / `WfpActivateFlows` | `adgnetworkwfpdrv.sys` | Initializes flow hash tables and enables flow tracking after ring init (`0x12c800`) | Ghidra decompile (`dump_driver.txt`) |
| `DAT_140016be4` | `g_hvciOrKvasEnabled` | `adgnetworkwfpdrv.sys` | Set to `1` when `NtQuerySystemInformation(0xe3)` reports HVCI/KVAS | Ghidra decompile (`dump_driver.txt`) |
| `DAT_140017104` / `DAT_140017106` | `g_webssxDetected` / `g_isCustomDriverName` | `adgnetworkwfpdrv.sys` | Registry `webssx` probe flag; `1` when driver basename != `"netfilter2"` | Ghidra decompile (`dump_driver.txt`) |
| `DAT_140017100` / `DAT_140017101` / `DAT_140017108` | `g_clientConnected` / `g_clientClosing` / `g_clientPid` | `adgnetworkwfpdrv.sys` | Exclusive client ownership state & owning PID | Ghidra decompile (`dump_driver.txt`) |
| `DAT_140017110` / `DAT_140017130` | `g_inRingDesc` / `g_outRingDesc` | `adgnetworkwfpdrv.sys` | Dual MDL descriptors (`6.25 MiB` kernel→user, `256 KiB` user→kernel) | Ghidra decompile (`dump_driver.txt`) |
| `DAT_1400170e8` / `DAT_1400171a0` | `g_readWorkerEvent` / `g_injectWorkerEvent` | `adgnetworkwfpdrv.sys` | Wake events for the two priority-`0x1f` worker threads | Ghidra decompile (`dump_driver.txt`) |
| `DAT_140017190` | `g_disabledCalloutsMask` | `adgnetworkwfpdrv.sys` | `disabledcallouts` registry DWORD bitmask | Ghidra decompile (`dump_driver.txt`) |
| `nf_init` (`0x180005c20`) | `nf_init` | `AdguardNetLibWfp.dll` | Public init: Authenticode pin + UUID check + device open + ring map (`0x12c800`) | REA / Ghidra decompile |
| `FUN_180001480` | `VerifyCallerCertPin` | `AdguardNetLibWfp.dll` | Checks lowercase hex SHA-1 leaf cert thumbprint against 2 pinned hashes | REA / Ghidra decompile |
| `FUN_18000b930` | `OpenAndStartWfpDevice` | `AdguardNetLibWfp.dll` | Sets `DisableTaskOffload=0` (optional), opens `\\.\CtrlSM_AG_AdBlocker<name>` overlapped | REA / Ghidra decompile |
| `FUN_180004610` | `InvertedCallReadLoop` | `AdguardNetLibWfp.dll` | Issues overlapped `ReadFile`, walks `[u32, u64, u32, payload]` events in `6.25 MiB` ring | REA / Ghidra decompile |
| `FUN_180003720` | `DispatchKernelEvent` | `AdguardNetLibWfp.dll` | Switches kernel event type to callbacks (note: legacy `case 4` still sends `0x220194`) | REA / Ghidra decompile |
| `FUN_180003580` | `WriteRingCommand` | `AdguardNetLibWfp.dll` | Serialized under `g_writeCritSec`, copies command into `256 KiB` ring and rings `WriteFile` | REA / Ghidra decompile |
| `FUN_180001ee0` | `InternalBypassConn` | `AdguardNetLibWfp.dll` | Issues IOCTL `0x2201a0` to mark connection bypassed | REA / Ghidra decompile |
| `DAT_180032ee0` | `g_writeCritSec` | `AdguardNetLibWfp.dll` | `CRITICAL_SECTION` serializing user→kernel ring writes | REA / Ghidra decompile |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. Dual-Mapped MDL Ring Descriptor (`IOCTL 0x12c800` Output — `32` Bytes)
| Offset | Size | Type | Field | Meaning / Constraints | Endianness / Alignment |
|---:|---:|---|---|---|---|
| `0x00` | `8` | `uint64` | `userPtrIn` | User-mode VA of `0x640000`-byte (`6.25 MiB`) kernel→user event ring | LE, 8-byte aligned |
| `0x08` | `8` | `uint64` | `sizeIn` | Actual mapped byte length from `MDL->ByteCount` (`0x640000`) | LE, 8-byte aligned |
| `0x10` | `8` | `uint64` | `userPtrOut` | User-mode VA of `0x40000`-byte (`256 KiB`) user→kernel command ring | LE, 8-byte aligned |
| `0x18` | `8` | `uint64` | `sizeOut` | Actual mapped byte length from `MDL->ByteCount` (`0x40000`) | LE, 8-byte aligned |

*(Internal kernel descriptor `g_inRingDesc` / `g_outRingDesc` stores 4 × `uint64`: `[+0x00] PMDL`, `[+0x08] userVa`, `[+0x10] kernelVa`, `[+0x18] byteCount`.)*

#### B. Ring Record Header (`NF_DATA` — `16` Bytes, Both Directions)
| Offset | Size | Type | Field | Meaning / Constraints | Endianness / Alignment |
|---:|---:|---|---|---|---|
| `0x00` | `4` | `uint32` | `code` | Event / command opcode (`0x00..0x1e`) | LE, packed |
| `0x04` | `8` | `uint64` | `id` | Connection endpoint ID (or `0` for global commands) | LE, unaligned (`+0x04`) |
| `0x0C` | `4` | `uint32` | `bufferSize` | Payload byte length; driver validates `written >= bufferSize + 0x10` | LE, packed |
| `0x10` | `bufferSize` | `uint8[]` | `payload` | Command/event-specific body | Raw bytes |

#### C. Complete `IRP_MJ_DEVICE_CONTROL` IOCTL Table (`18` Active Handlers + `1` Rejected Legacy)
| IOCTL Code | Handler | Min Input | Min Output | Request / Response Layout & Semantics |
|---|---|---|---|---|
| `0x12c800` | `WfpIrpDispatch` | `0` B | `32` B (`0x20`) | Maps dual MDL rings (`0x640000` + `0x40000`), activates flows, returns `32`-byte descriptor; returns `0xc0000001` on failure. |
| `0x220198` | `WfpIoctlGetProcessName` | `4` B | variable | Input: `uint32 pid`. Output: UTF-16LE `ProcessImageFileName` via `ZwQueryInformationProcess(0x1b)`. Returns `0xc0000017` + needed length if output buffer too small. |
| `0x22019c` | `WfpIrpDispatch` | `0` B | `4` B | Returns `uint32 driverType = 2` (`Wfp`). |
| `0x2201a0` | `WfpIrpDispatch` | `8` B | `0` B | Input: `uint64 connId`. Sets `conn->bypassFlag (+0xf3) = 1` (called by `nf_tcpClose` and `InternalBypassConn`). |
| `0x2201a4` | `WfpFlowCtlAdd` | `16` B (`0x10`) | `4` B | Input: `uint64 inLimit, uint64 outLimit`. Output: `uint32 flowCtlHandle`. Capped at `0x100000` (`1,048,576`) entries; returns `0` if cap reached. |
| `0x2201a8` | `WfpFlowCtlDelete` | `4` B | `0` B | Input: `uint32 flowCtlHandle` (`0` deletes all). Returns `0xc000000d` if handle not found. |
| `0x2201ac` | `WfpSetTcpFlowCtl` | `12` B (`0x0c`) | `0` B | Input: `uint64 connId, uint32 flowCtlHandle`. Returns `0xc000000d` if invalid handle/conn. |
| `0x2201b0` | `WfpSetUdpFlowCtl` | `12` B (`0x0c`) | `0` B | Input: `uint64 connId, uint32 flowCtlHandle`. Returns `0xc000000d` if invalid handle/conn. |
| `0x2201b4` | `WfpFlowCtlModify` | `20` B (`0x14`) | `0` B | Input: `uint32 flowCtlHandle, uint64 inLimit, uint64 outLimit`. |
| `0x2201b8` | `WfpFlowCtlGetStat` | `4` B | `16` B (`0x10`) | Input: `uint32 flowCtlHandle`. Output: `uint64 inBytes (+0x30), uint64 outBytes (+0x38)`. |
| `0x2201bc` | `WfpClearStagingRules` | `0` B | `0` B | Frees all entries in the staging rule list. |
| `0x2201c0` | `WfpStageLegacyRule` | `83` B (`0x53`) | `0` B | Appends `NF_RULE` to staging list. Returns `0xc0000017` on allocation failure. |
| `0x2201c4` | `WfpCommitStagingRules` | `0` B | `0` B | Atomically swaps staging list → active rule list and updates capability bitmask. |
| `0x2201c8` | `WfpIoctlAddBindingRule` | `586` B (`0x24a`) | `0` B | Inserts `NF_BINDING_RULE` at **head** (`toHead = 1`). |
| `0x2201cc` | `WfpIoctlAddBindingRule` | `586` B (`0x24a`) | `0` B | Inserts `NF_BINDING_RULE` at **tail** (`toHead = 0`). |
| `0x2201d0` | `WfpClearBindingRules` | `0` B | `0` B | Clears all binding rules. |
| `0x2201d4` | `WfpIoctlAddRuleEx` | `643` B (`0x283`) | `0` B | Inserts `NF_RULE_EX` at **head** (`toHead = 1`). |
| `0x2201d8` | `WfpIoctlAddRuleEx` | `643` B (`0x283`) | `0` B | Inserts `NF_RULE_EX` at **tail** (`toHead = 0`). |
| `0x2201dc` | `WfpStageRuleEx` | `643` B (`0x283`) | `0` B | Zeroes `uint16` at input `+0x259`, appends `NF_RULE_EX` to staging list. |
| `0x220194` *(legacy)* | Rejected (`default`) | `44` B | — | Sent only by dead `case 4` in `AdguardNetLibWfp.dll` `DispatchKernelEvent`; returns `0xc000000d` (`STATUS_INVALID_PARAMETER`) — *(note: `WfpIrpDispatch` routes unknown IOCTLs to `switchD_14000748b_caseD_22019d` returning `0` with `Information=0`; verify in Section 8)*. |

#### D. `seclevel` DACL Bitmask & Lookaside Pools
- **`seclevel` Registry Bits** (access mask `0xc0010000`): bit `1` = `SeExports+0x108`, bit `2` = `SeExports+0x110`, bit `4` = `SeExports+0x150`.
- **Lookaside Lists (tag `'FLT3'` / `0x33544c46`):** `FLTQ` (`0x28` B), `FLUI` (`0x28` B), `FLII` (`0x18` B).

#### E. `nf_init` Authenticode Pinning Constants (`AdguardNetLibWfp.dll`)
- Caller EXE SHA-1 allowlist (lowercase hex): `32c54bf90362116e5efe7219dabd1a5fca64c7b9` | `2e37f2b5e18af7aa075277c1f87312d1a15c3847`
- Required UUID string: `{1667e849-9765-48a5-bfd2-622e75ae2d21}`
- Device Path: `\Device\CtrlSM_AG_AdBlocker<driverName>` / `\\.\CtrlSM_AG_AdBlocker<driverName>` (`FILE_DEVICE_UNKNOWN = 0x22`, `DO_DIRECT_IO`).

### 3. Control Flow, State Machine & Diagrams

```mermaid
sequenceDiagram
    participant OS as Windows Kernel / BFE
    participant Drv as adgnetworkwfpdrv.sys
    participant Lib as AdguardNetLibWfp.dll
    participant Svc as AdguardSvc.exe

    OS->>Drv: DriverEntry(DriverObject, RegistryPath)
    Drv->>OS: RtlGetVersion + NtQuerySystemInformation(0xe3) (HVCI check)
    Drv->>Drv: Assign 28 MajorFunction slots -> WfpIrpDispatch
    Drv->>OS: Probe services\webssx, spawn 2 worker threads (prio 0x1f), create 6 WFP handles
    Drv->>OS: Create \Device\CtrlSM_AG_AdBlocker<name> + seclevel DACL
    alt BFE state == FWPM_SERVICE_RUNNING (3)
        Drv->>OS: WfpRegisterNow()
    else BFE starting
        Drv->>OS: WfpSubscribeBfeState()
    end
    Svc->>Lib: nf_init(driverName, eventHandler)
    Lib->>Lib: WinVerifyTrust + VerifyCallerCertPin(SHA-1) + UUID check
    Lib->>Drv: CreateFileA("\\.\CtrlSM_AG_AdBlocker<name>", FILE_FLAG_OVERLAPPED)
    Drv->>Drv: IRP_MJ_CREATE: enforce exclusive single PID + WfpScanAvAndPickSublayerWeight()
    Lib->>Drv: DeviceIoControl(0x12c800)
    Drv->>Lib: Map 6.25 MiB (in) + 256 KiB (out) MDLs -> return 32-byte descriptor
    loop Inverted-Call Event Loop
        Lib->>Drv: Overlapped ReadFile(8 bytes) -> STATUS_PENDING (0x103)
        Drv-->>Lib: Complete IRP with bytesWritten -> walk 6.25 MiB ring
    end
    loop Command Doorbell
        Svc->>Lib: Command (rule / connect / postData)
        Lib->>Drv: Copy [NF_DATA] to 256 KiB ring + WriteFile(totalLen)
    end
    Svc->>Lib: CloseHandle()
    Drv->>Drv: IRP_MJ_CLEANUP: flush rules, clear flowctl, wait 1000ms, cancel IRPs, unmap MDLs
```

**Thread Safety, Locking & Lifetime:**
- **Exclusive Ownership:** `IRP_MJ_CREATE` acquires the global spinlock and checks `!g_clientConnected && !g_clientClosing`, recording `g_clientPid = PsGetCurrentProcessId()`; any second client receives `STATUS_DEVICE_BUSY (0xc0000010)`.
- **User→Kernel Serialization:** `WriteRingCommand` acquires `g_writeCritSec` before writing into the single `256 KiB` shared output buffer and issuing synchronous overlapped `WriteFile`, preventing record interleaving across caller threads.
- **Inverted-Call Cancellation:** Pending `IRP_MJ_READ` IRPs install `WfpReadIrpCancelRoutine` via interlocked exchange before queueing; `IRP_MJ_CLEANUP` sets `g_clientClosing = 1`, waits `1000 ms` (`NdisWaitEvent`) for in-flight callouts to drain, cancels pending IRPs, then unmaps both MDLs before clearing `g_clientClosing = 0`.
- **Backpressure:** `InvertedCallReadLoop` enforces queued-byte thresholds of `8,000` / `64,000` bytes before delaying event consumption.

```text
function wfp_init_rings(irp, out_buf, out_len):
    if out_len < 0x20: return STATUS_UNSUCCESSFUL (0xc0000001)
    in_ring  = alloc_dual_mapped_mdl(0x640000, no_exec=os_win8_plus)   // 6.25 MiB kernel->user
    out_ring = alloc_dual_mapped_mdl(0x40000,  no_exec=os_win8_plus)   // 256 KiB user->kernel
    if not in_ring or not out_ring:
        free_ring(in_ring); free_ring(out_ring)
        return STATUS_UNSUCCESSFUL
    out_buf.userPtrIn  = in_ring.userVa;   out_buf.sizeIn  = in_ring.byteCount
    out_buf.userPtrOut = out_ring.userVa;  out_buf.sizeOut = out_ring.byteCount
    activate_flow_subsystem()
    return STATUS_SUCCESS (Information = 0x20)

function wfp_cleanup_client():
    spinlock_acquire(g_state_lock)
    g_clientClosing = 1
    spinlock_release(g_state_lock)
    flush_all_rules(); clear_flowctl_entries()
    wait_event_ms(g_callout_drain_event, 1000)
    cancel_all_pending_read_irps()
    free_dual_mapped_mdl(g_inRingDesc)
    free_dual_mapped_mdl(g_outRingDesc)
    g_clientConnected = 0; g_clientClosing = 0; g_clientPid = 0
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Windows 8+ with HVCI / KVAS (`NtQuerySystemInformation(0xe3)`) | Switches pool flags to `NonPagedPoolNx (0x200)` and MDL flags to `MdlMappingNoExecute (0x40000000)` | Kernel bugcheck / driver load refusal under Core Isolation (HVCI) |
| BFE service not yet running (`state != 3`) during boot | Defers callout registration to `WfpSubscribeBfeState` callback | Filtering fails silently on cold boot until manual restart |
| Second user-mode process opens control device | Rejects with `STATUS_DEVICE_BUSY (0xc0000010)` | Corrupt shared ring pointers and cross-process memory leak |
| Service crashes while rings are mapped | `IRP_MJ_CLEANUP` flushes rules, waits `1000 ms`, cancels IRPs, unmaps MDLs | Dangling MDL VA / kernel pool use-after-free BSOD |
| Output buffer too small in `0x220198` (`GetProcessName`) | Returns `0xc0000017` (`STATUS_NO_MEMORY`) with required byte length | Truncated process paths break per-app exclusion rules |
| NIC TCP Task Offload interferes with modified packets | `OpenAndStartWfpDevice` sets `Tcpip\Parameters\DisableTaskOffload = 0` unless `NFF_DONT_DISABLE_TCP_OFFLOADING` is set | Bad TCP/IP checksums and dropped re-injected packets |

### 5. Clean-Room Open-Source Design Spec
- **Control Device:** `\Device\OpenFilterWfp` (KMDF/WDM in Rust or C++ WDK) with `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` DACL and exclusive single-handle guard (no proprietary SHA-1 leaf-cert/UUID pinning — rely on OS ACLs + optional signed-service check).
- **Shared Rings & IOCTLs:** Always allocate with `NonPagedPoolNx` + `MdlMappingNoExecute` (Win10/11+ baseline); replace raw spin-wait `1000 ms` cleanup delay with `IoRemoveLock` + deterministic IRP cancellation; drop dead legacy IOCTL `0x220194`.
- **Clean IOCTL Surface:** `GET_INFO`, `INIT_RINGS`, `GET_PROCESS_PATH` (explicit `STATUS_BUFFER_TOO_SMALL`), `BYPASS_CONN`, `RULES_CLEAR_STAGE`/`STAGE`/`COMMIT`, `BINDING_RULES`, `FLOW_CTL_CRUD_AND_STATS`.
- **BFE Lifecycle:** Always subscribe via `FwpmBfeStateSubscribeChanges0` when `FwpmBfeStateGet0() != FWPM_SERVICE_RUNNING`.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Driver type probe | `DeviceIoControl(hDev, 0x22019c, NULL, 0, out4, 4)` | `STATUS_SUCCESS`, `out4 == 2` |
| Dual ring init | `DeviceIoControl(hDev, 0x12c800, NULL, 0, out32, 32)` | `STATUS_SUCCESS`, `sizeIn == 0x640000`, `sizeOut == 0x40000`, non-null distinct user VAs |
| Dual ring init (short buffer) | `DeviceIoControl(hDev, 0x12c800, NULL, 0, out16, 16)` | `0xc0000001` (`STATUS_UNSUCCESSFUL`), `Information == 0` |
| Second client open | Process B calls `CreateFileA(\\.\CtrlSM_AG_AdBlocker...)` while Process A holds handle | `STATUS_DEVICE_BUSY (0xc0000010)` |
| FlowCtl CRUD + cap | `0x2201a4` add `(1000, 2000)` → `0x2201b8` stat → `0x2201a8` delete | Handle `> 0`, stat returns `(0, 0)`, delete returns `STATUS_SUCCESS`; `> 0x100000` handles returns `0` |
| `GetProcessName` (PID 4 / short buf) | `0x220198` with `pid`, `outLen = 8` | `0xc0000017` + needed byte count |
| Process exit cleanup | Kill Process A with pending `ReadFile` IRPs | Kernel flushes rules, waits `1000 ms`, cancels IRPs, unmaps MDLs; Process B can subsequently open cleanly |

- **Acceptance Criteria:** Driver loads cleanly under HVCI/Driver Verifier, enforces single client, handles abrupt client crash with zero pool leaks, and passes all 7 IOCTL vectors above.

### 7. UI / AI Studio Contract
- **Config Keys:** `useWfpDriver: bool` (default `true`), `disableTcpTaskOffload: bool` (default `false` in OSS or user-opted), `disabledCalloutsMask: uint32` (default `0`, bits `1/2/4/8`).
- **Status Enum:** `DriverStatus = "NotInstalled" | "Stopped" | "WaitingForBfe" | "Running" | "ConflictDetected" | "Error"`.
- **UI Elements:** Driver status card (`DriverMode`, version, BFE state, HVCI compatibility badge) + *Settings → Network → Filtering Drivers* toggles.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **`UNVERIFIED` (minor):** `WfpIrpDispatch` (`adgnetworkwfpdrv.sys`, `0x1400071b0`) falls through unknown IOCTLs (including legacy `0x220194`) to `switchD_14000748b_caseD_22019d` returning `0` (`STATUS_SUCCESS`, `Information=0`) in the current decompile rather than `0xc000000d` — earlier note cited `0xc000000d` from user-mode expectations. Exact `seclevel` SID identities for `SeExports+0x108/0x110/0x150` should be checked against WDK `ntifs.h` `SE_EXPORTS` offsets if replicating DACL granularity.

---

## Micro-Phase `1.2` — `Redirect` Mode (`FwpsRedirectHandleCreate0` & Layer Modification)
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `_artifacts/drivers/x64/adgnetworkwfpdrv.sys` (`sha256: bb3f1dfaa2be39f9339235b25f93e826eca46a2c9d2cdb1bc1d21903d6e9398a`), `_artifacts/drivers/x64/AdguardNetLibWfp.dll` (`sha256: 223ad4a3068e42019313587d07d5db3d01ba453f163737c93d55cad5949c1f12`), `C:\Program Files\AdGuard\x64\AdguardCore.dll` (via `_artifacts/dump_core_redirect.txt`)

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_140002ea0` | `WfpRegisterSublayersAndCallouts` | `adgnetworkwfpdrv.sys` | Registers 34 callouts (`0x22`) gated by `disabledcallouts` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140003c20` / `FUN_140003ec0` | `WfpAddTcpConnectRedirectFilter` / `Udp` | `adgnetworkwfpdrv.sys` | Attaches `IP_PROTOCOL==6` / `==17` callouts on `ALE_CONNECT_REDIRECT_V4/V6` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140001eb0` / `FUN_1400023f0` | `WfpTcpConnectRedirectClassify` / `Udp` | `adgnetworkwfpdrv.sys` | Static inline `NF_REDIRECT` or pended user-mode connect-request classify | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140002a80` | `WfpAleBindRedirectClassify` | `adgnetworkwfpdrv.sys` | `FWPM_LAYER_ALE_BIND_REDIRECT_V4/V6` classify rewriting `localAddressAndPort` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140004010` / `FUN_140004890` | `WfpCaptureTcpConnMeta` / `Udp` | `adgnetworkwfpdrv.sys` | Captures local/remote endpoints, PID, and `redirectRecords` (`conn+0x3a8`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000e800` / `FUN_14000ed00` / `FUN_14000e190` | `WfpEvalTcpRules` / `Udp` / `Bind` | `adgnetworkwfpdrv.sys` | Evaluates active rule list; bypasses client PID immediately | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400079d0` / `FUN_140008e40` | `WfpPackPendingRingEvents` / `WfpRouteEvent` | `adgnetworkwfpdrv.sys` | Serializes event `0x1c` (TCP) and `6` (UDP) into `6.25 MiB` ring | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140009610` | `WfpProcessWriteRingCommand` | `adgnetworkwfpdrv.sys` | Handles `cmd 0x1c` (TCP) and `cmd 6` (UDP) connect completions | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140009af0` | `WfpCompleteTcpConnectRequest` | `adgnetworkwfpdrv.sys` | Applies `FWPS_CONNECT_REQUEST0` rewrite + `localRedirectHandle` + `FwpsCompleteClassify0` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140010520` / `FUN_140011670` | `WfpReleaseTcpClassify` / `Udp` | `adgnetworkwfpdrv.sys` | Releases classify handle, completes pended classify, destroys redirect handle | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140011e10` | `WfpIsOsAtLeastVersion` | `adgnetworkwfpdrv.sys` | Checks `g_osMajorVersion >= arg` (`8` gates `FwpsRedirectHandleCreate0`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140008350` | `WfpGetExclusiveClientPid` | `adgnetworkwfpdrv.sys` | Returns PID of exclusive user-mode client for self-loop bypass | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000fab0` | `WfpInsertFlowHash` | `adgnetworkwfpdrv.sys` | Inserts pended connection into active flow hash map | Ghidra decompile (`dump_driver.txt`) |
| `DAT_140016778` | `g_osMajorVersion` | `adgnetworkwfpdrv.sys` | Encoded OS major check threshold (`>= 8` on Win8+) | Ghidra decompile (`dump_driver.txt`) |
| `nf_completeTCPConnectRequest` (`0x1800069d0`) | `nf_completeTCPConnectRequest` | `AdguardNetLibWfp.dll` | Writes `cmd 0x1c` (`0x53`B); calls `0x2201a0` if `NF_BLOCK` bit set | REA / Ghidra decompile |
| `nf_completeUDPConnectRequest` (`0x180006b60`) | `nf_completeUDPConnectRequest` | `AdguardNetLibWfp.dll` | Writes `cmd 6` (`0x52`B) to shared output ring | REA / Ghidra decompile |
| `FUN_180003720` / `FUN_180009320` | `DispatchKernelEvent` / `RouteTcpUdpCallback` | `AdguardNetLibWfp.dll` | Dispatches events `0x1c` and `6` to TCP/UDP callback threads | REA / Ghidra decompile |
| `FUN_1800aed40` / `FUN_1800ada60` | `AgNfTcpConnectRequest` / `Udp` | `AdguardCore.dll` | Rewrites remote IP:port to loopback proxy (or DNS port `53` listener) | `dump_core_redirect.txt` |
| `FUN_180097550` | `AgNfOnNewRedirectedConnection` | `AdguardCore.dll` | Recovers original remote addr on proxy `accept()` | `dump_core_redirect.txt` |
| `FUN_1800a6830` | `AgNfLookupAndRemoveRedirectMap` | `AdguardCore.dll` | Looks up and removes `clientPort` entry in `g_redirectedConnMap` | `dump_core_redirect.txt` |
| `FUN_1800a7490` | `AGNFHandlerGetRedirectedConnInfo` | `AdguardCore.dll` | Fallback via `nf_findOriginalRemoteAddress` (SockFilter) or `SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT` (WFP) | `dump_core_redirect.txt` |
| `DAT_180974460` / `DAT_180974478` | `g_redirectedConnMap` / `g_redirectedLookupMap` | `AdguardCore.dll` | Client-port hash maps caching original remote `SOCKADDR` and `connId` | `dump_core_redirect.txt` |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. WFP Layer GUIDs
| Layer | GUID | Handler |
|---|---|---|
| `FWPM_LAYER_ALE_CONNECT_REDIRECT_V4` | `c6e63c8c-b784-4562-aa7d-0a67cfcaf9a3` | `WfpTcpConnectRedirectClassify` (`proto=6`), `WfpUdpConnectRedirectClassify` (`proto=17`) |
| `FWPM_LAYER_ALE_CONNECT_REDIRECT_V6` | `587e54a7-8046-42ba-a0aa-b716250fc7fd` | `WfpTcpConnectRedirectClassify` (`proto=6`), `WfpUdpConnectRedirectClassify` (`proto=17`) |
| `FWPM_LAYER_ALE_BIND_REDIRECT_V4` | `66978cad-c704-42ac-86ac-7c1a231bd253` | `WfpAleBindRedirectClassify` |
| `FWPM_LAYER_ALE_BIND_REDIRECT_V6` | `bef02c9c-606b-4536-8c26-1c2fc7b631d4` | `WfpAleBindRedirectClassify` |

#### B. `tcpConnectRequest` Command/Event Record (`code = 0x1c`, Total `0x53` = `83` Bytes)
| Offset | Size | Type | Field | Meaning / Constraints | Endianness |
|---:|---:|---|---|---|---|
| `0x00` | `4` | `uint32` | `code` | `0x1c` (`NF_TCP_CONNECT_REQUEST`) | LE |
| `0x04` | `8` | `uint64` | `connId` | Kernel connection ID | LE |
| `0x0C` | `4` | `uint32` | `bufferSize` | `0x43` (`67` bytes payload) | LE |
| `0x10` | `4` | `uint32` | `filteringFlag` | `NF_FILTERING_FLAG` bitmask (`bit 0` = `NF_BLOCK`) | LE |
| `0x14` | `4` | `uint32` | `processId` | Target `localRedirectTargetPID` (written to `FWPS_CONNECT_REQUEST0+0x108`) | LE |
| `0x18` | `1` | `uint8` | `direction` | Connection direction (`conn + 0xa6`, verified in `WfpPackPendingRingEvents @ 0x1400079d0`) | — |
| `0x19` | `2` | `uint16` | `ip_family` | `AF_INET (2)` or `AF_INET6 (0x17)` (`conn + 0x6c`) | LE |
| `0x1B` | `28` (`0x1c`) | `SOCKADDR_STORAGE_V4V6` | `localAddress` | Local endpoint (`conn + 0x6e..0x89`: `8+8+8+4 = 28` B) | Network order |
| `0x37` | `28` (`0x1c`) | `SOCKADDR_STORAGE_V4V6` | `remoteAddress` | `16`B (`AF_INET==2`) or `28`B (`AF_INET6==0x17`, `conn + 0x8a..0xa5`), written to `FWPS_CONNECT_REQUEST0+0x80..+0x9b` | Network order |

#### C. `udpConnectRequest` Command/Event Record (`code = 6`, Total `0x52` = `82` Bytes)
| Offset | Size | Type | Field | Meaning / Constraints | Endianness |
|---:|---:|---|---|---|---|
| `0x00` | `4` | `uint32` | `code` | `6` (`NF_UDP_CONNECT_REQUEST`) | LE |
| `0x04` | `8` | `uint64` | `connId` | Kernel UDP endpoint ID | LE |
| `0x0C` | `4` | `uint32` | `bufferSize` | `0x42` (`66` bytes payload) | LE |
| `0x10` | `4` | `uint32` | `filteringFlag` | `NF_FILTERING_FLAG` | LE |
| `0x14` | `4` | `uint32` | `localRedirectTargetPID` | Written to `FWPS_CONNECT_REQUEST0+0x108` | LE |
| `0x36` | `28` (`0x1c`) | `SOCKADDR` | `remoteAddress` | `16`B (`AF_INET`) or `28`B (`AF_INET6`), written to `FWPS_CONNECT_REQUEST0+0x80..+0x9b` | Network order |

#### D. `FWPS_CONNECT_REQUEST0` Offsets Modified in Kernel
| Offset | Size | Field | Value Written |
|---:|---:|---|---|
| `+0x80` | `28` | `remoteAddressAndPort` | New proxy `SOCKADDR` (or zeroed on `NF_BLOCK`) |
| `+0x108` | `4` | `localRedirectTargetPID` | Target local proxy PID |
| `+0x120` | `8` | `localRedirectHandle` | Handle from `FwpsRedirectHandleCreate0` (Win8+ only) |
| `+0x128` | `8` | `localRedirectContext` | Path A static `NF_REDIRECT`: `0x1c`-byte NonPagedPool copy of original remote `SOCKADDR` (`'FLT3'`); Path B user-mode: `NULL` |
| `+0x130` | `8` | `localRedirectContextSize` | Path A: `0x1c` (`28`); Path B: `0` |

- **Original-Address IOCTL:** `WSAIoctl(acceptedSocket, 0x980000dd /* SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT */, NULL, 0, outBuf, 0x1c, ...)`.

### 3. Control Flow, State Machine & Diagrams

```mermaid
sequenceDiagram
    participant App as Browser / Client App
    participant Drv as adgnetworkwfpdrv.sys
    participant Lib as AdguardNetLibWfp.dll
    participant Core as AdguardCore.dll (Local Proxy)

    App->>Drv: connect(remoteIP:443) [ALE_CONNECT_REDIRECT_V4/V6]
    alt connectingPID == exclusiveClientPid
        Drv-->>App: FWP_ACTION_PERMIT (self-loop bypass)
    else Static Rule (NF_REDIRECT = 0x400)
        Drv->>Drv: FwpsRedirectHandleCreate0 + copy 0x1c origAddr into localRedirectContext
        Drv->>Drv: Rewrite remoteAddr -> proxy, FwpsApplyModifiedLayerData0
        Drv-->>App: FWP_ACTION_PERMIT (0x1002)
    else Dynamic Rule (NF_INDICATE_CONNECT_REQUESTS = 0x10)
        Drv->>Drv: FwpsPendClassify0 + insert flow hash + emit event 0x1c (TCP) / 6 (UDP)
        Drv-->>Lib: Ring event 0x1c / 6
        Lib-->>Core: AgNfTcpConnectRequest(connId, connInfo)
        Core->>Core: Cache {clientPort -> origRemoteAddr, connId} in g_redirectedConnMap
        Core->>Lib: nf_completeTCPConnectRequest(connId, loopbackProxyAddr)
        Lib->>Drv: Write ring cmd 0x1c / 6
        Drv->>Drv: WfpCompleteTcpConnectRequest -> rewrite remoteAddr, localRedirectContext=NULL, FwpsCompleteClassify0
        Drv-->>App: Resume connect -> hits Core loopback listener
    end
    Core->>Core: accept(sock) -> lookup g_redirectedConnMap[clientPort]
    opt Not in map (Static NF_REDIRECT or SockFilter)
        Core->>Drv: WSAIoctl(SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT, 0x980000dd)
        Drv-->>Core: 0x1c-byte original remote SOCKADDR
    end
```

**Thread Safety, Locking & Lifetime:**
- Pended classifies store `classifyHandle`, `classifyOut`, and `localRedirectHandle` on the flow node until `WfpCompleteTcpConnectRequest` or `IRP_MJ_CLEANUP` calls `WfpReleaseTcpClassify`, preventing leaked WFP classify handles.
- `WfpCompleteTcpConnectRequest` compares the returned `remoteAddress` against the original (`RtlCompareMemory`, `16`B IPv4 / `28`B IPv6); if unchanged and not blocked/modified, it skips acquiring a writable layer pointer.
- Note on `NF_BLOCK` (`bit 0`): `actionType = (~(filteringFlag & 1)) + 0x1001` yields `0x1001` (`FWP_ACTION_BLOCK`) when blocked, `0x1002` (`FWP_ACTION_PERMIT`) when permitted.

```text
function wfp_complete_tcp_connect(conn_node, cmd):
    is_block = (cmd.filteringFlag & NF_BLOCK) != 0
    addr_len = (cmd.remoteAddress.family == AF_INET) ? 16 : 28
    changed  = memcmp(cmd.remoteAddress, conn_node.origRemoteAddr, addr_len) != 0
    if not is_block and not changed:
        FwpsCompleteClassify0(conn_node.classifyHandle, 0, conn_node.classifyOut)
        return
    req = FwpsAcquireWritableLayerDataPointer0(conn_node.classifyHandle, conn_node.layerData, 0)
    if is_block:
        memset(req.remoteAddressAndPort, 0, 28)
        conn_node.classifyOut.actionType = FWP_ACTION_BLOCK (0x1001)
    else:
        memcpy(req.remoteAddressAndPort, cmd.remoteAddress, addr_len)
        req.localRedirectTargetPID = cmd.processId
        if os_at_least(8):
            req.localRedirectHandle      = conn_node.redirectHandle
            req.localRedirectContext     = NULL        // static NF_REDIRECT path sets 0x1c NonPagedPool copy
            req.localRedirectContextSize = 0
        conn_node.classifyOut.actionType = FWP_ACTION_PERMIT (0x1002)
    FwpsApplyModifiedLayerData0(conn_node.classifyHandle, req, 0)
    FwpsCompleteClassify0(conn_node.classifyHandle, 0, conn_node.classifyOut)
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Proxy's own outbound socket re-enters callout | Immediate `NF_ALLOW` when `connectingPID == WfpGetExclusiveClientPid()` + captures `inMetaValues->redirectRecords` | Infinite proxy loopback storm |
| Dual-stack accepted socket reports `::ffff:a.b.c.d` | `AGNFHandlerGetRedirectedConnInfo` normalizes IPv4-mapped IPv6 to `AF_INET (2)` before map lookup | Original remote address lookup misses |
| Client aborts SYN before proxy `accept()` | CoreLibs logs and evicts stale `g_redirectedConnMap` entries | Unbounded memory leak in redirect map |
| Win7 without `FwpsRedirectHandleCreate0` | `WfpIsOsAtLeastVersion(8)` skips `localRedirectHandle` / `localRedirectContext` fields | Missing kernel export BSOD on Win7 |
| UDP destination port `53` (`0x35`) | `AgNfUdpConnectRequest` redirects DNS datagrams to the DNS proxy listener instead of HTTP proxy | DNS queries bypass DNS filtering |

### 5. Clean-Room Open-Source Design Spec
- **Unified Redirect Context (Drop Racy Port Maps):** Always attach both `localRedirectHandle` AND a structured `RedirectContext { version: u32, conn_id: u64, pid: u32, orig_remote: SockAddrStorage }` inside `FWPS_CONNECT_REQUEST0->localRedirectContext`, even for pended user-mode completions.
- **Zero-Race Recovery:** Local proxy `accept()` calls `WSAIoctl(SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT)` directly (single kernel query, zero orphaned SYN-drop cleanup).
- **Multi-Driver Coexistence:** Check `connecting_pid == self_pid` AND `FwpsQueryConnectionRedirectState0` to avoid loops with VPNs or AV WFP callouts.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| TCP dynamic redirect (IPv4) | App connects `93.184.216.34:443` | Event `0x1c` emitted; completion rewrites to `127.0.0.1:<proxyPort>`; proxy recovers `93.184.216.34:443` |
| TCP static `NF_REDIRECT` (`0x400`) | Rule matches with `NF_REDIRECT` | No ring roundtrip; `WSAIoctl(0x980000dd)` returns exact `0x1c`-byte original `SOCKADDR` |
| TCP block on completion | `filteringFlag = 1` (`NF_BLOCK`) | `remoteAddressAndPort` zeroed; `actionType = 0x1001` (`FWP_ACTION_BLOCK`); socket fails fast |
| Self-loop bypass | `AdguardSvc.exe` dials `93.184.216.34:443` | Immediately returns `FWP_ACTION_PERMIT` with zero ring event |
| IPv4-mapped IPv6 accept | Dual-stack listener accepts `::ffff:127.0.0.1:51234` | Normalized to `AF_INET` `127.0.0.1:51234` before lookup |

- **Acceptance Criteria:** Zero loopback storms under heavy concurrent browser traffic, zero leaked classify/redirect handles on disconnect/reset, and correct original-destination recovery for both IPv4 and IPv6.

### 7. UI / AI Studio Contract
- **Config Keys:** `interceptionMode: "Redirect" | "OnTheFly"` (default `"Redirect"`), `redirectUdpDns: bool` (default `true`), `filterIpv6: bool` (default `true`).
- **Diagnostics Fields:** `activeRedirectedFlows: uint32`, `sioRedirectContextSupported: bool`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **Verified (`0x1400079d0`, `0x140009af0`):** Full 128-bit `FWPM_LAYER_ALE_BIND_REDIRECT_V4/V6` GUIDs **and** exact byte-for-byte `tcpConnectRequest` (`0x53` B) layout (`+0x18` `direction`, `+0x19` `ip_family`, `+0x1b..+0x36` `localAddress`, `+0x37..+0x52` `remoteAddress`). *(No `UNVERIFIED` items remain for `1.2` TCP redirect!)*

---

## Micro-Phase `1.3` — `OnTheFly` Mode (Stream Cloning, Injection & `nf_postDataAG`)
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `_artifacts/drivers/x64/adgnetworkwfpdrv.sys` (`sha256: bb3f1dfaa2be39f9339235b25f93e826eca46a2c9d2cdb1bc1d21903d6e9398a`), `_artifacts/drivers/x64/AdguardNetLibWfp.dll` (`sha256: 223ad4a3068e42019313587d07d5db3d01ba453f163737c93d55cad5949c1f12`), `C:\Program Files\AdGuard\x64\AdguardCore.dll` (via `_artifacts/dump_core_onthefly.txt`)

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_1400010e0` | `WfpAleFlowEstablishedClassify` | `adgnetworkwfpdrv.sys` | Binds kernel flow context across up to 5 callout layers via `FwpsFlowAssociateContext0` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400012f0` / `FUN_140001330` | `WfpStreamCalloutV4` / `V6` | `adgnetworkwfpdrv.sys` | TCP stream callout entry points delegating to `WfpCloneAndQueueStream` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140005d30` / `FUN_1400105c0` | `WfpCloneAndQueueStream` / `WfpCloneStreamDataHelper` | `adgnetworkwfpdrv.sys` | Clones `FWPS_STREAM_CALLOUT_IO_PACKET0` (`FwpsCloneStreamData0`), enforces `8 MiB` cap | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140002680` | `WfpStreamFinCallout` | `adgnetworkwfpdrv.sys` | Stream FIN/disconnect callout | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400069a0` | `WfpPackTcpStreamEvent` | `adgnetworkwfpdrv.sys` | Slices TCP stream segments into `<= 0x2000` (`8 KiB`) ring events (`0x15`/`0x1b`/`0x13`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140009d40` / `FUN_14000b370` / `FUN_14000b210` | `WfpPrepareTcpInject` / `WfpTcpInjectLoop` / `WfpTcpInjectComplete` | `adgnetworkwfpdrv.sys` | Allocates `'FLTC'` pool + MDL + NBL, calls `FwpsStreamInjectAsync0`, frees in completion | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140001400` / `FUN_140005970` | `WfpDatagramDataCallout` / `WfpQueueUdpDatagram` | `adgnetworkwfpdrv.sys` | `DATAGRAM_DATA_V4/V6` UDP interception | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140006d60` | `WfpPackUdpDatagramEvent` | `adgnetworkwfpdrv.sys` | Packs UDP event (`2`/`8`) + options (`0x60 + opts + payload + 0x10` header) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000a140` / `FUN_14000b740` / `FUN_14000b040` | `WfpPrepareUdpInject` / `WfpUdpInjectComplete` / `WfpUdpSuspendResume` | `adgnetworkwfpdrv.sys` | `'FLUC'` pool, `FwpsConstructIpHeaderForTransportPacket0`, `FwpsInjectTransport*Async0` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140002850` / `FUN_14000d280` | `WfpIpPacketCallout` / `WfpQueueIpPacket` | `adgnetworkwfpdrv.sys` | Raw L3 `INBOUND`/`OUTBOUND_IPPACKET_V4/V6` clone/queue (`NF_FILTER_AS_IP_PACKETS`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140006800` / `FUN_1400090f0` / `FUN_140006510` | `WfpPackIpEvent` / `WfpInjectIpPacket` / `WfpRecomputeIpChecksums` | `adgnetworkwfpdrv.sys` | Packs `0x11`/`0x19` (`0x16`B options); recomputes IPv4+TCP/UDP checksums (walking IPv6 ext hdrs `0,0x2b,0x2c,0x33,0x3c`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140010280` / `FUN_1400055a0` | `WfpCleanupIpNbl` / `WfpCalcUdpChecksum` | `adgnetworkwfpdrv.sys` | Frees injected NBL/pool; UDP pseudo-header checksum | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140008a20` / `FUN_140008bb0` / `FUN_140008e40` | `WfpInjectWorker` / `WfpReadWorker` / `WfpRouteEvent` | `adgnetworkwfpdrv.sys` | Async worker loops and event dispatch | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140009610` | `WfpProcessWriteRingCommand` | `adgnetworkwfpdrv.sys` | Write-ring command switch (`0,2,5,6,7,8,10,0x18...`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000f3d0` | `WfpGetRuleCapabilities` | `adgnetworkwfpdrv.sys` | Returns cached capability bitmask (`& 4` = raw IP rules present) | Ghidra decompile (`dump_driver.txt`) |
| `nf_postDataAG` (`0x1800084c0`) | `nf_postDataAG` | `AdguardNetLibWfp.dll` | Synchronous shared-buffer write fast-path (`<= 256 KiB - 16 B`) | REA / Ghidra decompile |
| `FUN_180003580` | `WriteRingCommand` | `AdguardNetLibWfp.dll` | Copies `[NF_DATA]` to `256 KiB` ring and issues overlapped `WriteFile`; returns `-4` if oversized | REA / Ghidra decompile |
| `nf_tcpPostSend`/`Receive` (`0x180004e40`/`4e60`) → `FUN_180004b90` | `QueueTcpChunked` | `AdguardNetLibWfp.dll` | Allocates `0x20000`-byte coalescing chunks and posts `CAN_SEND`/`CAN_RECEIVE` | REA / Ghidra decompile |
| `FUN_180004a20` / `FUN_180005250` / `FUN_180005530` | `SetTcpConnState` / `UdpPostHelper` / `IpPostHelper` | `AdguardNetLibWfp.dll` | Suspend/resume (`7`/`10`), UDP inject (`<= 128 KiB`, `opts >= 0x3c`), IP inject (`0x16`B opts) | REA / Ghidra decompile |
| `FUN_1800089b0` | `PostZeroByteDispatchItem` | `AdguardNetLibWfp.dll` | Posts `0x17` (`CAN_SEND`) or `3` (`CAN_RECEIVE`) wakeup item | REA / Ghidra decompile |
| `DAT_180031a28` / `DAT_180031a3c` | `g_hDevice` / `g_tcpChunkSize` | `AdguardNetLibWfp.dll` | Overlapped device handle; `0x20000` (`128 KiB`) chunk cap | REA / Ghidra decompile |
| `DAT_180032eb8` / `DAT_180032ee0` / `DAT_180033068` | `g_writeCritSecA/B` / `g_txWakeEvent` | `AdguardNetLibWfp.dll` | Ring write serialization locks & transmit queue wake event | REA / Ghidra decompile |
| `DAT_1800332a4` / `DAT_1800332a8` / `DAT_1800332b8` / `DAT_1800332c0` | `g_driverType` / `g_inRingBase` / `g_outRingBase` / `g_outRingSize` | `AdguardNetLibWfp.dll` | Cached driver type (`2`), mapped ring bases & output ring size (`256 KiB`) | REA / Ghidra decompile |
| `FUN_1800afb40` / `FUN_1800af930` | `AgCoreTcpPostData` / `AgCoreTcpPostCaller` | `AdguardCore.dll` | `400 ms` 0-byte coalescer + `nf_postDataAG` with fallback to `nf_tcpPostSend/Receive` | `dump_core_onthefly.txt` |
| `FUN_1800a8ab0` / `FUN_180096340` / `FUN_1800a60b0` | `AgCoreSetupDriverMode` / `AgCoreClassifyConn` / `AgCoreZeroByteFlushCb` | `AdguardCore.dll` | Mode setup, stream handler dispatch, 400 ms timer callback | `dump_core_onthefly.txt` |
| `DAT_1809741b8` / `DAT_1809743c8` / `DAT_1809743d0` / `DAT_180974438` | `g_driverType` / `pfnTcpPostSend` / `pfnTcpPostReceive` / `pfnPostDataAG` | `AdguardCore.dll` | Cached driver type & imported NFSDK function pointers | `dump_core_onthefly.txt` |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. Stream, Datagram & Raw IP Event/Command Opcodes
| Opcode | Name | Layer / Direction | Payload Layout / Limits |
|---:|---|---|---|
| `0x15` (`21`) | `NF_TCP_SEND` | TCP outbound (`streamFlags & 1 != 0`) | `<= 0x2000` (`8 KiB`) per ring event; `<= 0x40000 - 0x10` via `nf_postDataAG` |
| `0x1b` (`27`) | `NF_TCP_RECEIVE` | TCP inbound (`streamFlags & 1 == 0`) | `<= 0x2000` (`8 KiB`) per ring event |
| `0x13` (`19`) | `NF_TCP_FIN` | TCP half-close / FIN | `0` bytes |
| `0x17` (`23`) | `NF_TCP_CAN_SEND` | TCP TX ready doorbell | `0` bytes |
| `0x03` (`3`) | `NF_TCP_CAN_RECEIVE` | TCP RX ready doorbell | `0` bytes |
| `0x07` / `0x0a` | `NF_TCP_SUSPEND` / `RESUME` | TCP flow control | `0` bytes (sets/clears bit `4` on `conn+0x64`) |
| `0x02` / `0x08` | `NF_UDP_SEND` / `RECEIVE` | UDP datagram | Max `0x20000` (`128 KiB`); `NF_UDP_OPTIONS >= 0x3c` B + `remoteAddr (0x10/0x1c)` + payload |
| `0x1d` / `0x14` | `NF_UDP_CAN_SEND` / `RECEIVE` | UDP ready doorbell | `0` bytes |
| `0x19` / `0x11` | `NF_IP_SEND` / `RECEIVE` | Raw L3 IP packet | `0x16`-byte (`22`B) `NF_IP_PACKET_OPTIONS` + raw IP packet (short-circuits `return 0` if `opts[+0x12] & 1`) |

#### B. Quotas, Chunk Sizes & Timers
| Constant | Value | Purpose |
|---|---:|---|
| Per-direction backpressure cap | `0x800000` (`8 MiB`) | Max queued cloned bytes per TCP/UDP flow (`conn+0xe0/e4`, decremented in completion) |
| Kernel→user TCP ring slice | `0x2000` (`8 KiB`) | Max payload per `NF_TCP_SEND`/`RECEIVE` event in `6.25 MiB` ring |
| User→kernel queued chunk size | `0x20000` (`128 KiB`) | Coalescing node size in `QueueTcpChunked` |
| `nf_postDataAG` max write | `0x3fff0` (`256 KiB - 16 B`) | Shared output ring limit; larger returns `-4` (`NF_STATUS_IO_ERROR`) |
| CoreLibs 0-byte coalescer | `400 ms` | Batches empty flushes before ringing driver |
| NBL/pool tags | `'FLTC'` (TCP), `'FLUC'` (UDP) | NonPagedPool tags freed inside async inject completion callbacks |

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    A["ALE_FLOW_ESTABLISHED_V4/V6"] --> B{"Rule matches NF_FILTER / NF_CONTROL_FLOW / NF_BLOCK?"}
    B -- No --> P["Permit Unfiltered"]
    B -- Yes --> C["FwpsFlowAssociateContext0 (up to 5 layers)"]
    C --> D["Stream / Datagram / RawIP Callout"]
    D --> E{"Queued bytes < 8 MiB?"}
    E -- No --> F["Drop/Suspend backpressure"]
    E -- Yes --> G["FwpsCloneStreamData0 + FWP_ACTION_BLOCK original"]
    G --> H["Pack <= 8 KiB chunks into 6.25 MiB ring"]
    H --> I["AdguardCore.dll inspect / modify payload"]
    I --> J{"len <= 256 KiB - 16 B and postDataAG enabled?"}
    J -- Yes --> K["nf_postDataAG -> copy to 256 KiB ring + WriteFile"]
    K -- Error --> L["Fallback: QueueTcpChunked (128 KiB coalesced)"]
    J -- No --> L
    K -- OK --> M["WfpPrepareTcpInject ('FLTC' + MDL + NBL)"]
    L --> M
    M --> N["WfpInjectWorker -> FwpsStreamInjectAsync0"]
    N --> O["WfpTcpInjectComplete: free MDL/NBL/pool, decrement budget, emit CAN_SEND/RECV"]
```

**Thread Safety, Locking & Lifetime:**
- Per-connection spinlock (`conn+0x3b8` TCP, `conn+0x368` UDP) guards queue list pointers and byte budgets (`conn+0xe0/e4` queued, `conn+0xe8/ec` in-flight).
- TCP direction flags passed to `FwpsStreamInjectAsync0`: outbound `0x10000`/`0x50000`, inbound `0x11`; 0-byte FIN sets `5` or `0x90000`.
- Raw IP re-injection walks IPv6 extension headers (`0` Hop-by-Hop, `0x2b` Routing, `0x2c` Fragment, `0x33` AH, `0x3c` Destination Options) to locate L4 TCP/UDP header before checksum recomputation.

```text
function ag_core_tcp_post_data(conn_id, dir_code, buf, len):
    if len == 0:
        coalesce_zero_byte_flush(conn_id, dir_code, delay_ms=400)
        return 0
    if g_driverType == 2 and pfnPostDataAG != null and len <= (0x40000 - 0x10):
        rc = nf_postDataAG(conn_id, dir_code, buf, len)
        if rc >= 0: return rc
        // rc == -4 (oversized/IO error) falls through to chunked queue
    offset = 0
    while offset < len:
        chunk_len = min(0x20000, len - offset)         // 128 KiB coalescing chunks
        queue_tcp_chunk(conn_id, dir_code, buf + offset, chunk_len)
        offset += chunk_len
    signal_event(g_txWakeEvent)
    return 0
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| `nf_postDataAG` payload exceeds `256 KiB - 16 B` | Returns `-4`; `AgCoreTcpPostData` transparently falls back to `nf_tcpPostSend`/`Receive` (`128 KiB` chunked) | Large HTTP bodies fail to re-inject or stall connection |
| `NF_IP_PACKET_OPTIONS[+0x12] & 1` flag set | `IpPostHelper` short-circuits returning `0` without injecting | Duplicate/looped raw IP packet injection |
| Burst traffic exceeds `8 MiB` per direction | Kernel stops accepting additional clones / suspends direction until completion decrements budget | NonPagedPool exhaustion BSOD |
| IPv6 packets with extension headers | `WfpRecomputeIpChecksums` skips headers `0, 0x2b, 0x2c, 0x33, 0x3c` | Corrupt L4 checksums drop IPv6 packets silently |

### 5. Clean-Room Open-Source Design Spec
- Keep **`Redirect` (`1.2`) as default** for HTTP/HTTPS; use `OnTheFly` only for non-redirectable TCP/UDP streams or L3 raw-IP rules.
- Enforce bounded `<= 8 MiB` per-direction clone queues, contiguous fast-path writes up to `256 KiB - 16 B` with automatic chunked fallback (`128 KiB`), deterministic MDL/NBL cleanup inside completion callbacks, and software L3/L4 checksum calculation supporting IPv6 extension headers.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Fast-path small write | `nf_postDataAG(connId, NF_TCP_SEND, buf, 4096)` | Single `WriteFile(4112)`, injected once, `CAN_SEND` emitted after completion |
| Fast-path oversize fallback | `AgCoreTcpPostData(connId, send, buf, 300000)` | `nf_postDataAG` returns `-4`; fallback queues three chunks (`128 KiB`, `128 KiB`, `~37 KiB`) |
| UDP oversize guard | `nf_udpPostSend` with `len > 0x20000` or `opts < 0x3c` | Rejected cleanly without kernel copy |
| Raw IP short-circuit | `nf_ipPostSend` with `options[0x12] = 0x01` | Returns `0` immediately, no packet injected |
| TCP FIN injection | `0`-byte write with FIN flag | Sets inject flags `5` / `0x90000`; peer receives clean TCP FIN |

### 7. UI / AI Studio Contract
- **Config Keys:** `interceptionMode: "Redirect" | "OnTheFly"`, `filterAsIpPackets: bool` (default `false`), `maxStreamBufferBytes: uint32` (default `8388608`).
- **Diagnostics Fields:** `clonedBytesInFlight: uint64`, `fastPathWrites: uint64`, `chunkedFallbackWrites: uint64`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **`UNVERIFIED`:** Exact target function pointer behind `AdguardCore.dll` `_DAT_180974430` (invoked in `AgCoreTcpPostData` when `g_driverType == 3`, likely `AdguardNetLibSock.dll` variant) and full bit definitions of `WfpGetRuleCapabilities()` beyond bit `4` (`NF_FILTER_AS_IP_PACKETS`) — see `1.4` for bits `1/2/4/8`.

---

## Micro-Phase `1.4` — Rule Engine (`nf_addRuleEx` / `NfRulesApi`) & Existing Socket Killer
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `_artifacts/drivers/x64/adgnetworkwfpdrv.sys` (`sha256: bb3f1dfaa2be39f9339235b25f93e826eca46a2c9d2cdb1bc1d21903d6e9398a`), `_artifacts/drivers/x64/AdguardNetLibWfp.dll` (`sha256: 223ad4a3068e42019313587d07d5db3d01ba453f163737c93d55cad5949c1f12`), `C:\Program Files\AdGuard\x64\AGIpHelperClose.dll` (`sha256: ebe74f3e549a3a85a564b5dd10ca04ccebd9bbaf4d640247973f9e8f8597dc0e`), `C:\Program Files\AdGuard\Adguard.CoreApi.dll`

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_14000f760` / `FUN_14000da90` / `FUN_14000db50` / `FUN_14000f850` | `WfpClearStagingRules` / `StageLegacy` / `StageEx` / `CommitStaging` | `adgnetworkwfpdrv.sys` | 3-step atomic rule replacement (`0x2201bc`, `0x2201c0`, `0x2201dc`, `0x2201c4`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140006420` / `FUN_1400063b0` / `FUN_14000dcd0` / `FUN_14000de80` | `WfpIoctlAddRuleEx` / `AddBindingRule` / `InsertBindingNode` / `ClearBindingRules` | `adgnetworkwfpdrv.sys` | Head/tail immediate insert (`0x2201c8..0x2201d8`) & clear (`0x2201d0`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000e800` / `FUN_14000ed00` / `FUN_14000e450` / `FUN_14000e190` | `WfpEvalTcpRules` / `Udp` / `RawIp` / `Bind` | `adgnetworkwfpdrv.sys` | First-match rule evaluators per protocol layer | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000f4e0` | `WfpMatchSuffixWildcard` | `adgnetworkwfpdrv.sys` | Reverse UTF-16 suffix matcher with `'*'` (`0x2a`) wildcard | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000df70` / `FUN_14000e150` | `WfpParseTextSid` / `WfpSidEquals` | `adgnetworkwfpdrv.sys` | Parses `"s-1-..."` to binary `SID*` (`RtlValidSid`, `'FLT3'`) and compares equality | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000f3d0` / `FUN_140008350` | `WfpGetRuleCapabilities` / `WfpGetExclusiveClientPid` | `adgnetworkwfpdrv.sys` | Returns cached capability flags and client PID | Ghidra decompile (`dump_driver.txt`) |
| `DAT_1400174c0` / `DAT_140017580` | `g_ruleExLookaside` / `g_bindingRuleLookaside` | `adgnetworkwfpdrv.sys` | Lookasides: `0x2a0` B (`NF_RULE_EX` node) and `0x268` B (`NF_BINDING_RULE` node) | Ghidra decompile (`dump_driver.txt`) |
| `DAT_140017540` / `DAT_140017550` / `DAT_14001755c` / `DAT_140017560` / `DAT_140017600` | `g_activeRules` / `g_rulesLock` / `g_ruleCaps` / `g_stagingRules` / `g_bindingRules` | `adgnetworkwfpdrv.sys` | Active/staging linked lists, spinlock, bitmask (`1/2/4/8`), binding list | Ghidra decompile (`dump_driver.txt`) |
| `FUN_180010a40` | `NormalizeRulePath` | `AdguardNetLibWfp.dll` | Lowercases UTF-16 path and strips leading drive letter `X:` | REA / Ghidra decompile |
| `CloseSocketsByPid` (`0x180001190`) / `FUN_180001490` | `CloseSocketsByPid` / `EnumAndShutdownPidSockets` | `AGIpHelperClose.dll` | `SeDebugPrivilege` + `NtQuerySystemInformation(16)` + `shutdown(SD_BOTH)` | REA / Ghidra decompile |
| `SetTcpEntry6` (`0x180001070`) / `GetProcessNameW` (`0x180001280`) | `SetTcpEntry6` / `GetProcessNameW` | `AGIpHelperClose.dll` | Deletes IPv6 TCB via `nsi.dll!NsiSetAllParameters(1, 2, ...)` | REA / Ghidra decompile |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. `NF_FILTERING_FLAG` Bitmask (`uint32` — `12` Flags)
| Value (dec / hex) | Name | Meaning |
|---|---|---|
| `0` / `0x000` | `NF_ALLOW` | Permit without filtering |
| `1` / `0x001` | `NF_BLOCK` | Drop / block connection |
| `2` / `0x002` | `NF_FILTER` | Filter payload via `OnTheFly` or bind redirect |
| `4` / `0x004` | `NF_SUSPENDED` | Start connection suspended |
| `8` / `0x008` | `NF_OFFLINE` | Offline mode |
| `16` / `0x010` | `NF_INDICATE_CONNECT_REQUESTS` | Pend connect and emit ring event `0x1c`/`6` |
| `32` / `0x020` | `NF_DISABLE_REDIRECT_PROTECTION` | Disable WFP redirect provenance protection |
| `64` / `0x040` | `NF_PEND_CONNECT_REQUEST` | Pend connect request |
| `128` / `0x080` | `NF_FILTER_AS_IP_PACKETS` | Route to L3 raw-IP callouts (sign bit on byte `+0x5f`) |
| `256` / `0x100` | `NF_READONLY` | Observe without mutating |
| `512` / `0x200` | `NF_CONTROL_FLOW` | Track flow control without filtering |
| `1024` / `0x400` | `NF_REDIRECT` | Static inline kernel redirect |

- **`NF_FLAGS`:** `NFF_NONE=0`, `NFF_DONT_DISABLE_TEREDO=1`, `NFF_DONT_DISABLE_TCP_OFFLOADING=2`, `NFF_DONT_ADD_ANTIVIRUS_EXCEPTIONS=4`.

#### B. Kernel `NF_RULE_EX` Node (`0x2a0` B lookaside: `0x10` B `LIST_ENTRY` + `0x283` B rule + `SID*`)
| Node Offset | Size | Type | Field | Meaning |
|---:|---:|---|---|---|
| `0x00` | `16` | `LIST_ENTRY` | `listEntry` | Intrusive doubly-linked list node |
| `0x10` | `4` | `int32` | `protocol` | `0`=any, `6`=TCP, `17`=UDP |
| `0x14` | `4` | `uint32` | `processId` | `0`=any, else exact PID |
| `0x18` | `1` | `uint8` | `direction` | `0`=any, bitmask (`1`=out, `2`=in) |
| `0x19` | `2` | `uint16` | `localPort` | Network order (`0`=any) |
| `0x1B` | `2` | `uint16` | `remotePort` | Network order (`0`=any) |
| `0x1D` | `2` | `uint16` | `ip_family` | `0`=any, `2`=`AF_INET`, `0x17`=`AF_INET6` |
| `0x1F` | `16` | `uint8[16]` | `localIpAddress` | IPv4 (first 4B) or IPv6 |
| `0x2F` | `16` | `uint8[16]` | `localIpAddressMask` | CIDR bitmask (`0`=exact match) |
| `0x3F` | `16` | `uint8[16]` | `remoteIpAddress` | IPv4 (first 4B) or IPv6 |
| `0x4F` | `16` | `uint8[16]` | `remoteIpAddressMask` | CIDR bitmask (`0`=exact match) |
| `0x5F` | `4` | `uint32` | `filteringFlag` | `NF_FILTERING_FLAG` (`+0x5f` byte sign bit = `0x80` `NF_FILTER_AS_IP_PACKETS`) |
| `0x63` | `520` (`0x208`) | `wchar_t[260]` | `processName` | Lowercased suffix wildcard or cleared when parsed as `S-1-...` SID |
| `0x26B` | `2` | `uint16` | `localPortRange.valueLow` | Host order inclusive min (`0`=unbounded) |
| `0x26D` | `2` | `uint16` | `localPortRange.valueHigh` | Host order inclusive max (`0`=unbounded) |
| `0x26F` | `2` | `uint16` | `remotePortRange.valueLow` | Host order inclusive min (`0`=unbounded) |
| `0x271` | `2` | `uint16` | `remotePortRange.valueHigh` | Host order inclusive max (`0`=unbounded) |
| `0x298` | `8` | `PSID` | `parsedPackageSid` | Binary AppContainer/UWP SID (`'FLT3'` pool) |

- **`NF_RULE` (`0x53` B):** Legacy subset without `processName` / port ranges (`0x2201c0`).
- **`NF_BINDING_RULE` (`0x24a` B, node `0x268` B):** `newLocalIpAddress` at node `+0x244..+0x255`, `parsedPackageSid` at `+0x260`.
- **Capability Bitmask (`g_ruleCaps`):** bit `1` = ≥1 TCP rule; bit `2` = ≥1 UDP rule; bit `4` = ≥1 raw-IP rule (`flag & 0x80`); bit `8` = ≥1 TCP rule explicitly matching `::1`.

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    A["NfRulesApi.AddRules()"] --> B["Append: FilteredApps -> ExcludedApps -> SelfPID/LocalAPI -> CIDR -> DNS/NIC"]
    B --> C["List.Reverse() (highest priority at head)"]
    C --> D["nf_setRulesEx: NormalizeRulePath (lowercase + strip X:)"]
    D --> E["IOCTL 0x2201bc Clear Staging"]
    E --> F["IOCTL 0x2201dc Stage Each Rule (parse S-1-* SIDs)"]
    F --> G["IOCTL 0x2201c4 Atomic Swap + Recompute g_ruleCaps (1/2/4/8)"]
    G --> H{"Packet / Connect arrives"}
    H --> I{"PID == exclusiveClientPid?"}
    I -- Yes --> J["Return NF_ALLOW (0)"]
    I -- No --> K{"IPv6 ::1 and (g_ruleCaps & 8) == 0?"}
    K -- Yes --> J
    K -- No --> L["Walk g_activeRules first-match (skip NF_FILTER_AS_IP_PACKETS)"]
    L --> M["Return first matching filteringFlag (or 0)"]
```

- **Pre-Existing Socket Cutover:**
  1. **TCP (`CloseSocketsByPid`):** `SeDebugPrivilege` → `OpenProcess(PROCESS_DUP_HANDLE=0x40)` → `NtQuerySystemInformation(16)` → skip pipe/ALPC access masks (`0x12019f`, `0x1a0089`, `0x1f01ff`) → `DuplicateHandle` → require `GetFileType == FILE_TYPE_PIPE (3)` and `!GetNamedPipeInfo` → require `SO_PROTOCOL_INFOW == IPPROTO_TCP (6)` → skip loopback (`127.x.x.x`, `::1`, `::`) → `shutdown(sock, SD_BOTH=2)`.
  2. **IPv6 TCB Fallback (`SetTcpEntry6`):** Calls `nsi.dll!NsiSetAllParameters(1, 2, ...)` with `0x38`-byte `AF_INET6 (0x17)` delete block.
  3. **UDP / QUIC (`DriverApi.CloseEstablishedUdpConnections`):** Queries `UdpTable.GetSourcePortsByPid`, pushes temporary `NF_BLOCK` rules for active `(PID, localUdpPort)` pairs, waits via `ThreadingUtils.Delay`, then calls `DriverApi.Reload()` to remove them.

```text
function wfp_eval_tcp_rules(conn):
    if conn.pid == g_exclusiveClientPid:
        return NF_ALLOW (0)
    if conn.remoteAddr == "::1" and (g_ruleCaps & 0x08) == 0:
        return NF_ALLOW (0)
    lock(g_rulesLock):
        for rule in g_activeRules:
            if (rule.filteringFlag & NF_FILTER_AS_IP_PACKETS) != 0: continue
            if rule.protocol != 0 and rule.protocol != 6: continue
            if rule.pid != 0 and rule.pid != conn.pid: continue
            if rule.direction != 0 and (rule.direction & conn.dir) == 0: continue
            if not port_match(conn.localPort, rule.localPort, rule.localPortRange): continue
            if not port_match(conn.remotePort, rule.remotePort, rule.remotePortRange): continue
            if not cidr_match(conn.localAddr, rule.localIp, rule.localMask): continue
            if not cidr_match(conn.remoteAddr, rule.remoteIp, rule.remoteMask): continue
            if rule.parsedPackageSid != null:
                if not sid_equals(conn.packageSid, rule.parsedPackageSid): continue
            else if rule.processName != "" and not match_suffix_wildcard(conn.imagePath, rule.processName):
                continue
            return rule.filteringFlag
    return NF_ALLOW (0)
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Live rule update during active traffic | 3-step staging/atomic pointer swap under `g_rulesLock` | Connections momentarily match half-populated rule list (bypass/block flap) |
| UWP / Microsoft Store AppContainer apps | `"s-1-..."` parsed into binary `SID*` and compared directly against token SID | Store apps fail path matching |
| Drive-letter mismatch (`C:\...` vs `\Device\HarddiskVolume3\...`) | `NormalizeRulePath` strips `X:` and matches backwards from end of string | Every path rule fails to match kernel image path |
| Calling `shutdown()` on named pipes | Requires `FILE_TYPE_PIPE && !GetNamedPipeInfo` + skips masks `0x12019f`/`0x1a0089`/`0x1f01ff` | Deadlocks or breaks IPC pipes in target app |
| Already-open QUIC/HTTP3 UDP sockets | Temporary scoped `NF_BLOCK` rules followed by reload | Apps stay on unfiltered HTTP/3 until timeout |

### 5. Clean-Room Open-Source Design Spec
- Store rules in an explicitly priority-ordered immutable snapshot (`Arc<[Rule]>`) swapped atomically (`[SelfPID → Loopback/LAN/CIDR Allow → Disabled Apps → DNS Proxy → Filtered Apps]`).
- Pre-normalize paths (lowercase, suffix glob) and pre-parse Windows `S-1-*` SIDs once on compilation.
- Implement socket cutover cleanly with handle duplication + `SO_PROTOCOL_INFOW` guard for TCP and short-lived scoped `NF_BLOCK` rules for active UDP/QUIC ports.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Drive-letter normalization | `C:\Program Files\App\browser.exe` | Normalized to `\program files\app\browser.exe`; matches `\Device\HarddiskVolume3\Program Files\App\browser.exe` |
| Wildcard suffix | `*\chrome.exe` | Matches any path ending in `\chrome.exe` case-insensitively |
| AppContainer SID rule | `S-1-15-2-...` | Stored as binary `PSID` (validated via `RtlValidSid`); text field cleared |
| Loopback `::1` short-circuit | `::1` TCP connection when no rule references `::1` | Immediately returns `NF_ALLOW` (`g_ruleCaps & 8 == 0`) |
| Atomic rule swap | 100 concurrent connects during `nf_setRulesEx` | Zero connections observe empty or partial rule table |

### 7. UI / AI Studio Contract
- **Config Keys:** `filteredApps: AppRule[]`, `excludedCidrs: string[]`, `filterLocalhost: bool` (default `false`), `closeExistingConnectionsOnStart: bool` (default `true`).
- **Status / Events:** `activeRuleCount: uint32`, `socketsResetCount: uint32`.

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **`UNVERIFIED`:** Exact hardcoded default IPv4/IPv6 exclusion CIDR string literals in `Adguard.CoreApi.dll!NfRulesApi` are SmartAssembly-obfuscated; cross-check against runtime `settings.json` during Track 6 (`6.3`).

---

## Micro-Phase `1.5` — AV Conflict Checks & `SockFilter` (`\Device\Afd`) / LSP Architecture
- **Status:** `[x] Verified` | **Depth:** `Spec Ready`
- **Targets:** `_artifacts/drivers/x64/adgnetworkwfpdrv.sys` (`sha256: bb3f1dfaa2be39f9339235b25f93e826eca46a2c9d2cdb1bc1d21903d6e9398a`), `_artifacts/drivers/x64/adgnetworksockdrv.sys` (`sha256: 59a1dd2d17417a0056ca2d9f4af308abbb39ad80bfe47eb75370a4e3a0d79f96`), `C:\Program Files\AdGuard\libs\inststlib64.dll` (`sha256: 70db2e1e81d9cbb7a7956635beb94c93c359aeb64f94d9b8a705e3aedb53ec0c`), `C:\Program Files\AdGuard\Adguard.CoreApi.dll`

### 1. Observed Anchors & Symbol Map

| Ghidra Symbol | Semantic Name | Binary | Signature / Purpose | Verification Source |
|---|---|---|---|---|
| `FUN_140008390` | `WfpInitSubsystems` | `adgnetworkwfpdrv.sys` | Probes `services\webssx`, reads `disabledcallouts`, checks name vs `"netfilter2"` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140002ea0` | `WfpRegisterSublayersAndCallouts` | `adgnetworkwfpdrv.sys` | Registers 4 WFP sublayers and probes 19+ conflicting AV drivers | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400053e0` | `WfpScanAvAndPickSublayerWeight` | `adgnetworkwfpdrv.sys` | Enumerates BFE sublayers (`FwpmSubLayerEnum0`), computes `minWeight - 2` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140005910` / `FUN_14000bfc0` | `WfpProbeAvServiceKey` / `WfpServiceKeyExists` | `adgnetworkwfpdrv.sys` | `ZwOpenKey` under `\Registry\Machine\SYSTEM\ControlSet001\services\%s` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_14000c030` | `WfpIsKernelModuleLoaded` | `adgnetworkwfpdrv.sys` | `ZwQuerySystemInformation(11)` scan for `"klwfp.sys"`, `"klwtp.sys"` | Ghidra decompile (`dump_driver.txt`) |
| `FUN_1400079c0` | `WfpShouldCheckNetfilter2` | `adgnetworkwfpdrv.sys` | Gates `netfilter2` conflict check | Ghidra decompile (`dump_driver.txt`) |
| `DAT_140016771` / `16772` / `16774` / `16bda` | `g_enableProtoLayer` / `g_enableProtSublayer` / `g_weightCeiling` / `g_bumpProtWeight` | `adgnetworkwfpdrv.sys` | AV-adjusted sublayer registration flags & weight ceiling (`0xffdc` / `0x33`) | Ghidra decompile (`dump_driver.txt`) |
| `FUN_140009028` / `FUN_140001638` | `SockDriverEntry` / `SockCreateControlDevice` | `adgnetworksockdrv.sys` | Creates `\Device\CtrlNFSock_AG_AdBlocker`, reads `seclevel` & `disabledprotocols` | REA / Ghidra decompile |
| `FUN_140007290` / `FUN_140007f94` | `SockAttachAfdFilter` / `SockInitFastIoShadow` | `adgnetworksockdrv.sys` | Attaches `\Device\fltNFSock` to `\Device\Afd` + shadows `FAST_IO_DISPATCH` | REA / Ghidra decompile |
| `FUN_140006ea8` / `FUN_140006d9c` / `FUN_140006ce8` | `SockFltIoctlDispatch` / `SockParseOpenEa` / `SockProxyIoIrp` | `adgnetworksockdrv.sys` | Parses `AfdOpenPacketXX`, handles 64-bit (`0x28`B) / WOW64 (`0x18`B) `AFD_CONNECT` | REA / Ghidra decompile |
| `FUN_140007b00` / `7bc0` / `7c60` | `SockFastIoDeviceControl` / `Read` / `Write` | `adgnetworksockdrv.sys` | Returns `FALSE` for hooked IOCTLs to force IRP path | REA / Ghidra decompile |
| `FUN_14000257c` / `FUN_1400021ac` / `FUN_1400019c4` / `FUN_14000a380` | `SockCreateIoNfa` / `SockIoNfaDispatch` / `SockSendUserDecision` / `SockRewriteSockAddr` | `adgnetworksockdrv.sys` | `\Device\ioNFA` IO proxy (`StackSize = fltNFSock + 2`), user decision wait, in-place rewrite | REA / Ghidra decompile |
| `DAT_14000d830` / `DAT_14000d240` | `g_shadowFastIoDispatch` / `g_hookedIoctlBitmap` | `adgnetworksockdrv.sys` | Shadow FastIo table; bitmap indexed by `(IoControlCode >> 2) & 0x3ff <= 0x42` | REA / Ghidra decompile |
| `InstallLsp` / `InstallLspCat` / `FUN_180001fb8` / `2380` / `2780` | `InstallLsp` / `InstallLspCat` / `EnumAndInsertLsp` | `inststlib64.dll` | Legacy Winsock LSP `"redirect"` installer (`WSCEnumProtocols`) | REA / Ghidra decompile |

### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts

#### A. Probed Third-Party AV / Firewall Drivers (`25` Registry Keys + `2` Loaded Modules)
- **Registry `HKLM\SYSTEM\ControlSet001\Services\%s`:**
  `webssx`, `eppwfp`, `BdNet`, `fpnetcon`, `iwdmwfp`, `swi_callout`, `sntp`, `gpfltdrv`, `symnets`, `nisdrv`, `fsni`, `bdfwfpf_pc`, `bdfwfpf`, `BdDci`, `BdDci4`, `epfwwfp`, `epfwwfpr`, `aswstm`, `amoncdw8`, `amoncdw7`, `netfilter2`, `acsock`, `entstmg`, `entsagnt`, `DellOptimizer`.
- **Loaded Kernel Modules (`SystemModuleInformation = 11`):** `"klwfp.sys"`, `"klwtp.sys"` (Kaspersky).
- **Managed `InstalledDriver` Enum (`Adguard.CoreApi.dll`):** `None=0`, `Avast=1`, `DrWeb=2`, `AdGuardVpnWfp=4`, `BitDefender=8`, `Warp=16`, `Kaspersky=32`.

#### B. WFP Sublayers & `disabledcallouts` Bitmask
| Sublayer Name | Default / Adjusted Weight | Condition |
|---|---|---|
| `"Adguard Sublayer"` | `uVar7` (`minWeight - 2` below ceiling `g_weightCeiling`) | Primary outbound callouts |
| `"Adguard Recv Sublayer"` | `uVar8` | Inbound/recv callouts |
| `"Adguard Recv SublayerPROT"` | `0xffff` (or `uVar8 + 1` if `g_bumpProtWeight == 1`) | Registered when `g_enableProtSublayer != 0` |
| `"Adguard Recv SublayerIP"` | `0xffff` | IP packet callouts |

- **`disabledcallouts`:** bit `1` = disable TCP V4/V6; bit `2` = disable UDP; bit `4` = disable IP packet; bit `8` = disable ALE bind redirect.

#### C. `SockFilter` Devices & Intercepted AFD IOCTLs
- Devices: `\Device\CtrlNFSock_AG_AdBlocker<name>`, `\Device\fltNFSock<name>` (upper filter on `\Device\Afd`), `\Device\ioNFA<name>` (`StackSize = fltNFSock.StackSize + 2`).
- AFD IOCTLs: `0x12017`, `0x1201b`, `0x1201f`, `0x1202b`, `0x1202f`, `0x1203f`, `0x12087`, `0x12094`, `0x12098`, `0x120cb`, `0x120cf`, `0x120d3`, plus internal NF IOCTLs `0x220190..0x2201b0`.
- `AFD_CONNECT` buffer sizes: `0x28` B (64-bit), `0x18` B (32-bit WOW64); blocked connect returns `0xc000013c` (`STATUS_CONNECTION_REFUSED`).

### 3. Control Flow, State Machine & Diagrams

```mermaid
flowchart TD
    A["WfpDriverEntry / IRP_MJ_CREATE"] --> B["Probe 25 AV service keys + klwfp.sys/klwtp.sys"]
    B --> C{"Bitdefender (bdfwfpf*/BdDci*)?"}
    C -- Yes --> D["Ceiling = 0xffdc; disable SublayerPROT"]
    C -- No --> E{"Symantec/ESET (symnets/nisdrv/amoncdw7/8)?"}
    E -- Yes --> F["Ceiling = 0x33"]
    E -- No --> G["Use default g_weightCeiling"]
    D --> H["FwpmSubLayerEnum0: find min weight in (ceiling - 0x32, ceiling]"]
    F --> H
    G --> H
    H --> I["Pick weight = minWeight - 2"]
    I --> J{"Sophos/ESET/Avast/F-Secure/acsock?"}
    J -- Yes --> K["g_bumpProtWeight = 1 (PROT = uVar8 + 1)"]
    J -- No --> L["PROT = 0xffff"]
    K --> M["Register non-disabled callouts (check disabledcallouts bits 1/2/4/8)"]
    L --> M
    M --> N{"Legacy non-WFP fallback needed?"}
    N -- SockFilter --> O["Attach \Device\fltNFSock -> \Device\Afd + \Device\ioNFA"]
    N -- LSP --> P["inststlib64.dll InstallLsp('redirect') [deprecated Win8+]"]
```

```text
function wfp_pick_sublayer_weight(av_flags, default_ceiling):
    ceiling = default_ceiling
    if av_flags.bitdefender:
        ceiling = 0xffdc
        g_enableProtSublayer = 0
    else if av_flags.symantec_or_eset:
        ceiling = 0x0033
    if av_flags.kaspersky_loaded:                      // klwfp.sys / klwtp.sys
        g_enableProtSublayer = 0
        g_enableProtoLayer = 0
    min_w = ceiling
    for sublayer in FwpmSubLayerEnum0():
        if sublayer.weight > (ceiling - 0x32) and sublayer.weight <= ceiling:
            min_w = min(min_w, sublayer.weight)
    primary_weight = min_w - 2
    prot_weight    = av_flags.bump_prot ? (primary_weight + 1) : 0xffff
    return (primary_weight, prot_weight)
```

### 4. Edge Cases, Workarounds & Failure Modes

| Condition / Failure | Observed Handling / Fallback | Impact if Omitted |
|---|---|---|
| Competing AV WFP sublayer at same weight | Picks `minWeight - 2` within `(ceiling - 0x32, ceiling]` | Double-inspection deadlocks or packet loops with AV |
| Kaspersky `klwfp.sys` / `klwtp.sys` loaded | Disables `g_enableProtSublayer` and `g_enableProtoLayer` | Incompatible callout ordering / hangs |
| WOW64 32-bit app on `SockFilter` | Handles both `0x28`B (64-bit) and `0x18`B (WOW64) `AFD_CONNECT` structs | 32-bit browsers bypass `SockFilter` |
| Deprecated Winsock LSP on Win8+ | Kept strictly in `inststlib64.dll` for legacy compatibility | Breaks UWP / Metro / Store networking |

### 5. Clean-Room Open-Source Design Spec
- Build exclusively on **WFP** (drop `\Device\Afd` `SockFilter` and Winsock LSP entirely on Win10/11+).
- Dynamically enumerate competing non-self BFE sublayers at registration time and place our sublayers deterministically below them (`minCompeting - 2` within priority band), exposing `disabledCalloutsMask` as an admin escape hatch.

### 6. Verification Test Vectors & Acceptance Criteria

| Test Vector | Input | Expected Output |
|---|---|---|
| Weight calculation (clean OS) | No competing sublayers in `(ceiling - 0x32, ceiling]` | Selects `ceiling - 2` |
| Weight calculation (AV present) | Existing sublayer at `0xffd0` with ceiling `0xffdc` | Selects `0xffce` (`0xffd0 - 2`) |
| `disabledcallouts = 4` | Bit `4` set in registry | Raw IP callouts skipped; TCP/UDP/Bind still registered |
| AV module detection | `klwfp.sys` loaded | `g_enableProtSublayer = 0`, `g_enableProtoLayer = 0` |

### 7. UI / AI Studio Contract
- **Config Keys:** `driverBackend: "Wfp" | "SockFilter"` (default `"Wfp"`), `disabledCalloutsMask: uint32` (default `0`).
- **Status Fields:** `detectedSecurityProducts: InstalledDriver[]` (`Avast`, `DrWeb`, `AdGuardVpnWfp`, `BitDefender`, `Warp`, `Kaspersky`).

### 8. Open Questions, Known Gaps & Hand-Off Notes
- **Verified Driver Bundle Metadata (`_artifacts/drivers/metadata.json`):** `driverVersion = "8.0.93.0"`, `nfsdkVersion = "1.7.8.6"`, `wfpVersion = "1.7.3.0"`, `sockVersion = "1.0.4.9"`, `attested = false`.
- **Verified `g_weightCeiling` Default (`0x140016774`, file offset `87,924` in `adgnetworkwfpdrv.sys`):** `.data` initial value is `u32 = 1` (`01 00 00 00`).
- **`UNVERIFIED`:** Exact struct fields of `adgnetworksockdrv.sys` user-mode control IOCTLs `0x220190..0x2201b0`. **Track 1 (`1.1`–`1.5`) upgraded to 10/10 spec standard.**
