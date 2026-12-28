# Agent & Multi-Agent Reverse Engineering Protocol (`AdGuard-OSS-RE`)

> **Purpose:** Any AI coding agent (Antigravity, Claude Code, Codex, Cursor, etc.) or human engineer can open `D:\Workspace\AdGuard-OSS-RE\` and immediately resume reverse-engineering AdGuard for Windows without re-scanning binaries or duplicating work.

---

## 1. Environment & Artifact Map

- **Target Application (Installed):** `c:\Program Files\AdGuard` (AdGuard for Windows `8.0.5604.0`)
- **Pre-Analyzed Ghidra Project:** `C:\Users\ADMIN\tools\ghidra_adguard_proj\AdGuardRE.gpr`
  - Contains already-analyzed native images:
    - `/adgnetworkwfpdrv.sys` (WFP kernel callout driver)
    - `/AdguardCore.dll` (CoreLibs TLS/HTTP/filtering proxy, 16,286+ functions)
    - `/AdguardDns.dll` (DnsLibs DNS proxy & WFP firewall)
  - Headless Ghidra (`12.2`): `C:\Users\ADMIN\tools\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat` with `JAVA_HOME=C:\Users\ADMIN\tools\jdk-25.0.5.1+2`
- **Portable RE Artifacts (`D:\Workspace\AdGuard-OSS-RE\_artifacts\`):**
  - `_artifacts\drivers\` — Extracted `drivers.bin` (`adgnetworkwfpdrv.sys`, `AdguardNetLibWfp.dll`, `adgnetworksockdrv.sys`, `AdguardNetLibSock.dll`, `adgnetworktdidrv.sys`, etc. for `x64`/`x86`/`arm64`)
  - `_artifacts\default_adg\` — Extracted default `settings.json`, `agflm_standard.db`, `agflm_dns.db`, bundled `Userscripts\`
  - `_artifacts\dump_driver.txt` — Full Ghidra C decompilation of `adgnetworkwfpdrv.sys` (`263` functions, `14,136` lines)
  - `_artifacts\dump_core_redirect.txt` — CoreLibs `AGNFHandler` redirect decompilation
  - `_artifacts\ghidra_scripts\` — Reusable headless dumpers:
    - `DumpNativeTargets.java <outPath> <hexAddr1|ALL_DRIVER|NONE> [<hexAddr2> ...] <keywords|NONE>` (pass space-separated addresses in PowerShell because PowerShell splits commas before `.bat` args)
    - `DumpFunctionsByStrings.java`
  - `_artifacts\adguard_re_ledger.md` — Initial architectural surface audit notes

---

## 2. How to Pick Up & Continue a Micro-Phase (Single-Agent Handoff)

1. **Read `TRACKER.md` first** — check `Summary Progress`, `Next Recommended Phase`, and any `[~] Claimed (...)` rows.
2. **Read `00-product-inventory.md`** — orient yourself on the binary/service layout and which parts are **Out of Scope** (licensing, activation, DRM, telemetry uploads).
3. **Open the Track's `specs/0X-*.md` file** for the micro-phase you are picking up, review prior `[x] Verified` cards in that track so you reuse already-established symbols, structs, and IOCTLs.
4. **Analyze only what is `Pending` / `Surface`:**
   - For **native `adgnetworkwfpdrv.sys` / `AdguardCore.dll` / `AdguardDns.dll`**, prefer reading `_artifacts\dump_driver.txt` or running `analyzeHeadless.bat ... -process <Binary> -noanalysis -postScript DumpNativeTargets.java ...` (seconds vs minutes!).
   - For smaller helper DLLs (`AdguardNetLibWfp.dll`, `AdguardNetLibSock.dll`, `AGIpHelperClose.dll`, `inststlib64.dll`), use `rea` MCP (`open_binary`, `procedure_pseudo_code`, `search_procedures`).
   - For **.NET managed DLLs** (`Adguard.Service.dll`, `Adguard.CoreApi.dll`, `Adguard.UI.dll`, `Adguard.Ipc.dll`, etc.), use `rea` MCP (`inspect_managed_members` / `inspect_analysis_view`).
   - For **FLM Rust core (`AdGuardFLM.dll`) & Protobuf/SQLite (`default.adg`)**, inspect exported symbols, SQLite schemas (`sqlite3`), or open `AdGuardFLM.dll` in Ghidra/REA.
5. **Write the 8-Part 10/10 Clean-Room Card** into the matching `specs/0X-*.md` section (strictly preserve all verified facts; **never** invent or guess any offset, enum value, flag, signature, or behavior — mark anything unverifiable as `UNVERIFIED` with exact binary address/symbol; keep licensing, activation, trial checks, DRM, and telemetry uploads **Out of Scope**):
   - **Metadata Header** (must match `TRACKER.md` exactly):
     - `- **Status:** \`[x] Verified\` | **Depth:** \`Spec Ready\``
     - `- **Targets:**` relative/portable artifact paths + SHA-256 hashes (NO `brain\<conv-id>\scratch\` absolute paths)
   - `### 1. Observed Anchors & Symbol Map` — Table mapping every raw Ghidra symbol (`FUN_*`, `DAT_*`, `LAB_*`) used in the phase: `Ghidra Symbol | Suggested Semantic Name | Binary | Signature / Purpose | Verification Source (decompile/asm/IL)`. In prose, pseudocode, and diagrams, use the **semantic name** (with raw VA in parentheses only once where helpful) so an implementer never has to reopen Ghidra.
   - `### 2. Byte-Level Data Structures, Enums & Wire/IPC Contracts` — Packed struct/wire-format tables (`Offset | Size | Type | Field | Meaning / Constraints | Endianness/Alignment`), complete enum/constant/IOCTL/error-code tables (double-check counts match rows), exact API/RPC/FFI signatures & DTO schemas, and exact SQLite/JSON/Registry/CLI specs.
   - `### 3. Control Flow, State Machine & Diagrams` — At least **1 Mermaid diagram** (`sequenceDiagram`, `stateDiagram-v2`, or `flowchart TD`, quoting node labels containing parentheses/brackets) per micro-phase, clean language-agnostic pseudocode for non-trivial algorithms/concurrency/timeouts (exact units & thresholds), plus explicit **Thread Safety / Locking / Lifetime / Resource Cleanup** notes.
   - `### 4. Edge Cases, Workarounds & Failure Modes` — Table: `Condition / Failure | Observed Handling / Fallback | Impact if Omitted` (OS/build differences, AV conflicts, race conditions, malformed input, rollback).
   - `### 5. Clean-Room Open-Source Design Spec` — Self-contained implementation blueprint (module boundaries, public interfaces, config defaults, dependencies, intentional redesigns/omissions).
   - `### 6. Verification Test Vectors & Acceptance Criteria` — Concrete `input -> expected output` test vectors (normal path, boundary/empty/malformed, race/restart) and implementation checklist.
   - `### 7. UI / AI Studio Contract` — Exact toggles, config keys, default values, valid ranges, status enums, and user-facing error states exposed to the UI.
   - `### 8. Open Questions, Known Gaps & Hand-Off Notes` — Explicit list of anything obfuscated, truncated, platform-dependent, or intentionally excluded (with exact binary/address reference), or `None — 100% verified.` only when literally nothing is missing.
6. **Run the Quality Gate & Update `TRACKER.md`:**
   - Run `powershell -ExecutionPolicy Bypass -File "D:\Workspace\AdGuard-OSS-RE\_artifacts\audit_specs.ps1"` and confirm `0` raw `FUN_/DAT_/LAB_` references outside Symbol Maps, `>= 1` Mermaid diagram per micro-phase, `0` non-portable `brain` links, `0` `TRACKER.md` mismatches, and `0` missing sections.
   - Update `TRACKER.md` immediately after verifying: mark the row `[x] Verified` | `Spec Ready`, update the `Summary Progress` counters, and advance `Next Recommended Phase`.

---

## 3. Multi-Agent Parallel Execution Rules (Zero Duplicate Work / Zero Overwrites)

Multiple agents **can** work simultaneously (e.g., Agent A on Track 1 `1.2` while Agent B works on `1.3` or Track 3 `3.1`) if they follow these strict rules:

1. **Lock Before Starting (`TRACKER.md`):**
   - Before doing deep RE on any micro-phase `<id>`, update its `Status` in `TRACKER.md` to `[~] Claimed (<agent-name> @ <HH:MM>)`.
   - Never start work on a row marked `[~] Claimed (...)` or `[x] Verified`.
2. **Avoid Concurrent Edits to the Same Markdown File:**
   - **Best case (Cross-Track Parallelism):** Assign Agent A to Track 1 (`specs/01-*.md`), Agent B to Track 3 (`specs/03-*.md`), Agent C to Track 5 (`specs/05-*.md`), etc. Different track files mean zero merge conflicts.
   - **Same-Track Parallelism (e.g., `1.2` + `1.3` together):**
     - Do **not** have two agents directly edit `specs/01-drivers-and-interception.md` or `TRACKER.md` at the same instant.
     - Instead, let Worker A write `specs/phases/<id>.md` (e.g., `specs/phases/1.3.md`) while the **Coordinator** (or sequential merge step) integrates each finished `specs/phases/<id>.md` into `specs/0X-*.md` and updates `TRACKER.md`.
3. **Respect Stateful Tool Contention (`rea` MCP Server):**
   - Only **one** agent at a time should mutate the shared `rea` native binary session (`open_binary` closes whatever binary was previously open!).
   - **Safe Concurrent Analysis:**
     - One agent uses `rea` interactive (`open_binary` on e.g. `AdguardNetLibWfp.dll`), while other agents read static dumps (`_artifacts\dump_driver.txt`), inspect `.NET` assemblies (`inspect_managed_members` is stateless per-call!), inspect SQLite/JSON/JS files, or run read-only `analyzeHeadless.bat -noanalysis` into separate `dump_<phase>.txt` outputs!
4. **Never Claim Unverified Facts:**
   - Only promote a phase to `[x] Verified` when every claim (struct offsets, IOCTL codes, GUIDs, flags, callbacks) is backed by directly read decompilation, IL, schema, or binary bytes cited in `Evidence & Entry Points`.
