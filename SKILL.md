---
name: win11-native-rewrite
description: >-
  End-to-end engineering and audit workflow for rewriting or hardening 1:1 native
  Windows 11 desktop applications (Task Manager, File Explorer, Search, Notepad,
  Photos) in Systems Rust using Win32, NT syscalls, Direct2D 1.1, DXGI 1.2
  Flip-Model, and COM. Use when building zero-bloat native Win11 apps, parsing
  XBF/PRI/MUI/uxtheme assets, implementing 3-tier GPU-to-GDI survival rendering,
  or auditing Windows x64 ABI, strict pointer provenance, and CWE/PE32+ security
  (0xC160 + CETCOMPAT). Do not use for cross-platform Electron/Tauri/Web UIs or
  generic cloud/backend Rust services.
license: MIT
compatibility: Windows 11 x86_64 (10.0.22621 / 26100+), Rust 2024 edition (MSVC toolchain). Works across Claude Code, Codex, Cursor, Gemini CLI, and Antigravity.
metadata:
  author: stantheman0128
  version: "1.1.0"
allowed-tools: Read Grep Glob Bash(cargo:*) Bash(git:*) Bash(python:*)
---

# Windows 11 Native Application Rewrite & Audit Workflow

This runbook encodes battle-tested procedures distilled from rewriting Windows 11 Task Manager (`win11-taskmgr`, v0.1–v1.1+) into a `~1.3–2.2 MiB` (fat-LTO `opt-level = 3`, 20-language catalog) zero-third-party-crate native Rust executable achieving `< 0.3 ms` dirty-rect rendering, `~6 MB` steady Working Set (`1.03 MB` resident standby), `8 MB Commit / 4 MB WS / 1% CPU` survival, and `DllCharacteristics = 0xC160` + `CETCOMPAT`.

## Positioning & Companion Skill Pairing

- **Use When**:
  - Rewriting, extending, or auditing 1:1 native Windows 11 desktop apps in Systems Rust (`Win32`, NT syscalls, `Direct2D 1.1`, `DXGI 1.2 Flip-Model`, `DirectWrite`, `COM`).
  - Extracting exact visual/string/glyph parity specs from stock Win11 inbox assets (`.exe`, `.dll`, `.mun`, `.mui`, `.pri`, `.xbf`, `uxtheme.dll`).
  - Hardening Windows x64 ABI layouts, strict pointer provenance, CWE privilege/file boundaries, PE32+ mitigations (`0xC160` + `CETCOMPAT`), or low-commit survival rendering.
- **Do NOT Use When**:
  - Building cross-platform Web / Electron / Tauri / Flutter apps or Linux/macOS services.
  - Auditing generic cloud/web backend Rust microservices (`tokio`/`axum`/`anyhow` stacks).
- **Companion Skill**: Once a native Win11 codebase crosses `8,000+` LOC or enters multi-agent refactoring, pair this domain runbook with [`software-architecture-audit`](https://github.com/stantheman0128/software-architecture-audit) for `6 + 1` single-lens architecture audits, collision synthesis, and conflict-free 2-Stage Hybrid `git worktree` execution.

## Non-Negotiable Engineering Guardrails

1. **Standalone Repo From Day 0**: Initialize every real rewrite in a dedicated Git repository (e.g. `%USERPROFILE%\Projects\<project>`), never in temporary `scratch\` folders where IDE/agent workspace bindings remain unattached.
2. **Read-Only Stock State**: Never mutate Microsoft's `%LOCALAPPDATA%\Microsoft\Windows\...` config files; ingest them read-only with a bounded cap (e.g. `256 KB`) and persist app state separately with an env-var path override for tests.
3. **Zero Blocking on UI Thread**: Never call `GetWindowTextW` (sends synchronous `WM_GETTEXT`), `pdh.dll`, synchronous COM/Shell extensions, `dbghelp.dll`, or blocking `RwLock::read()` on the UI thread. Use `try_read()`, `IsHungAppWindow` + `InternalGetWindowText`, and worker channels. (If optional `% Processor Utility` telemetry is enabled, dynamically load `pdh.dll` from System32 on an isolated background worker via `Owned<HMODULE>` `PdhUtility`, keeping startup and low-commit paths zero-PDH.)
4. **Metric Honesty & OS Boundaries**: Never fabricate privileged telemetry from proxy counters (such as estimating network Mbps from `OtherTransferCount`). When unelevated against a kernel boundary (e.g. ETW network session or PPL `PROCESS_VM_READ`), display an honest `—` or explicit privilege message.
5. **Semantic Visual Verification**: Never declare visual or diagnostic work complete from passing unit tests alone. Always inspect rendered headless screenshots text-for-text (to catch silent ABI failures like `Start: 0x0` or unresolved hex offsets).
6. **Calm, Objective Reporting**: Document measured latencies, Working Set, PE bitmasks, CWE mappings, and residual OS limitations factually without promotional hype.

## End-to-End Execution Procedure

### Step 1 — Project, Toolchain & Security Foundation (Phase 0)
Follow Phase 0 in [action-checklist.md](./references/action-checklist.md):
- Configure `Cargo.toml` (`edition = "2024"`, strict `[lints.rust]`/`[lints.clippy]` per [systems-rust-essence.md](./references/systems-rust-essence.md)), pre-declare transitive `windows` crate features (`Win32_System_IO`, `Win32_System_Time`, `Win32_System_Kernel`), and add `.gitattributes` (`* text=auto eol=lf`).
- Pin PE binary hardening in `.cargo/config.toml` (`-C control-flow-guard=checks`, `/CETCOMPAT`, `/HIGHENTROPYVA`, `/DYNAMICBASE`, `/NXCOMPAT` -> `0xC160`).
- Execute process mitigations (`SetDefaultDllDirectories`, `SetSearchPathMode`, `ProcessImageLoadPolicy`, `ProcessExtensionPointDisablePolicy`) on line 1 of `main()`.
- Enforce a `<= 1,500`-line module ceiling split cleanly into Pure State/Geometry (`UiState` + algebraic types like `FrameDamage`), Stateless Rendering (`WindowSurface` split borrows), and Typed `UiCommand` OS Side-Effects.

### Step 2 — 1:1 Inbox App Forensics (Phase 1)
Execute the 8-step zero-dependency extraction pipeline in [reverse-engineering-and-verification.md](./references/reverse-engineering-and-verification.md):
- Dissect all binaries of the stock hybrid app (`.exe`, data-layer `.dll`, `.mun`, `.mui`, `.pri`, `aero.msstyles`).
- Parse each `.xbf` v2.1 stream individually (64-bit section offsets; never Bag-of-Words sort) and carve exact `Segoe Fluent Icons` PUA codepoints (`U+E000..U+F8FF`).
- Load `.mun`/`.mui` with `LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE`, dump ordered `duib` v5 tokens, 4-byte-aligned `MENUEX`, and raw `.mun` PNG pixel colors.
- Dump Light Mode `uxtheme.dll` tables in a clean process **before** calling ordinal `#135` (`SetPreferredAppMode(2)`) for Dark Mode to prevent process-global theme contamination.
- Document implicit UI state machines, read live `%LOCALAPPDATA%` config schemas, and build a headless WIC `--screenshot` harness.

### Step 3 — Thread Decoupling & 3-Tier Survival Rendering (Phase 2)
Implement the architecture in [action-checklist.md](./references/action-checklist.md):
- Isolate telemetry and RPC/COM workers off the UI thread with explicit priority tiers (`HIGH_PRIORITY_CLASS`, UI `THREAD_PRIORITY_HIGHEST`, EcoQoS disabled, NT sampler `ABOVE_NORMAL`, metadata/RPC `LOWEST`).
- Build Tier-1 `FlipDirtyGpu`: `DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL` + persistent offscreen `canvas_bmp` + `CopyFromBitmap` + `Present1(0, DXGI_PRESENT_DO_NOT_WAIT, union_rc)` + `DXGI_ERROR_WAS_STILL_DRAWING` union accumulation + fractional-DPI `±1 px` clamping + `1000Hz` hover-signature deduplication + `FastTextCache` (`IDWriteTextLayout` + stack `[u16; 192]` UTF-16).
- Implement automatic commit-budget detection (`QueryInformationJobObject` + `GetPerformanceInfo`) cascading `Tier 1 FlipDirtyGpu (>= 72 MB)` -> `Tier 2 SoftwareGdiDc (40..72 MB or runtime TDR/OOM failover)` -> `Tier 3 PureGdiLifeboat (< 40 MB, zero D3D/D2D/DWrite/COM)`.
- Coordinate clean `WM_CLOSE` teardown (`begin_window_exit` -> `DestroyWindow` -> `WM_DESTROY` -> `PostQuitMessage`, releasing UI/COM apartments and waiting cleanly on `DiagnosticGate`; reserve `ShowWindow(SW_HIDE)` + `TerminateProcess` strictly as an optional fast-exit fallback if third-party driver detach stalls occur) and optional `--resident` `VirtualLock` hotkey standby.

### Step 4 — Window Chrome, DPI & State Machine Parity (Phase 3)
Verify every detail in [action-checklist.md](./references/action-checklist.md):
- Support Per-Monitor V2 `WM_DPICHANGED` across **all 3 tiers** (including releasing `canvas_bmp`/`backbuf_bmp` before `ResizeBuffers` and calling `DeleteObject` on Tier-3 `HFONT`s).
- Preserve `HWND_TOPMOST` by always passing `SWP_NOZORDER` on `SWP_FRAMECHANGED`, synchronizing startup `AlwaysOnTop`, and calling `HWND_NOTOPMOST` on settings reset.
- Bind selections to stable entity identities (e.g. `(pid, create_time_100ns)`), never volatile sorted array indices, and implement full keyboard navigation across every tab.

### Step 5 — x64 ABI, Systems Rust Safety & CWE Security Audit (Phase 4)
Audit every `unsafe` FFI block, safe/unsafe boundary, privilege boundary, and file/IPC path against [abi-and-security-pitfalls.md](./references/abi-and-security-pitfalls.md) and [systems-rust-essence.md](./references/systems-rust-essence.md):
- Verify compile-time struct/alignment assertions (`SYMBOL_INFOW = 88` with `offset_of!(name) == 84` and `[u16; 2001]` full `MAX_SYM_NAME` buffer, 16-byte `AlignedContext`, `Vec<u64>` NT buffers + two-pass pointer-provenance validation + disjoint `[headers_end..bytes)` trailing UTF-16 slicing, `read_unaligned`/`as_chunks`).
- Verify safe/unsafe boundaries: lock pure modules with `#![forbid(unsafe_code)]`, ratchet `#![deny(clippy::undocumented_unsafe_blocks)]` on FFI boundary modules, zero contagious `unsafe fn` on UI drawing paths, RAII `AxisClipGuard` for all Direct2D clip pairs, `Owned<HMODULE>`/`'lib` lifetime binding on dynamic DLLs (`PdhUtility`, `SymbolSession<'lib>`, `WlanApi`), zero-alloc `StackStr` on `WM_PAINT`, and zero `include!()` test hacks.
- Verify `NtQueryInformationThread` class `9` requests `THREAD_QUERY_INFORMATION`, `dbghelp.dll` is globally serialized (`DBGHELP_LOCK`/`DiagnosticGate`), and thread capture uses `PssCaptureSnapshot` or `< 1 ms` `ThreadSuspendGuard`.
- Enforce all CWE defenses (`CWE-427/426`, `CWE-119/120`, `CWE-367`, `CWE-400`, `CWE-59/22`, `CWE-78/732` native Protected DACL IFEO, `CWE-88`, `CWE-125`, `CWE-704`, `CWE-284`).

### Step 6 — Five-Dimension Hard Verification & Release Gate (Phase 5)
Run every validation check in [reverse-engineering-and-verification.md](./references/reverse-engineering-and-verification.md):
1. `cargo clippy --all-targets -- -D warnings` + unit/roundtrip/isolated-process/volatile-HKLM tests.
2. Automated release gatekeeper: `python -B scripts/verify_win11_release.py <repo_root>` (verifies PE32+ `DllCharacteristics == 0xC160` + Debug Dir Type 20 `CETCOMPAT`, dependency allowlist, `<= 1,500`-line production module ceiling, and Zero-PII).
3. Headless multi-view WIC screenshots with manual/semantic text audit.
4. JobObject progressive OOM (`80 MB -> 8 MB`), 100% CPU + Hung GUI, self-respawning process-tree freeze-and-terminate, GPU compute load, and 300-cycle GDI/USER/Handle zero-leak soak tests.
5. If a memory-thrashing test evicted `target/**/libwindows*.r*` from the Windows Standby List and slowed `rustc` 15x–30x, run the 4 MB sequential file pre-warm script before rebuilding.
6. Lock these checks into automated CI (`.github/workflows/ci.yml`) and verify Zero-PII before pushing.

## Reference Index

- [action-checklist.md](./references/action-checklist.md): Phase 0–5 engineering action checklist, host-agnostic multi-agent `git worktree` rules, and Route C (`fluent-core` + `File Explorer`) kickoff checklist.
- [systems-rust-essence.md](./references/systems-rust-essence.md): Safe/unsafe ratcheting, `AxisClipGuard` & dynamic DLL RAII, TigerStyle `MAX_*` bounds & `shrink_to`, typed `ActionError` + side-channel toast i18n, orthogonal split borrows, algebraic `FrameDamage`, zero-alloc `StackStr` `WM_PAINT` patterns, curated `[lints]`, and CI gatekeeper.
- [abi-and-security-pitfalls.md](./references/abi-and-security-pitfalls.md): Exact Win32/NT/COM/ETW/x64 ABI traps (`SYMBOL_INFOW [u16; 2001]`, disjoint UTF-16 pool provenance), RAII patterns, CWE-mapped hardening checklist, and OS-contract test isolation patterns.
- [reverse-engineering-and-verification.md](./references/reverse-engineering-and-verification.md): 8-step stock Win11 inbox app extraction methodology, Standby List warming command, and 5-dimension hard verification commands and acceptance gates.
- [verify_win11_release.py](./scripts/verify_win11_release.py): Pure stdlib read-only CLI verifying PE32+ `0xC160` + `CETCOMPAT`, dependency allowlist, `<= 1,500`-line production module ceiling, and Zero-PII.
- [evals.json](./evals/evals.json): `skill-creator` trigger precision (`should_trigger` / `should_not_trigger`) and behavioral assertion suite.
