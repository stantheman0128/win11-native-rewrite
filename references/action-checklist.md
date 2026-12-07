# Phase 0–5 Engineering Action Checklist & Route C Kickoff Guide

Use this checklist sequentially when starting, auditing, or scaling a native Windows 11 Rust rewrite.

---

## Phase 0 — Project Hygiene, Toolchain & Security Baseline

- [ ] **Create a standalone Git repository outside `scratch\`**: Place the project at `%USERPROFILE%\Projects\<project>` and open it as the active IDE/agent project *before* heavy implementation.
- [ ] **Normalize line endings, edition & compiler guardrails**:
  - Add `.gitattributes` with `* text=auto eol=lf`.
  - Set `edition = "2024"` in `Cargo.toml` and declare `[lints.rust]` (`unsafe_op_in_unsafe_fn = "deny"`) + curated `[lints.clippy]` (`ptr_as_ptr`, `missing_transmute_annotations`, `assigning_clones`, `format_push_string`, `dbg_macro`, `todo`, `mem_forget`, `explicit_iter_loop`, `manual_let_else`) per [systems-rust-essence.md](./systems-rust-essence.md).
  - Attach external unit tests via `#[path = "..."] mod unit;` rather than C-style `include!()`.
- [ ] **Pre-declare transitive `windows` crate features**: Include `Win32_System_IO` (gates `WriteFile` via `OVERLAPPED`), `Win32_System_Time` (gates `EVENT_TRACE_LOGFILEW` via `SYSTEMTIME`), `Win32_System_Kernel` (gates `GetThreadContext` via `CONTEXT`), `Win32_Security`, and `Win32_System_Diagnostics_Debug`. Import `GUID` from `windows_core::GUID` (not `Win32::Foundation`).
- [ ] **Enable PE32+ binary mitigations in `.cargo/config.toml`**:
  ```toml
  [target.x86_64-pc-windows-msvc]
  rustflags = [
      "-C", "control-flow-guard=checks",
      "-C", "link-arg=/CETCOMPAT",
      "-C", "link-arg=/HIGHENTROPYVA",
      "-C", "link-arg=/DYNAMICBASE",
      "-C", "link-arg=/NXCOMPAT",
  ]
  ```
- [ ] **Run process mitigations on line 1 of `main()`**: Call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `SetSearchPathMode(0x0000_0001 | 0x0000_8000)`, `SetProcessMitigationPolicy(ProcessImageLoadPolicy = 10, 0b0111)`, and `SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy = 6, 1)`.
- [ ] **Enforce architectural ceilings to prevent 6,000-line UI monoliths**:
  - Hard cap: **`<= 1,500` lines per source file**.
  - Separate three layers from Day 1: (1) pure state & hit-test geometry structs (100% unit-testable without D2D/HWND, locked with `#![forbid(unsafe_code)]`), (2) stateless rendering passes taking `(&Palette, &TextFormats, &TabState, clip_opt)`, (3) typed `UiCommand` enum for OS side-effects.
  - Define shared UI types in `ui/types.rs` early so split-`impl` submodules avoid `pub(crate)` visibility churn.
- [ ] **Keep CI/lint hygiene active from commit 1**: Run `cargo clippy --all-targets -- -D warnings` on every milestone and add `.github/workflows/ci.yml` + release verification early. Keep promotional/session artifacts outside the Git repo root so external reviewers see clean source only. If another agent/tool is actively editing or building the repo, treat it as strictly read-only to avoid Cargo `target/` lock contention.

---

## Phase 1 — 1:1 Inbox App Reverse Engineering

(See [reverse-engineering-and-verification.md](./reverse-engineering-and-verification.md) for exact binary offsets and parsing code.)

- [ ] Inventory every binary/resource container of the stock app (`.exe`, WinRT data-layer `.dll`, `.mun`, `.mui`, `.pri` + locale `.pri`, `aero.msstyles`).
- [ ] Parse PE32+ ILT, MSVC RTTI classes, embedded `.cpp` source paths, and `.rdata` color tables.
- [ ] Decompile each `.xbf` v2.1 stream individually (64-bit section offsets; preserve token order; never Bag-of-Words sort) and carve every `Segoe Fluent Icons` PUA codepoint (`U+E000..U+F8FF`).
- [ ] Map `.mun`/`.mui` with `LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE`; dump ordered `duib` v5 tokens, complete `RT_STRING` table, 4-byte-aligned `MENUEX`, `RT_DIALOG`, and decoded `.mun` PNG pixel histograms.
- [ ] Dump Light Mode `uxtheme.dll` tables in a clean process *before* invoking `uxtheme` ordinal `#135` (`SetPreferredAppMode(2)`) for Dark Mode, and verify `HKCU\Software\Microsoft\Windows\DWM\AccentColor` (`ABGR`) overrides.
- [ ] Formalize all implicit UI state machines (entity identity, timeouts, selection survival, axis scaling, live-freeze hotkeys, cross-tab jumps, compact views) in `docs/REVERSE_ENGINEERING_SPEC.md`.
- [ ] Ingest stock `%LOCALAPPDATA%` config strictly **read-only** with a bounded reader (`<= 256 KB`); write app-owned config to a separate path via atomic sibling temp-file swap (`MoveFileExW`) with an env-var override (`<APP>_CONFIG_PATH`) for hermetic E2E testing.
- [ ] Build headless WIC `--screenshot <path.bmp>` + telemetry `.json` flags directly into the binary.

---

## Phase 2 — Thread Decoupling, Direct Kernel Telemetry & 3-Tier Survival Rendering

### Threading & Anti-Starvation
- [ ] Boost process to `HIGH_PRIORITY_CLASS`, UI thread to `THREAD_PRIORITY_HIGHEST`, and opt out of EcoQoS (`SetProcessInformation(ProcessPowerThrottling, ControlMask = EXECUTION_SPEED, StateMask = 0)`).
- [ ] Run fast NT kernel sampler at `THREAD_PRIORITY_ABOVE_NORMAL`; isolate disk/RPC/COM/shell-icon resolvers at `THREAD_PRIORITY_LOWEST`.
- [ ] Enforce zero UI blocking: `try_read()`/`try_lock()` on shared state, `IsHungAppWindow` + `user32!InternalGetWindowText` before `GetWindowTextW`, and async `mpsc` + `PostMessageW(WM_ACTION_RESULT)` for diagnostics (WCT, stack walk, minidump).
- [ ] Keep startup & low-commit paths zero-PDH; use direct `NtQuerySystemInformation`, `\Device\PcwDrv`, `IOCTL_DISK_PERFORMANCE`, `D3DKMTQueryStatistics`, and elevated ETW (`Microsoft-Windows-Kernel-Network`) with fail-closed honest `—` when unelevated. If optional `% Processor Utility` parity is enabled, dynamically load `pdh.dll` from System32 on a background worker using co-owned `_module: Owned<HMODULE>` (`PdhUtility`).

### Tier-1 `FlipDirtyGpu` + `FastTextCache`
- [ ] Create D3D11 with `BGRA_SUPPORT | SINGLETHREADED` (Hardware -> WARP fallback) and `IDXGIDevice1::SetMaximumFrameLatency(1)`.
- [ ] Configure `DXGI_SWAP_CHAIN_DESC1`: `BufferCount = 2`, `DXGI_FORMAT_B8G8R8A8_UNORM`, `DXGI_SCALING_NONE`, `DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL`, `DXGI_ALPHA_MODE_IGNORE`.
- [ ] Maintain a persistent offscreen `canvas_bmp` (`D2D1_BITMAP_OPTIONS_TARGET`): draw clipped dirty regions (`AxisClipGuard` RAII wrapper around `PushAxisAlignedClip`/`PopAxisAlignedClip` + viewport row culling) into `canvas_bmp`, `CopyFromBitmap` ONLY the accumulated `union_rc` to `backbuf_bmp`, and call `Present1(0, DXGI_PRESENT_DO_NOT_WAIT, &params)`.
- [ ] Enforce zero-heap `WM_PAINT` rendering: pair `FastTextCache` with `StackStr<const N: usize>` (`core::fmt::Write` + `floor_char_boundary`) and stack slices instead of per-frame `format!()`/`vec![]`, and model dirty tracking with algebraic `FrameDamage { Clean, Partial(D2D_RECT_F), Full }`.
- [ ] Handle `DXGI_ERROR_WAS_STILL_DRAWING` as non-fatal: keep `canvas_valid = true` and union skipped dirty rects into `pending_present_px` for the next ready frame.
- [ ] Expand dirty rects by `±1 px` when converting DIP to physical pixels (`floor(l * s) - 1 .. ceil(r * s) + 1`, clamped) to eliminate fractional-DPI antialiasing seams.
- [ ] Deduplicate `1000Hz` `WM_MOUSEMOVE` via quantized `compute_hover_signature()`; skip `InvalidateRect` whenever unchanged.
- [ ] Implement `FastTextCache` (`thread_local!` `IDWriteTextLayout` cache keyed by `(fmt_raw, w_q_0.5dip, h_q_0.5dip, text_hash)` with full-string verification, stack `[u16; 192]` UTF-16 encoding, cap `2,048` normal / `160` `LOW_COMMIT_MODE`).
- [ ] Draw dashed curves analytically by arc-length stepping (zero per-frame `ID2D1StrokeStyle`/`ID2D1PathGeometry` allocations).
- [ ] Use **straight alpha** for `ID2D1SolidColorBrush` `D2D1_COLOR_F` (never pre-multiply CPU-side); reserve premultiplied `PBGRA` strictly for WIC/`CreateBitmap` pixel buffers.

### 3-Tier Survival Cascade, Instant Close & Resident Mode
- [ ] Detect commit budget at startup via `min(QueryInformationJobObject(JobObjectExtendedLimitInformation), GetPerformanceInfo free commit)`:
  - `>= 72 MB`: **Tier 1 `FlipDirtyGpu`**
  - `40..72 MB` (or runtime Tier-1 `DXGI_ERROR_DEVICE_REMOVED`/OOM hot-failover in the same frame): **Tier 2 `SoftwareGdiDc`** (zero `d3d11.dll`, `ID2D1DCRenderTarget` + GDI `DIBSection` partial `BitBlt`, `LOW_COMMIT_MODE` enabled)
  - `< 40 MB`: **Tier 3 `PureGdiLifeboat`** (skip `CoInitializeEx`, zero D3D/D2D/DWrite, pure `gdi32.dll`, `ULTRA_MINIMAL_MODE` enabled, survives `8 MB Commit / 4 MB WS / 1% CPU`)
- [ ] Coordinate clean `WM_CLOSE` teardown (`begin_window_exit` -> `DestroyWindow` -> `WM_DESTROY` -> `PostQuitMessage`, releasing UI/COM apartments cleanly; only fall back to `ShowWindow(hwnd, SW_HIDE)` -> `TerminateProcess(GetCurrentProcess(), 0)` if third-party driver detach stalls on `LdrShutdownProcess` are unavoidable).
- [ ] For `--resident` hotkey daemons: pre-warm hidden SwapChain -> `SetProcessWorkingSetSize` -> `VirtualLock` PE image in 64 KB chunks -> `RegisterHotKey` -> pause telemetry -> `EmptyWorkingSet` -> re-pin PE (`~1 MB` WS, `0%` CPU).

---

## Phase 3 — DPI, DWM Chrome, Interaction State Machines & Accessibility

- [ ] Declare `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` before `CreateWindowExW`.
- [ ] Handle `WM_DPICHANGED` in **all 3 tiers**: in Tier 1 call `dc.SetTarget(None)` and drop `backbuf_bmp` + `canvas_bmp` before `ResizeBuffers`; in Tier 3 call `DeleteObject` on old `HFONT`s before creating scaled fonts and scale all hit-test/column coordinates via `scaled()`.
- [ ] Configure DWM chrome: `DWMWA_USE_IMMERSIVE_DARK_MODE`, `DWMWCP_ROUND`, `DWMSBT_MAINWINDOW` (Mica), 1px top `DwmExtendFrameIntoClientArea`, `BLACK_BRUSH` + `WM_ERASEBKGND => 1`, and live `WM_SETTINGCHANGE` rebuild.
- [ ] Preserve Z-order on startup and reset: apply `HWND_TOPMOST` if saved; always pass `SWP_NOZORDER` on `SWP_FRAMECHANGED`; call `SetWindowPos(HWND_NOTOPMOST)` + `clamp_scroll()` + `persist_prefs()` on "Reset settings".
- [ ] Fix borderless `WM_NCHITTEST`: inset top in `WM_NCCALCSIZE` only when `IsZoomed`; extend caption buttons to `TITLEBAR_H - 1.0` DIP and narrow resize border from `6 px` to `2 px` over caption buttons; clamp search box left of Minimize on narrow windows.
- [ ] Guard all heatmap/percentage classifiers with `!val.is_finite() || val <= threshold` so IEEE-754 `NaN`/`±Inf` maps to neutral tier `0`.
- [ ] Track selection across sorts by logical entity identity (e.g. `(pid, create_time_100ns)`), never by `selected_idx: usize`; verify full keyboard navigation on every tab.

---

## Phase 4 — ABI & Security Audit

Execute every item in [abi-and-security-pitfalls.md](./abi-and-security-pitfalls.md) and [systems-rust-essence.md](./systems-rust-essence.md):
- [ ] Audit every `unsafe` FFI block for alignment (`Vec<u64>`, 16-byte `AlignedContext`, `read_unaligned`, `as_chunks`, two-pass pointer-provenance checks, disjoint `[headers_end..bytes)` trailing UTF-16 slices) and compile-time `size_of`/`offset_of`/`align_of` asserts.
- [ ] Audit Safe/Unsafe boundaries: lock pure modules with `#![forbid(unsafe_code)]`, ratchet `#![deny(clippy::undocumented_unsafe_blocks)]` on FFI boundary modules, remove contagious `unsafe fn` from UI draw methods, verify `AxisClipGuard` + `Owned<HMODULE>`/`'lib` DLL RAII guards, and run `cargo +nightly miri test` (`-Zmiri-strict-provenance`) on pure buffer parsers.
- [ ] Verify all CWE controls (`CWE-427/426`, `CWE-119/120`, `CWE-367`, `CWE-400`, `CWE-59/22`, `CWE-78/732`, `CWE-88`, `CWE-125`, `CWE-704`, `CWE-284`).
- [ ] Add roundtrip + whitespace-variation + fuzz unit tests for every custom zero-dependency parser/serializer (never assume minified `"key":[` matches pretty `"key": [`).

---

## Phase 5 — Verification, Workflow Traps & Release Hygiene

- [ ] Run the 5-dimension verification matrix in [reverse-engineering-and-verification.md](./reverse-engineering-and-verification.md) and `python -B scripts/verify_win11_release.py <repo_root>`.
- [ ] **Rust & Agent Tooling Traps to Avoid**:
  - **Multi-occurrence edits**: Always include 5–10 lines of unique enclosing context (function signature/struct name) in targeted edits, verify the tool reports exactly 1 replacement, and never batch parallel edits to overlapping lines in the same file.
  - **Disjoint borrows (`E0506`)**: Prefer free helpers `sort_procs(&self.snap.processes)` over `&self -> Vec<&T>` methods when mutating sibling fields like `self.selected_identity`.
  - **Standby List `rustc` stall (15x–30x slower)**: After running any large memory-thrashing test, sequentially pre-warm `target/**/libwindows*.r*` with 4 MB buffered reads before invoking `cargo` (do not waste time blaming `CARGO_INCREMENTAL` or `const` asserts).
  - **Desktop Sandbox**: Do not rely on `Graphics.CopyFromScreen` inside sandboxed shells; use built-in WIC `--screenshot` flags + visual inspection.
- [ ] Scrub local paths/PII (`git grep -i "<username>"` + `scripts/verify_win11_release.py`) before publishing.

---

## Route C Scaling Kickoff Checklist (`fluent-core` Workspace & `File Explorer`)

When scaling beyond a single app, adopt **Route C** (keep NT kernel/DWM; unify native Rust userland in a Cargo Workspace `win11-native-suite/`):

### Workspace Layout
- `crates/fluent-core`: Shared zero-third-party-crate rendering/UI engine (`FlipDirtyGpu`, `FastTextCache`, `AxisClipGuard`, `StackStr`, Light/Dark/Mica/Accent tokens, Per-Monitor V2 DPI, virtualized table/list/tree/tabs/menus/dialogs, 3-tier fallback).
- `crates/nt-sys-bridge`: Shared safe NT/Win32/COM layer (prefer `windows-sys` for pure C/NT structs/syscalls and `windows` strictly for COM; `Vec<u64>` + provenance-checked buffers, `AlignedContext`, `DiagnosticGate`, `PssCaptureSnapshot`, `write_file_no_reparse`, `(pid, create_time)` guards, timeout-isolated COM STA worker pool).
- App crates: `taskmgr`, `explorer`, `search` (NTFS MFT/USN `< 5 ms`), `notepad` (`CreateFileMapping` + Piece Table), `photos` (WIC + D2D GPU zoom), `quick-control` (80% public APIs + `ms-settings:` deep-links for the 20% undocumented Broker/Inbox-Capability pages).

### Next Target: `File Explorer` (`CabinetWClass`) Kickoff Rules
- [ ] **Strict scope boundary**: Replace ONLY the `CabinetWClass` file manager window (`Win+E`); **never** replace or hook the `explorer.exe` Desktop Shell Host (Taskbar / `Winlogon\Shell`), Windows Defender (ELAM/PPL), or DWM.
- [ ] **Dual-track data engine**:
  - *Fast-path*: Local filesystem directories via batched `NtQueryDirectoryFileEx` + `fluent-core` virtualized list (`< 15 ms` open, smooth 100k+ files).
  - *Compat-path*: Virtual namespaces (`This PC`, `Recycle Bin`, `Network`, MTP, OneDrive) via `IShellFolder` / `ITEMIDLIST` (PIDL).
- [ ] **Delegate dangerous/extensible Shell operations to Windows COM**:
  - Copy / Move / Delete / Recycle Bin / `Ctrl+Z` Undo -> **`IFileOperation`**.
  - Context menus & Drag-and-Drop -> **`IContextMenu`**, **`IDropSource`/`IDropTarget`** inside **timeout-isolated COM STA workers** so buggy third-party Shell Extensions cannot freeze UI rendering.
  - Thumbnails & Instant Search -> Async **`IShellItemImageFactory`** + NTFS USN Journal (elevated) or parallel `NtQueryDirectoryFileEx` (unelevated).
- [ ] **Host-agnostic multi-agent orchestration (Claude Code, Codex, Cursor, Antigravity)**: Separate read-only planning/audit discovery from code edits. Assign parallel coding workers strictly **file-disjoint work packages** inside isolated **`git worktree add`** checkouts (so sibling workers never contend on the same Cargo `target/` directory lock), merge cleanly into an integration branch, and run `cargo clippy --all-targets -- -D warnings` + `cargo test` between Stage 1 (parallel) and Stage 2 (sequential core UI/event-loop changes) — pairing naturally with [`software-architecture-audit`](https://github.com/stantheman0128/software-architecture-audit).
