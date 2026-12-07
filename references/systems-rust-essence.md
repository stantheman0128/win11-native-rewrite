# Systems Rust Essence for Native Windows 11 Rewrites

High-signal Rust engineering patterns curated for zero-third-party-crate, low-commit Win32 / NT / Direct2D / COM applications. Synthesized from Trail of Bits `rust-review` / `unsafe_rust_review`, `rewrite-rs`, selectively filtered Microsoft Pragmatic Rust Guidelines, and `min-sized-rust`.

---

## 1. Safe / Unsafe Abstraction Boundaries

- **Enforce `unsafe_op_in_unsafe_fn = "deny"`**: Keep every `unsafe` call explicitly scoped inside `unsafe { ... }` blocks with a concise `// SAFETY:` comment explaining the upheld invariant.
- **Module-Level Safety Ratcheting**:
  - Lock 100% pure state, geometry, error, and i18n modules with **`#![forbid(unsafe_code)]`** so future edits cannot silently introduce raw pointers or FFI into safe layers.
  - Ratchet **`#![deny(clippy::undocumented_unsafe_blocks)]`** onto raw-memory, FFI, and handle-boundary modules (e.g., `buffers.rs`, `etw_net.rs`, `render_backend.rs`, `win11_config.rs`, `startup.rs`, `theme.rs`) once every `unsafe {}` block carries an explicit `// SAFETY:` invariant proof.
- **No Contagious `unsafe fn`**: Never mark high-level UI, layout, or drawing functions `unsafe fn` merely because their bodies call Direct2D/Win32 COM APIs. Reserve `unsafe fn` strictly for functions that impose soundness preconditions on callers (raw pointer validity, lifetime guarantees, or ABI preconditions).
- **Dynamic DLL & Handle RAII (`Owned<HMODULE>` + RFC 1857 Drop Order / `'lib` Lifetimes)**:
  - Never let dynamically resolved function pointers outlive their originating `HMODULE`.
  - **Pattern A (Co-owned module, e.g. `PdhUtility`)**: Store `_module: Owned<HMODULE>` in the same struct *after* the query/handle fields and close handles inside `Drop::drop`. Rust guarantees `Drop::drop` runs before field destructors, so handles close before `FreeLibrary`.
  - **Pattern B (Borrowed module lifetime, e.g. `SymbolSession<'lib>`)**: Carry `PhantomData<&'lib HMODULE>` and accept `_module: &'lib Owned<HMODULE>` in `open()` so the borrow checker forbids dropping the DLL before the session closes.
- **Pair Every Stateful Win32 / Direct2D Resource with `#[must_use]` RAII Guards**:
  - Wrap `PushAxisAlignedClip`/`PopAxisAlignedClip` in `AxisClipGuard<'a>(&'a ID2D1RenderTarget)` so early `return` or `?` cannot leave the Direct2D clip stack unbalanced. Drop explicitly before `EndDraw()` or outer unclipped overlays.
  - Wrap `WlanOpenHandle`/`WlanCloseHandle`, `WlanFreeMemory`, `SymInitializeW`/`SymCleanup`, `OpenClipboard`/`CloseClipboard`, `GlobalLock`/`GlobalUnlock`, and `SuspendThread`/`ResumeThread` in single-purpose `Drop` guards.
- **Explicit Transmutes & Pointer Casts**:
  - Always annotate function-pointer transmutes (`std::mem::transmute::<Proc, TargetFn>(ptr)`) and enforce `missing_transmute_annotations = "deny"`.
  - Use `.cast::<T>()` / `std::ptr::from_ref(&x).cast::<c_void>()` (`ptr_as_ptr = "deny"`) so pointer casts cannot accidentally drop `const` or mutate provenance.
  - **Do NOT enable `clippy::borrow_as_ptr` globally** on Win32 codebases: it triggers hundreds of false-positive rewrites on initialized stack out-parameters passed as `&mut out` to `windows` crate bindings.

---

## 2. Orthogonal Structs & Algebraic State Modeling

- **Split Borrows Over `.take().unwrap()`**:
  - Separate Win32/GPU rendering surfaces (`WindowSurface` owning D2D/DWrite factories, device icons, and `backend: Option<RenderBackend>`) from pure application/tab state (`UiState`), so rendering flows cleanly as `surface.render(hwnd, hub, &mut state)` without moving fields out via `.take().unwrap()`.
  - Retain `Option<RenderBackend>` inside `WindowSurface` intentionally: headless unit tests and `--screenshot` WIC harnesses run without an `HWND`, and DXGI single-swapchain rules require dropping the failed swapchain *before* recreating a fallback backend on the same `HWND` during GPU TDR/OOM failover.
- **Group Root State Into Domain Sub-Structs**: Avoid flat 100+ field root UI structs; group cohesive subsystem anchors (e.g., `PerfIdentityAnchors`, `MenuTargetSnapshot`, `SnapshotSyncTracker`, `AsyncEpochTracker`) to tighten ownership and unlock compiler split-borrows.
- **Make Illegal States Unrepresentable**:
  - Collapse coupled boolean + option pairs (`full_dirty: bool` + `pending_dirty_dip: Option<D2D_RECT_F>`) into a single algebraic enum:
    ```rust
    pub enum FrameDamage {
        Clean,
        Partial(D2D_RECT_F),
        Full,
    }
    ```
  - Enforce logical entity identities (`ProcessIdentity(pid, create_time_100ns)`) across commands, selections, and telemetry channels instead of bare `u32` PIDs or volatile row indices.
  - Distinguish coordinate units (`Dip` vs physical `Px`) via explicit helpers or newtypes to avoid ad-hoc `as f32` / `as i32` truncation bugs.

---

## 3. Zero-Allocation Hot Paths, Explicit Bounds & Curated Systems Guidelines

### Explicitly Excluded Generic Rust Guidelines
Do **not** import generic backend/cloud Rust rulesets (e.g. raw `microsoft/rust-guidelines/agents/all.txt` or web-oriented Rust skills) verbatim. Exclude these 5 rules on zero-dependency Win32 STA apps:
1. **`M-APP-ERROR` (`anyhow`)**: Violates zero-third-party-crate policy and boxes dynamic error payloads on the heap.
2. **`M-ERRORS-CANONICAL-STRUCTS` (`std::backtrace::Backtrace` error structs)**: Capturing backtraces and heap-boxing causes on routine `ERROR_ACCESS_DENIED` / PPL process probes spikes commit usage and bloats `.text` with symbol unwind tables.
3. **`M-MIMALLOC-APPS`**: Adding a custom global allocator violates zero-dependency simplicity and increases baseline commit under `8 MB` JobObject limits.
4. **`M-LOG-STRUCTURED` (`tracing`)**: Pulls heavy macro/subscriber trees unsuitable for native desktop tools.
5. **`M-TYPES-SEND`**: Win32 `HWND`, Direct2D targets, and `ComApartment(PhantomData<Rc<()>>)` are intentionally `!Send` to enforce thread affinity at compile time.

### Adopted Hot-Path, Bounds & Boundary Rules
- **TigerStyle Explicit `MAX_*` Ceilings & Post-Spike `shrink_to`**:
  - Bound every Win32/driver enumeration loop and buffer with compile-time constants (`MAX_DXGI_ADAPTERS`, `MAX_SERVICE_PAGES`, `MAX_WINDOWS_PER_PROCESS`, `MAX_PROCESS_INFO_BYTES`) so a faulty driver or window-bomb never hangs or OOMs.
  - Prune dead PID/device map entries periodically (even while minimized or paused) and call `shrink_to(...)` on transient spike buffers so steady Working Set stays flat after bursts.
- **Zero-Heap `WM_PAINT` Discipline**:
  - Pair `FastTextCache` (`[u16; 192]` UTF-16 stack buffer) with a zero-dependency `StackStr<const N: usize>` (`core::fmt::Write` + `str::floor_char_boundary` for panic-free multi-byte UTF-8 truncation) and stack slices (`&[&[...]]`) so `draw_*` functions execute with zero per-frame `format!()` or `vec![]` allocations.
- **Zero-Alloc Substring & PID Search**:
  - Replace `.to_ascii_lowercase().contains(&q)` in search filters and 1 Hz telemetry loops with byte-window `eq_ignore_ascii_case` (always guarding `if needle.is_empty() { return true; }` before `.windows(needle.len())` to avoid `.windows(0)` panics), and format numeric PIDs into `StackStr<16>`.
- **Buffer Reuse (`M-MEM-REUSE`)**:
  - Enforce `assigning_clones = "deny"` (`.clone_from()` / `.clone_into()` reuses existing `String`/`Vec` heap capacity across 1 Hz sampler ticks) and `format_push_string = "deny"` (`write!(s, ...)` instead of `s.push_str(&format!(...))`).
  - **Cache-Origin `Arc<str>`**: Only adopt `Arc<str>` for shared immutable metadata when constructed once at the cache origin (`PidMeta`/`ExeMeta`). Never convert `String -> Arc<str>` per tick—`Arc<str>` must allocate a new header-prefixed buffer and copies the bytes, causing double allocation.
- **Typed Boundary Errors & Side-Channel Toast Localization**:
  - Replace stringly-typed `Result<T, String>` OS/config action boundaries with a zero-dependency typed error enum (`ActionError` implementing `Display` + `Error` + `From<windows::core::Error>`, kept `#![forbid(unsafe_code)]`).
  - Route secondary UI feedback surfaces (status-bar toasts, async diagnostic completions, error banners) through the i18n catalog (`localize_status_toast`) rather than leaking hardcoded English error strings into localized UIs.
- **Binary Size vs. Latency Realism**:
  - Optimize for physical OS metrics—steady Working Set (`~6 MB`), `8 MB Commit` survival, and `< 0.3 ms` dirty-rect rendering at `opt-level = 3`—rather than chasing arbitrary `.exe` byte thresholds (`~1.3–2.2 MiB` is healthy for a full multi-tab localized native app with fat LTO). Never downgrade to `opt-level = "s"` if it regresses frame latency.
  - When scaling to a multi-app workspace, use zero-overhead `windows-sys` for pure C/NT structs and syscalls, reserving `windows` for COM interfaces that benefit from typed reference counting.

---

## 4. Compiler Guardrails, Test Hygiene & Automated Windows CI

- **Edition & `[lints]`**: Target `edition = "2024"` and declare strict, high-signal lints directly in `Cargo.toml` (or `[workspace.lints]`):
  ```toml
  [lints.rust]
  unsafe_op_in_unsafe_fn = "deny"

  [lints.clippy]
  ptr_as_ptr = "deny"
  missing_transmute_annotations = "deny"
  assigning_clones = "deny"
  format_push_string = "deny"
  dbg_macro = "deny"
  todo = "deny"
  mem_forget = "deny"
  explicit_iter_loop = "deny"
  manual_let_else = "deny"
  ```
- **Proper Test Submodules (No `include!()`)**: Attach external unit test files with `#[path = "..."] mod unit;` rather than C-style `include!("../tests/unit/...")`, preserving `rustfmt` and IDE diagnostics.
- **Miri on Pure Buffer Parsers**: Run `cargo +nightly miri test` with `-Zmiri-strict-provenance` on pure slice/pointer parsers (`buffers.rs`) to mechanically verify alignment, provenance, and Tree Borrows compliance.
- **Automated Windows CI Gatekeeper**: Commit `.github/workflows/ci.yml` running `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`, `python -B scripts/verify_win11_release.py .` (PE32+ `0xC160` + `CETCOMPAT`, dependency allowlist, `<= 1,500`-line production ceiling, Zero-PII), and a headless `--screenshot` smoke pass on every push and PR.
