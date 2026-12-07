# Win32 / NT / COM / ETW / x64 ABI & CWE Security Hardening Reference

Concrete rules, byte layouts, RAII patterns, and CWE mitigations verified on x86_64 Windows 11 (`10.0.26100+`).

---

## 1. Critical Win32 / NT / ETW / x64 ABI Traps & Fixes

### 1.1 `SYMBOL_INFOW` x64 Size (`88` Bytes) & `MAX_SYM_NAME (2000)` Truncation Trap
- **Trap A (Header size)**: In `dbghelp.h`, `SYMBOL_INFOW` ends with `WCHAR Name[1]`. On x86_64 Windows, `offsetof(SYMBOL_INFOW, Name) == 84` (`alignof == 8`), so `84 + 2 = 86` pads to **`sizeof(SYMBOL_INFOW) == 88`**. Computing `size_of::<SymbolInfoW>() - (N - 1) * 2` on an even-padded inline array gives **`90`**, causing `SymFromAddrW` to fail silently with `ERROR_INVALID_PARAMETER`.
- **Trap B (`NameLen` untruncated length & embedded NUL)**: `SymFromAddrW` writes up to `max_name_len` code units (including NUL) yet sets `NameLen` to the *untruncated* symbol length up to **`MAX_SYM_NAME (2000)`**. Using a tiny `name: [u16; 256]` drops long C++/Rust mangled symbols (`>= 257` chars) and embeds a trailing NUL when `NameLen == 256`, which truncates Win32 `CF_UNICODETEXT` clipboard copy.
- **Fix**:
  ```rust
  const MAX_SYM_NAME_LEN: usize = 2000;
  const SYMBOL_INFOW_BASE_SIZE: u32 = 88;

  #[repr(C)]
  struct SymbolInfoW {
      // ... standard 84-byte SYMBOL_INFOW header ...
      name: [u16; MAX_SYM_NAME_LEN + 1],
  }
  const _: () = assert!(std::mem::offset_of!(SymbolInfoW, name) == 84);
  // sym.size_of_struct = SYMBOL_INFOW_BASE_SIZE;
  // sym.max_name_len = MAX_SYM_NAME_LEN as u32;
  // When decoding:
  // let avail = (sym.name_len as usize).min(MAX_SYM_NAME_LEN);
  // let len = sym.name[..avail].iter().position(|&c| c == 0).unwrap_or(avail);
  // String::from_utf16_lossy(&sym.name[..len])
  ```

### 1.2 x64 `CONTEXT` 16-Byte Alignment (`windows` Crate 0.61 Trap)
- **Trap**: AMD64 native `CONTEXT` requires **16-byte alignment** (XMM registers), whereas `windows` crate `0.61` only guarantees 8-byte alignment.
- **Fix**:
  ```rust
  #[repr(C, align(16))]
  struct AlignedContext(CONTEXT);
  const _: () = assert!(std::mem::align_of::<AlignedContext>() >= 16);
  ```

### 1.3 `dbghelp.dll` Serialization, Thread Capture & Safe Symbol Search
- **Single-threaded requirement**: All `dbghelp.dll` functions (`SymSetOptions`, `SymInitializeW`, `StackWalk64`, `SymFromAddrW`, `SymCleanup`, `MiniDumpWriteDump`) are **process-globally single-threaded**.
- **Fix**:
  - Guard **both** stack walks and minidumps under a single crate-wide mutex/gate (`DBGHELP_LOCK` / `DiagnosticGate` with `begin_close()` / `wait_for_active()`).
  - Wrap `SymInitializeW` in a `SymGuard` RAII struct calling `SymCleanup(h_proc)` on `Drop`, and wrap dynamic `LoadLibraryExW` `HMODULE`s in `windows::core::Owned`.
  - **Never pass `NULL` to `SymInitializeW(..., UserSearchPath)`** (probes CWD, `_NT_SYMBOL_PATH`, and remote servers). Pass explicit `w!(r"C:\Windows\System32")` with `SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS`.
  - **StackFrame64**: `kd_help: [u8; 112]`, `ADDR_MODE_FLAT = 3`, `IMAGE_FILE_MACHINE_AMD64 = 0x8664`; check `IsWow64Process2` before unwinding x64 frames.
  - **Preferred non-freezing thread capture**: Use **`PssCaptureSnapshot(PSS_CAPTURE_THREADS | PSS_CAPTURE_THREAD_CONTEXT)`** + `PssWalkSnapshot` (bounded e.g. `MAX_SNAPSHOT_THREADS = 1024`, RAII `LocalSnapshot(HPSS)` + `Owned<HPSSWALK>`) so a suspended target thread holding the NT loader lock or heap lock cannot deadlock the inspector.
  - **If using `SuspendThread`**: Wrap immediately in `struct ThreadSuspendGuard(HANDLE)` calling `ResumeThread` on `Drop`, skip `GetCurrentThreadId()`, and keep `SuspendThread` + `GetThreadContext` + raw `u64` PC capture inside a tight `< 1 ms` inner block that drops `_resume_guard` *before* calling `SymFromAddrW`.

### 1.4 `NtQueryInformationThread` Class `9` Access Right Trap
- **Trap**: `OpenThread(THREAD_QUERY_LIMITED_INFORMATION, ...)` works for `GetThreadTimes`, but `NtQueryInformationThread(ht, 9 /* ThreadQuerySetWin32StartAddress */, &mut addr, 8, &mut ret_len)` fails with `STATUS_ACCESS_DENIED`, rendering every thread start address as `0x0`.
- **Fix**:
  ```rust
  let ht = OpenThread(THREAD_QUERY_INFORMATION, false, tid)
      .or_else(|_| OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, tid))?;
  ```
  Handle kernel PIDs `<= 4` and denied PPL processes gracefully with explicit metadata fallback.

### 1.5 NT / Win32 Buffer Alignment & Pointer Provenance (`CWE-704`)
- **Trap**: Casting `Vec<u8>` (1-byte aligned) to `*const SystemProcessInformation` (8-byte aligned), `*const WAITCHAIN_NODE_INFO`, or `*const u16` is immediate **Rust Undefined Behavior**.
- **Fixes**:
  1. Allocate NT/WCT query buffers as **`Vec<u64>`**, growing by `needed_bytes.div_ceil(8)` on `STATUS_INFO_LENGTH_MISMATCH (0xC0000004)` with bounded retries (`<= 4`) and `try_reserve_exact`.
  2. Assert exact x64 NT struct sizes at compile time:
     ```rust
     const _: () = assert!(std::mem::size_of::<SystemProcessInformation>() == 0x100);
     const _: () = assert!(std::mem::size_of::<SystemThreadInformation>() == 0x50);
     const _: () = assert!(std::mem::size_of::<SystemProcessorPerformanceInformation>() == 0x30);
     ```
  3. Validate alignment & bounds `(offset & 7) == 0 && offset + size_of::<T>() <= returned_len` and verify the entire linked chain & thread array in Pass 1 before publishing rows or mutating delta state.
  4. **Strict Provenance & Disjoint Trailing UTF-16 String Pools**: Re-derive every OS-populated interior pointer (`UNICODE_STRING.Buffer`, `TOKEN_USER.User.Sid`, `ENUM_SERVICE_STATUS_PROCESSW` strings, `VerQueryValueW` results) via `ptr.addr().checked_sub(base.addr())`, verifying alignment, sub-range bounds, and `SID` (`revision == 1 && sub_authority_count <= 15`) strictly within the borrowed slice. When a Win32 API packs fixed struct headers at `[0..headers_end)` followed by trailing UTF-16 strings at `[headers_end..bytes)` (e.g. `EnumServicesStatusExW`, where `ENUM_SERVICE_STATUS_PROCESSW` contains 4 bytes of trailing struct padding at bytes `52..56`), construct the `&[u16]` string pool strictly over the **disjoint** `[headers_end..bytes)` sub-range (never `&buf[..bytes]`) so no typed `&[u16]` slice aliases uninitialized struct padding under Strict Provenance / Tree Borrows.
  5. For arbitrarily aligned byte slices (`RegEnumValueW`, `GetClipboardData`, `IP_ADAPTER_UNICAST_ADDRESS_LH`, `WlanQueryInterface`, DIB pixels), use `std::ptr::read_unaligned` or `slice::as_chunks::<2>()` / `as_chunks::<4>()`. Unit-test UTF-16LE decoders with an explicit odd byte offset (`&raw[1..]`).

### 1.6 Direct Kernel Sensors, ETW Elevation Boundary & Hung Windows
- **Zero-PDH kernel counters**:
  - CPU perf: `\Device\PcwDrv` GUID `{B4FC721A-0378-476F-89BA-A5A79F810B36}`, CounterIds `24`/`25`, 72-byte `PERF_COUNTER_IDENTIFIER`.
  - Disk perf: `IOCTL_DISK_PERFORMANCE` (`0x00070020`), `DesiredAccess = 0`, 88-byte output buffer.
  - GPU (`D3DKMTQueryStatistics`): x64 query union at byte offset **`800`** (`Type = 3` Segment, `5` Node, `6` ProcessNode); `KMTQAITYPE_NODEMETADATA (25)` packed **`78` bytes**; `KMTQAITYPE_ADAPTERPERFDATA (62)` temperature in **deci-Celsius** (`temp >= 150 => temp / 10`).
  - Hyper-V VM detection: CPUID Leaf 1 ECX bit 31 is true on bare-metal Hyper-V hosts; cross-check Leaf `0x4000_0003` EBX bit 0 (`is_root_partition`) and set `is_vm = !is_root_partition`.
- **ETW network boundary & `<autoElevate>`**:
  - Consume `Microsoft-Windows-Kernel-Network` (`GUID {7dd42a49-5329-4832-8dfd-43d979153a88}`), Event IDs `10/11` (TCPv4), `26/27` (TCPv6), `42/43` (UDPv4), `58/59` (UDPv6), `EventDescriptor.Version == 0`, reading `PID: u32` at offset `0` and `size: u32` at offset `4` via `read_unaligned` (`UserDataLength >= 8`, cap `<= 64 MiB`). Ensure `CloseTrace` + `ControlTraceW(EVENT_TRACE_CONTROL_STOP)` RAII cleanup (`OwnedSession`).
  - Stock `Taskmgr.exe` gets silent High IL only via Microsoft-signed System32 `<autoElevate>true</autoElevate>`. If `StartTraceW` returns `ERROR_ACCESS_DENIED (5)` unelevated, report unavailable (`—`); **never** fake network bytes from `OtherTransferCount`.
- **Hung-window deadlock prevention**: Check `IsHungAppWindow(hwnd)` first and read titles via `user32!InternalGetWindowText` (reads kernel cache without sending `WM_GETTEXT`).
- **`VirtualLock` quota trap**: Default Windows minimum working set caps `VirtualLock` below `~1.4 MB`. Always call `SetProcessWorkingSetSize(hp, (size_of_image + 2 MiB).max(4 MiB), 48 MiB)` before locking the PE image in 64 KB chunks.

---

## 2. Complete CWE-Mapped Security Hardening Checklist

| CWE | Vulnerability Class | Mandatory Native Rust/Win32 Control |
| :--- | :--- | :--- |
| **CWE-427 / CWE-426** | DLL Hijacking / Search Path Planting | Line 1 of `main()`: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `SetSearchPathMode(0x0000_0001 \| 0x0000_8000)`, `ProcessImageLoadPolicy (10) = 0b0111` (`NoRemoteImages \| NoLowMandatoryLabelImages \| PreferSystem32Images`), `ProcessExtensionPointDisablePolicy (6) = 1`. Every dynamic DLL uses `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`. Resolve system tools via `GetSystemDirectoryW` / `GetWindowsDirectoryW` (not `%PATH%` or volatile env). |
| **CWE-119 / CWE-120** | Memory Corruption / ROP / JOP | `.cargo/config.toml` enabling `-C control-flow-guard=checks`, `/CETCOMPAT`, `/HIGHENTROPYVA`, `/DYNAMICBASE`, `/NXCOMPAT`. Verify PE32+ **`DllCharacteristics == 0xC160`** and Debug Directory Type `20` flag `0x0001` (`CETCOMPAT`). |
| **CWE-367** | PID-Reuse TOCTOU & Spoofed PPID | Carry `(pid, create_time_100ns)` universally (`VerifiedProcess(OwnedHandle)`). Before *any* kill/suspend/priority/affinity/efficiency/wait-chain op, verify `GetProcessTimes` within `<= 10_000` ticks (`1 ms`). For process trees, require `child.create_time >= parent.create_time`, cycle `HashSet`, and hard-exclude `pid <= 4` and `self_pid`. For wait chains, verify thread ownership via `GetProcessIdOfThread`. |
| **CWE-400** | Fork-Bomb / Self-Respawning Process Tree | Two-phase atomic kill: Phase 1 opens and freezes **all** verified nodes via `ntdll!NtSuspendProcess` (with RAII `SuspendedMember` rollback on failure); Phase 2 calls `TerminateProcess` on every frozen handle. |
| **CWE-59 / CWE-22** | Symlink / Junction Overwrite, Path Traversal, ADS, SMB NTLM Leak | Whitelist dump stems `[A-Za-z0-9_.-]` (reject `..`, `\`, `/`, `:`, leading `.`). Reject empty, UNC (`\\`, `//`, mixed-slash `\/` & `/\`), and NT kernel device prefixes (`\??\`, `\\?\`) in file writes and PE version queries; pass `SHGFI_USEFILEATTRIBUTES` on UNC paths for icons. Check `GetFileAttributesW` for `FILE_ATTRIBUTE_REPARSE_POINT` and open with `CREATE_NEW \| FILE_FLAG_OPEN_REPARSE_POINT \| SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION`. For persisted config files, write to a unique sibling temp file, flush, and atomically swap via `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` with RAII temp-file cleanup on failure. For minidumps, use **atomic delete-on-close staging**: open `GENERIC_WRITE \| DELETE` with `FILE_SHARE_MODE(0)`, immediately set `FileDispositionInfo { DeleteFile: true }`, rewind/truncate on fallback retry, and clear `DeleteFile: false` only after full success. |
| **CWE-78 / CWE-732** | OS Command Injection & Weak ACLs in Elevated IFEO Install | **Never** invoke `cmd.exe` or `powershell.exe` for privileged setup. Elevate self via `ShellExecuteW("runas", self_exe, "--elevated-...")` and execute 100% native Win32: `CreateDirectoryW`, reparse checks, Protected DACL SDDL **`D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`** via `ConvertStringSecurityDescriptorToSecurityDescriptorW` + `SetFileSecurityW`, `CopyFileW`, and `RegCreateKeyExW`/`RegSetValueExW`. On uninstall, verify `Debugger` value actually points to this app before deleting (never clobber Process Explorer or other tools). |
| **CWE-88** | IFEO Debugger Argument Injection | When `--ifeo` is present, `sanitize_cli_args()` strips **all** trailing arguments (`(true, Vec::new())`) and disables every privileged, screenshot, or debug-probe branch. |
| **CWE-125 / CWE-704** | Clipboard OOB Read & Destructive Write Order | Bound `CF_UNICODETEXT` reads to `(GlobalSize(hdata) / size_of::<u16>()).min(MAX)` via `read_unaligned` with guaranteed `GlobalUnlock` / `CloseClipboard`. When writing clipboard, allocate, copy, and unlock `GlobalAlloc` *before* calling `EmptyClipboard()` so allocation failure preserves existing clipboard data. |
| **CWE-284 / CWE-290** | Cross-Process Window Message Spoofing | Gate all automation/test IPC (`WM_*` kill/ping probes) behind explicit `--test-probes` (default `false` in production, forcibly `false` under `--ifeo`). |

---

## 3. Zero-Mutation OS-Contract Testing Patterns

- **Volatile HKLM Registry Sandbox**: Create a `REG_OPTION_VOLATILE` key under `HKCU` with a GUID nonce marker, spawn an isolated child test calling `RegOverridePredefKey(HKEY_LOCAL_MACHINE, Some(volatile_key))`, verify the nonce through `HKEY_LOCAL_MACHINE`, and test real shipped HKLM IFEO code with zero host registry mutation.
- **Win32 ABI Function-Pointer Seams**: Define lightweight vtable structs (`TraceCalls`, `ClipboardApi`, `WctApi`, `ServiceApi`) so error/retry/boundary paths are unit-tested at the exact Win32 ABI seam without mocking away production logic.
- **PID-Authenticated Isolated Child Tests**: Run irreversible process-global assertions (`SetProcessMitigationPolicy`, `HIGH_PRIORITY_CLASS`, `VirtualLock` audited via `QueryWorkingSetEx` `VALID_LOCKED = 1 | (1 << 22)`, `SHUTTING_DOWN`) in dedicated child processes authenticated over a private stdin pipe so sibling tests stay uncontaminated.
