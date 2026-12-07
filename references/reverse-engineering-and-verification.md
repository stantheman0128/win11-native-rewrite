# 1:1 Inbox App Reverse-Engineering Pipeline & 5-Dimension Verification Guide

Zero-dependency forensic extraction steps (Python 3 + built-in Windows DLLs) and adversarial release verification gates.

---

## 1. 8-Step Repeatable 1:1 Inbox App Extraction Pipeline

Modern Windows 11 inbox apps are multi-binary hybrids (e.g. `Taskmgr` spans `Taskmgr.exe`, `TaskManagerDataLayer.dll`, `Taskmgr.exe.mun`, `<locale>\Taskmgr.exe.mui`, `Windows.UI.TaskManager.pri`, and `aero.msstyles`).

### Step 1 — PE32+ Header, ILT, MSVC RTTI, Source Paths & `.rdata` Colors
- Parse PE32+ offline without executing code: `pe_off = u32_le(0x3C)`, `opt_magic == 0x20B` (PE32+), Data Directories at `opt_off + 112` (Export `+0`, Import `+8`).
- Walk 20-byte `IMAGE_IMPORT_DESCRIPTOR` + 64-bit ILT thunks (`<Q`; bit 63 = ordinal) to expose real kernel/WinRT boundaries (e.g. `PcwCollectData`, `NtQueryWnfStateData`).
- Regex-carve MSVC RTTI vtables (`rb"\.\?A[VU][A-Za-z0-9_@?$<>]{3,120}@@"`) and internal build paths (`*.cpp`, `*.xaml.g.hpp`) to enumerate hidden views/subsystems (`tmsmallview.cpp`, `endtask.cpp`, `uicolors.cpp`).
- Search `.rdata` for both `(R, G, B)` and `(B, G, R)` triplets of known accent colors and dump surrounding dwords as both Win32 `COLORREF` (`0x00BBGGRR`) and `ARGB`.

### Step 2 — `.pri` (`mrm_pri2`) & Per-Stream XBF v2.1 Parsing + Fluent Icon Carving
- Confirm `b"mrm_pri2"` at offset `0`; locate `[mrm_dataitem]` and every `b"XBF\x00"` stream.
- XBF v2.1 layout at each signature: `magic (4B)`, `metadata_size (u32)`, `node_size (u32)` -> total span `12 + metadata_size + node_size`, `major (u32 = 2)`, `minor (u32 = 1)`, followed at `+0x14` by **64-bit (`u64`)** section offsets relative to `stream_start + 12` (reading as `u32` corrupts counts).
- Extract ordered UTF-16LE tokens strictly inside each stream span (**never** `Sort-Object -Unique` across streams).
- Tag every PUA character (`0xE000..=0xF8FF`) inline as `GLYPH(U+XXXX)` beside its adjacent control name. Never guess glyphs—the same action often differs across tabs (e.g. `End task` is `U+E733` on `Processes` vs `U+F140` on `Details`/`Home`).
- For localized `pris\*.<locale>.pri`, seek to the last `b"[mrm_dataitem]"` and run **both** UTF-8 and UTF-16LE null-terminated scanners.

### Step 3 — `LoadLibraryExW` Resource-Only Mapping & DirectUI `UIFILE` (`DUIB` v5)
- Always load `.exe`/`.mun`/`.mui`/`.dll` with `LOAD_LIBRARY_AS_DATAFILE (0x02) | LOAD_LIBRARY_AS_IMAGE_RESOURCE (0x20)` (never triggers `DllMain`).
- Enumerate `(Type, Name, Size)` via `EnumResourceTypesW` -> `EnumResourceNamesW` (`IS_INTRESOURCE`: `(ptr >> 16) == 0`).
- Dump `"UIFILE"` blobs (`duib` v5 header: `b"duib"` + version `5`), preserving file-offset order of 2-byte aligned UTF-16LE tokens to recover DIP dimensions (`rp`), `gtf`/`gtc`/`dtb` theme bindings, `sgraphic(ID)` asset links, and `resstr(ID)` string links.

### Step 4 — `.mui` Strings, Binary `RT_MENU` / `RT_DIALOG` & `.mun` PNG Pixel Decoding
- **`RT_STRING`**: Loop `LoadStringW(hMod, id, buf, 4096)` for `id in 1..65535` on `.mui` to map every `resstr(N)`.
- **`RT_MENU` (`#4`)**: Check `(ver, hdr_sz) = <HH`.
  - `ver == 0` (`MENU`): `(flags: u16)`, `MF_POPUP (0x10)`, `MF_END (0x80)`.
  - `ver == 1` (`MENUEX`): **4-byte align (`off = (off + 3) & ~3`) before every item AND after every UTF-16LE label**, unpack `<IIIH` (`dwType, dwState, menuId, bResInfo`), `bResInfo & 0x01` = submenu (preceded by 4B `dwHelpId`), `bResInfo & 0x80` = end.
- **`RT_DIALOG` (`#5`)**: Check `(ver, sig) = <HH` (`sig == 0xFFFF` = `DLGTEMPLATEEX`) to recover control captions and layout order.
- **`.mun` PNG / `RT_BITMAP` (`#2`)**: Parse PNG `IHDR`/`PLTE`/`tRNS`/`IDAT` + `zlib.decompress` and reconstruct scanline filters `0..4` (None, Sub, Up, Average, Paeth) to histogram exact `(R, G, B, A)` legend/dot colors.

### Step 5 — Isolated Light & Dark `uxtheme.dll` Table Extraction
- Sweep `part in 1..60`, `state in 0..8` across `TMT_*` color properties (`3801..3822`), decoding `COLORREF` (`r = v & 0xFF`, `g = (v >> 8) & 0xFF`, `b = (v >> 16) & 0xFF`).
- **CRITICAL CONTAMINATION RULE**: Calling undocumented `uxtheme.dll` ordinal `#135` (`SetPreferredAppMode(2)`) globally redirects even plain `OpenThemeData(None, "CHARTVIEW")` to Dark Mode values in the same process. Always dump Light classes in a clean process with `SetPreferredAppMode(0)` **before** (or in a separate subprocess from) dumping `DARKMODE::*` classes.
- Cross-check dynamic accent overrides against `HKCU\Software\Microsoft\Windows\DWM\AccentColor` (`ABGR` byte order).

### Step 6 — Implicit UI State Machine Formalization
Extract and specify runtime behaviors invisible in static assets: `(PID, CreateTime)` identity, UWP `ApplicationFrameHost` -> `CoreWindow` delegation, two-stage close timeouts, selection survival + nearest-neighbor fallback, update-speed coupled chart axes, discrete auto-scaling ceilings, `Ctrl`-hold freeze, cross-tab entity navigation, segment tooltips, `AlwaysOnTop` sync, and compact Summary View toggling.

### Step 7 — Live `%LOCALAPPDATA%` Config Schema Interop
Inspect live user config (e.g. `%LOCALAPPDATA%\Microsoft\Windows\TaskManager\settings.json`: `Flags & 0x0100_0000` = hidden column, `SortDir == 255` = descending). Read stock config **read-only** (`File::take(256 * 1024)`), write app-owned preferences separately via atomic symlink-safe sibling temp-file swap (`write_file_no_reparse` + `MoveFileExW`), and support env-var config path override for E2E tests.

### Step 8 — Headless WIC Visual Verification Harness
Expose deterministic CLI flags (`--light`/`--dark`, `--tab`, `--dialog`, `--demo-menu`, `--screenshot <path.bmp>`). Render via `IWICImagingFactory::CreateBitmap(GUID_WICPixelFormat32bppPBGRA)` + `CreateWicBitmapRenderTarget` (`120.0` DPI = 125%), run warm-up + timed pass, emit 32-bit BMP + JSON telemetry, convert BMP -> PNG in pure Python (`struct` + `zlib`), and **visually inspect every frame's text semantics**.

---

## 2. Five-Dimension Hard Verification Commands & Acceptance Criteria

Always enclose adversarial stress/victim child processes inside a Win32 JobObject with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so zero rogue processes survive test exit.

### Dimension 1 — Static Quality, Unit/Contract Tests & PE32+ Security Audit
```powershell
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
python -B scripts/verify_win11_release.py .
```
Verify PE32+ binary headers (`DllCharacteristics` & `CETCOMPAT`) via pure Python (also built directly into `scripts/verify_win11_release.py`):
```python
import struct
buf = open(r"target\release\<app>.exe", "rb").read()
pe = struct.unpack_from("<I", buf, 0x3C)[0]
opt = pe + 24
assert struct.unpack_from("<H", buf, opt)[0] == 0x20B  # PE32+
dll_chars = struct.unpack_from("<H", buf, opt + 70)[0]
assert (dll_chars & 0xC160) == 0xC160, hex(dll_chars)  # HIGH_ENTROPY_VA|DYNAMIC_BASE|NX|GUARD_CF|TSA
# Also parse DataDirectory[6] (Debug Directory at opt + 112 + 6*8) for Type == 20 (EX_DLLCHARACTERISTICS) & 0x0001 (CETCOMPAT)
```
**Pass gates**:
- `0` clippy warnings; 100% unit/roundtrip/odd-offset-UTF16/isolated-process/volatile-HKLM tests pass.
- `DllCharacteristics == 0xC160` + Debug Directory Type `20` `CETCOMPAT == true`.
- CWD bait-DLL trap (`wlanapi.dll`, `dbghelp.dll`, `advapi32.dll`): `0` DLLs loaded from CWD.
- Live `GetProcessMitigationPolicy`: `extension_point_disable`, `no_remote_images`, `no_low_il_images`, `prefer_system32` all `true`.
- `--selftest-security` all `true`; production instance (without `--test-probes`) rejects spoofed `WM_*` kill messages.

### Dimension 2 — Progressive Hard-OOM Survival & Zero-Leak Soak
- **8-step JobObject container sweep** (`CREATE_SUSPENDED` -> `AssignProcessToJobObject` with `PROCESS_MEMORY | JOB_MEMORY` + `SetProcessWorkingSetSize` + `JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP` -> `NtResumeProcess`): step down from `80 MB / 28 MB / 4%` to **`8 MB Commit / 4 MB WS / 1% CPU`**.
  - **Pass gate**: Auto-selects Tier 1 (`>= 72 MB`), Tier 2 (`40..72 MB`), Tier 3 (`< 40 MB`); survives all 8 containers (`10/10` pings, peak commit `< 8 MB` in the `8 MB` cage).
- **300-cycle input/tab/wheel/`WM_SETTINGCHANGE` soak**:
  - **Pass gate**: `0` stalls/crashes; `delta_gdi_objects <= +2`, `delta_user_objects == 0`, `delta_kernel_handles <= +5`.
- **Resident hotkey mode** (if implemented): Standby WS `< 2 MB` (baseline `1.03 MB`), warm summon `< 5 ms` (baseline `1.406 ms`), close returns to `0%` CPU standby.

### Dimension 3 — Adversarial System Torture
- **Self-respawning process tree** (inside JobObject `ActiveProcessLimit = 32`): Freeze-then-terminate (`NtSuspendProcess` -> `TerminateProcess`) leaves **`0` survivors** (`win11-taskmgr` baseline: `34/34` in `7.44 ms`).
- **100.0% all-core CPU saturation + 6 `IsHungAppWindow` deadlocked victims + disk thrashers**: `0` UI stalls across 40+40 frames, dirty-rect p50 `< 1 ms` (baseline `390 µs`), `6/6` hung windows killed cleanly, close-to-hidden `< 5 ms` (baseline `1.01 ms`).
- **Handle/GDI monster + PID churn** (8,500 GDI brushes + 5,000 Kernel Events + 180-PID rapid fork/exit): `0` stalls/crashes.
- **GPU compute saturation** (2 live D3D11 HLSL `cs_5_0` burners): `0` stalls on both Tier 1 and Tier 2.
- **120-window enumeration flood + 512 MB memory-bus thrasher**: `0` stalls.

### Dimension 4 — Render Latency & Mandatory Semantic Screenshot Audit
- **Pass gates**: Tier-1 full-frame p50 `< 2 ms` (baseline `692 µs`), dirty-rect p50 `< 0.5 ms` (baseline `284 µs`).
- **Semantic visual audit**: Open the rendered Light/Dark/125%-DPI/dialog/menu PNGs and confirm text-for-text:
  - No label truncation, clipped borders, or narrow-window search overlap.
  - Stack/diagnostic dialogs show real non-`0x0` start addresses and resolved export symbol names (not raw `module+0x...`).
  - Unelevated network column displays honest `—` (never fake proxy values).
  - Fluent icons and heatmaps match carved XBF/Accent specs with zero `NaN` false-max cells.

### Dimension 5 — E2E Persistence & Repository Hygiene
- Run isolated E2E with `<APP>_CONFIG_PATH` verifying: startup `WS_EX_TOPMOST` applied (`GetWindowLongW(hwnd, GWL_EXSTYLE) & 0x08 != 0`), close writes valid JSON, Reset clears `WS_EX_TOPMOST`, and malformed/whitespace-varied JSON does not crash or lose settings.
- Run `git grep -i "<username>"` and `python -B scripts/verify_win11_release.py .` -> zero hits before pushing.

---

## 3. Post-Stress Windows Standby List Warming (Fixes 15x–30x `rustc` Stalls)

After running a `>= 512 MB` memory-thrashing test, Windows evicts `libwindows*.rmeta`/`.rlib` from the Standby List, causing `rustc`'s `MapViewOfFile` random 4 KB page faults to stall `cargo check` for `30–90+ s`. Run this 4 MB sequential pre-warm before compiling (typically completes in `~3 s`):

```powershell
Get-ChildItem -Path target -Recurse -Include "libwindows*.r*" | ForEach-Object {
    $fs = [System.IO.File]::OpenRead($_.FullName)
    $buf = New-Object byte[] (4 * 1024 * 1024)
    while ($fs.Read($buf, 0, $buf.Length) -gt 0) {}
    $fs.Dispose()
}
```
