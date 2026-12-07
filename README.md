# win11-native-rewrite

An end-to-end **Systems Rust engineering, reverse-engineering forensics, x64 ABI, and CWE security workflow** for rewriting and auditing **1:1 native Windows 11 desktop applications** (Task Manager, File Explorer, Search, Notepad, Photos) using Win32, NT syscalls, Direct2D 1.1, DXGI 1.2 Flip-Model, DirectWrite, and COM — with **zero third-party crates**.

Distilled from production engineering on `win11-taskmgr`:
- **~1.3–2.2 MiB** fat-LTO (`opt-level = 3`) standalone native `.exe` (with 20-language localization catalog)
- **`< 0.3 ms`** dirty-rect p50 rendering (`DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL` + zero-heap `WM_PAINT`)
- **`~6 MB`** steady Working Set (`1.03 MB` resident standby)
- **3-Tier Survival Cascade** (`FlipDirtyGpu` -> `SoftwareGdiDc` -> `PureGdiLifeboat`) surviving **`8 MB Commit / 4 MB WS / 1% CPU`**
- **PE32+ Hardening**: `DllCharacteristics = 0xC160` + Shadow Stack `CETCOMPAT` + Line-1 Process Mitigations

## What's Inside

1. **Phase 0–5 Action Checklist** ([action-checklist.md](./references/action-checklist.md)): Toolchain & PE32+ flags, thread priority decoupling, 3-tier rendering, Per-Monitor V2 DPI, DWM Mica chrome, host-agnostic multi-agent `git worktree` orchestration, and `File Explorer` (`CabinetWClass`) Route C kickoff rules.
2. **Systems Rust Essence** ([systems-rust-essence.md](./references/systems-rust-essence.md)): `#![forbid(unsafe_code)]` + `#![deny(clippy::undocumented_unsafe_blocks)]` ratcheting, `AxisClipGuard` & `Owned<HMODULE>`/`'lib` DLL RAII, TigerStyle `MAX_*` caps & post-spike `shrink_to`, typed `ActionError` + side-channel toast i18n, zero-alloc `StackStr` `WM_PAINT`, and automated Windows CI gates.
3. **x64 ABI & CWE Security Pitfalls** ([abi-and-security-pitfalls.md](./references/abi-and-security-pitfalls.md)): Exact byte-level Win32/NT/COM/ETW traps (`SYMBOL_INFOW` 88-byte header + `[u16; 2001]` `MAX_SYM_NAME` buffer, 16-byte `AlignedContext`, `Vec<u64>` NT buffers + disjoint `[headers_end..bytes)` trailing UTF-16 pool provenance, `CWE-427/119/367/400/59/22/78/732/88/125/704/284`), and zero-mutation volatile-HKLM contract tests.
4. **8-Step Stock Win11 Forensics & 5-Dimension Verification** ([reverse-engineering-and-verification.md](./references/reverse-engineering-and-verification.md)): Zero-dependency extraction for `.pri`/`.xbf` v2.1/`Segoe Fluent Icons` PUA glyphs, `.mun`/`.mui`/`duib` v5/`MENUEX`, uncontaminated Light/Dark `uxtheme.dll` tables, headless WIC semantic screenshot audits, and Standby List pre-warming.

## Installation

### One-Line Cross-Agent Install (`vercel-labs/skills` / `agentskills.io`)

```bash
npx skills@1.10.1 add stantheman0128/win11-native-rewrite
```

### Manual Installation by Agent Harness

Clone this repository directly into your agent harness's configured global or workspace skills directory:

```bash
git clone https://github.com/stantheman0128/win11-native-rewrite.git <agent-skills-dir>/win11-native-rewrite
```

Compatible with **Claude Code**, **Codex**, **Cursor**, **Gemini CLI**, and **Antigravity** (place the cloned folder in the skill discovery root documented by your harness).

## Bundled 0-Token CLI Scripts

Pure Python 3.11+ standard-library read-only inspectors (zero third-party packages, zero network calls, zero writes):

```bash
# Verify PE32+ (0xC160 + CETCOMPAT), Cargo dependency allowlist, <=1,500-line ceiling & Zero-PII
python -B scripts/verify_win11_release.py /path/to/your-win11-rust-repo
python -B scripts/verify_win11_release.py /path/to/your-win11-rust-repo --exe target/release/app.exe

# Validate this skill bundle (frontmatter, links, evals.json, Zero-PII)
python -B scripts/validate_skill.py
```

## Repository Structure

```text
win11-native-rewrite/
├── SKILL.md                                          # Core 6-step native Win11 runbook & scope gate
├── references/
│   ├── action-checklist.md                           # Phase 0-5 checklist + Route C scaling guide
│   ├── systems-rust-essence.md                       # Safe/unsafe ratcheting, zero-alloc WM_PAINT & CI
│   ├── abi-and-security-pitfalls.md                  # x64 ABI layouts, strict provenance & CWE matrix
│   └── reverse-engineering-and-verification.md       # 8-step Win11 forensics & 5-dim stress gates
├── scripts/
│   ├── verify_win11_release.py                       # Reusable PE32+ 0xC160/CETCOMPAT & CI gatekeeper CLI
│   └── validate_skill.py                             # Frontmatter, link, evals & Zero-PII bundle validator
├── evals/
│   └── evals.json                                    # Trigger precision & behavioral assertion suite
├── README.md
└── LICENSE                                           # MIT
```

## Companion Skill

Once your native Windows 11 codebase crosses `8,000+` LOC or enters multi-agent refactoring, pair this runbook with [`software-architecture-audit`](https://github.com/stantheman0128/software-architecture-audit) for `6 + 1` single-lens architecture audits and conflict-free 2-Stage Hybrid `git worktree` execution.

## License

MIT — see [LICENSE](./LICENSE).
