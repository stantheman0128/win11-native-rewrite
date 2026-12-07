"""Reusable Windows 11 native Rust release gatekeeper CLI.

Pure read-only standard-library verifier for win11-native-rewrite:
1. PE32+ binary hardening: DllCharacteristics 0xC160 + Debug Dir Type 20 CETCOMPAT.
2. Cargo dependency allowlist (supports single-crate and Cargo workspace manifests).
3. Production Rust module line ceiling (default <= 1,500 lines).
4. Zero-PII scan across Rust/CI/Cargo files.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import struct
import sys
import tomllib

SKIP_DIRS = {".git", ".worktrees", ".venv", "target", "node_modules", "__pycache__"}

NON_LOGIC_RS_NAMES = {
    "i18n_catalog.rs",
    "unit_tests.rs",
    "contract_tests.rs",
    "registry_isolation.rs",
    "test_child.rs",
    "tests.rs",
    "metric_tests.rs",
    "draw_tests.rs",
    "frame_tests.rs",
    "paint_tests.rs",
    "test_surface.rs",
}

SAFE_GENERIC_USERS = (
    "Public|Default|runneradmin|Administrator|alice|bob|demo|example|user|username|dev|runner|foo|bar|baz|test"
)
PII_PATH_RE = re.compile(
    rf"(?:[A-Za-z]:\\Users\\|/Users/|/home/)(?!{SAFE_GENERIC_USERS}\b)[A-Za-z0-9._-]+",
    re.IGNORECASE,
)


def verify_pe_hardening(exe_path: pathlib.Path) -> tuple[bool, str, dict[str, object]]:
    if not exe_path.is_file():
        return False, f"PE binary not found: {exe_path}", {"path": str(exe_path), "ok": False}

    data = exe_path.read_bytes()
    if len(data) < 0x40:
        return False, "File too small to be a PE binary", {"path": str(exe_path), "ok": False}

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return False, "Not a valid PE binary", {"path": str(exe_path), "ok": False}

    num_sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        return False, f"Expected PE32+ (0x20B), got {hex(magic)}", {"path": str(exe_path), "ok": False}

    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sections):
        s = sec_off + i * 40
        vsize, va, rsize, roff = struct.unpack_from("<IIII", data, s + 8)
        sections.append((va, max(vsize, rsize), roff))

    def rva_to_off(rva: int) -> int | None:
        for va, sz, roff in sections:
            if va <= rva < va + sz:
                return roff + (rva - va)
        return None

    dbg_rva, dbg_size = struct.unpack_from("<II", data, opt_off + 112 + 6 * 8)
    cet_compat = False
    if dbg_rva and dbg_size:
        doff = rva_to_off(dbg_rva)
        if doff is not None:
            for pos in range(doff, doff + dbg_size, 28):
                dtype = struct.unpack_from("<I", data, pos + 12)[0]
                dsize = struct.unpack_from("<I", data, pos + 16)[0]
                dptr = struct.unpack_from("<I", data, pos + 24)[0]
                if dtype == 20 and dsize >= 4 and dptr + 4 <= len(data):
                    ex_chars = struct.unpack_from("<I", data, dptr)[0]
                    cet_compat = bool(ex_chars & 0x0001)

    has_flags = (dll_chars & 0xC160) == 0xC160
    ok = has_flags and cet_compat
    details = {
        "path": str(exe_path),
        "size_bytes": len(data),
        "size_mib": round(len(data) / (1024 * 1024), 3),
        "dll_characteristics": f"0x{dll_chars:04X}",
        "cet_compat": cet_compat,
        "ok": ok,
    }
    if not has_flags:
        return False, f"Expected DllCharacteristics & 0xC160 == 0xC160, got 0x{dll_chars:04X}", details
    if not cet_compat:
        return False, "Missing IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT (0x0001)", details

    msg = (
        f"PE32+ OK: {exe_path.name} ({details['size_mib']:.3f} MiB, "
        f"DllCharacteristics=0x{dll_chars:04X}, CETCOMPAT=True)"
    )
    return True, msg, details


def verify_dependencies(
    repo_root: pathlib.Path, extra_allow: set[str]
) -> tuple[bool, str, dict[str, object]]:
    manifests = [
        p
        for p in sorted(repo_root.rglob("Cargo.toml"))
        if not (set(p.relative_to(repo_root).parts) & SKIP_DIRS)
    ]
    if not manifests:
        return False, "No Cargo.toml found", {"ok": False, "deps": []}

    found_deps: set[str] = set()
    disallowed: list[str] = []

    for manifest in manifests:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        dep_tables = [
            data.get("dependencies", {}),
            data.get("workspace", {}).get("dependencies", {}),
        ]
        for table in dep_tables:
            if not isinstance(table, dict):
                continue
            for dep_name, spec in table.items():
                if isinstance(spec, dict) and "path" in spec:
                    continue
                found_deps.add(dep_name)
                if not (
                    dep_name == "windows"
                    or dep_name.startswith("windows-")
                    or dep_name in extra_allow
                ):
                    disallowed.append(f"{manifest.relative_to(repo_root).as_posix()}:{dep_name}")

    ok = len(disallowed) == 0
    details = {"ok": ok, "deps": sorted(found_deps), "disallowed": disallowed}
    if not ok:
        return False, f"Disallowed third-party dependencies: {disallowed}", details
    return True, f"Dependencies OK: {sorted(found_deps)}", details


def is_non_logic_rs(rel: pathlib.Path) -> bool:
    name = rel.name.lower()
    if name in NON_LOGIC_RS_NAMES or name.endswith("_tests.rs") or name.endswith("_test.rs"):
        return True
    parts_low = {p.lower() for p in rel.parts[:-1]}
    return bool(parts_low & {"tests", "benches", "examples"})


def verify_line_ceiling(
    repo_root: pathlib.Path, line_limit: int
) -> tuple[bool, str, dict[str, object]]:
    checked = 0
    max_lines = 0
    max_rel = ""
    oversized: list[dict[str, object]] = []

    for p in sorted(repo_root.rglob("*.rs")):
        rel = p.relative_to(repo_root)
        if set(rel.parts) & SKIP_DIRS or is_non_logic_rs(rel):
            continue
        lines = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
        rel_posix = rel.as_posix()
        checked += 1
        if lines > max_lines:
            max_lines = lines
            max_rel = rel_posix
        if lines > line_limit:
            oversized.append({"file": rel_posix, "lines": lines, "limit": line_limit})

    ok = len(oversized) == 0
    details = {
        "ok": ok,
        "checked": checked,
        "limit": line_limit,
        "max_lines": max_lines,
        "max_file": max_rel,
        "oversized": oversized,
    }
    if not ok:
        return False, f"Module line ceiling FAILED ({len(oversized)} files > {line_limit})", details
    return (
        True,
        f"Module line-ceiling OK ({checked} production .rs files <= {line_limit}; max={max_lines} in {max_rel})",
        details,
    )


def verify_zero_pii(repo_root: pathlib.Path) -> tuple[bool, str, dict[str, object]]:
    hits: list[str] = []
    for p in sorted(repo_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo_root)
        if set(rel.parts) & SKIP_DIRS:
            continue
        if p.suffix.lower() not in {".rs", ".py", ".md", ".toml", ".yml", ".yaml"}:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in PII_PATH_RE.finditer(text):
            hits.append(f"{rel.as_posix()}:{m.group(0)}")
    ok = len(hits) == 0
    details = {"ok": ok, "hits": hits[:10]}
    if not ok:
        return False, f"Zero-PII scan FAILED ({len(hits)} hits): {hits[:3]}", details
    return True, "Zero-PII scan OK (0 hits)", details


def discover_release_exes(repo_root: pathlib.Path) -> list[pathlib.Path]:
    rel_dir = repo_root / "target" / "release"
    if not rel_dir.is_dir():
        return []
    return sorted(p for p in rel_dir.glob("*.exe") if p.is_file())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Win11 native Rust PE32+ hardening, dependencies, line ceilings, and Zero-PII."
    )
    parser.add_argument("repo_root", type=pathlib.Path, help="Rust repository root")
    parser.add_argument("--exe", type=pathlib.Path, default=None, help="Explicit path to release .exe")
    parser.add_argument("--skip-pe", action="store_true", help="Skip PE32+ binary inspection")
    parser.add_argument("--line-limit", type=int, default=1500, help="Production .rs line ceiling (default: 1500)")
    parser.add_argument(
        "--allow-crate",
        action="append",
        default=[],
        help="Additional allowed crate name beyond windows / windows-* (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    if not repo_root.is_dir():
        print(f"Error: repository directory not found: {repo_root}", file=sys.stderr)
        return 2

    results: dict[str, object] = {"repo": str(repo_root)}
    messages: list[str] = []
    all_ok = True

    if not args.skip_pe:
        exe = args.exe.resolve() if args.exe else None
        if exe is None:
            found = discover_release_exes(repo_root)
            exe = found[0] if found else repo_root / "target" / "release" / f"{repo_root.name}.exe"
        ok, msg, det = verify_pe_hardening(exe)
        all_ok &= ok
        messages.append(msg)
        results["pe_hardening"] = det
    else:
        messages.append("PE32+ check skipped (--skip-pe)")
        results["pe_hardening"] = {"skipped": True, "ok": True}

    ok, msg, det = verify_dependencies(repo_root, set(args.allow_crate))
    all_ok &= ok
    messages.append(msg)
    results["dependencies"] = det

    ok, msg, det = verify_line_ceiling(repo_root, args.line_limit)
    all_ok &= ok
    messages.append(msg)
    results["line_ceiling"] = det

    ok, msg, det = verify_zero_pii(repo_root)
    all_ok &= ok
    messages.append(msg)
    results["zero_pii"] = det

    results["all_ok"] = all_ok
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for line in messages:
            print(line)
        print("OVERALL:", "PASS" if all_ok else "FAIL")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
