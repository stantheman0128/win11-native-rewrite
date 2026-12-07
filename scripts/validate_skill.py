"""Deterministic read-only validator for agentskills.io + skill-creator bundles.

Verifies SKILL.md YAML frontmatter, description length & trigger hygiene,
markdown relative links, evals/evals.json schema, and Zero-PII cleanliness.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules"}

SAFE_GENERIC_USERS = (
    "Public|Default|runneradmin|Administrator|alice|bob|demo|example|user|username|dev|runner|foo|bar|baz|test"
)
PII_PATH_RE = re.compile(
    rf"(?:[A-Za-z]:\\Users\\|/Users/|/home/)(?!{SAFE_GENERIC_USERS}\b)[A-Za-z0-9._-]+",
    re.IGNORECASE,
)
SECRET_PREFIXES = ("gh" + "p_", "github_" + "pat_", "sk" + "-ant-", "sk" + "-proj-")
REL_LINK_RE = re.compile(r"\[[^\]]+\]\((\./[^)#\s]+)\)")


def parse_frontmatter(skill_md: str) -> dict[str, str]:
    lines = skill_md.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md missing opening YAML frontmatter delimiter '---'")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError("SKILL.md missing closing YAML frontmatter delimiter '---'")

    fields: dict[str, str] = {}
    current_key: str | None = None
    buf: list[str] = []

    def flush() -> None:
        nonlocal current_key, buf
        if current_key is not None:
            fields[current_key] = " ".join(part.strip() for part in buf if part.strip()).strip()
        current_key = None
        buf = []

    for raw in lines[1:end_idx]:
        if raw and not raw[0].isspace() and ":" in raw:
            flush()
            key, val = raw.split(":", 1)
            current_key = key.strip()
            val = val.strip()
            if val not in {">", ">-", "|", "|-", ""}:
                buf.append(val.strip('"').strip("'"))
        elif current_key is not None:
            buf.append(raw)
    flush()
    return fields


def validate_bundle(skill_root: pathlib.Path) -> list[str]:
    errors: list[str] = []

    skill_md_path = skill_root / "SKILL.md"
    if not skill_md_path.is_file():
        return [f"Missing required file: {skill_md_path}"]

    skill_text = skill_md_path.read_text(encoding="utf-8")
    skill_lines = len(skill_text.splitlines())
    if skill_lines > 500:
        errors.append(f"SKILL.md has {skill_lines} lines (recommended <= 500)")

    try:
        fm = parse_frontmatter(skill_text)
    except ValueError as exc:
        errors.append(str(exc))
        fm = {}

    name = fm.get("name", "")
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
        errors.append(f"Frontmatter 'name' must be kebab-case, got: {name!r}")
    elif name != skill_root.name:
        errors.append(f"Frontmatter 'name' ({name!r}) does not match folder name ({skill_root.name!r})")

    desc = fm.get("description", "")
    if not (80 <= len(desc) <= 1024):
        errors.append(f"Frontmatter 'description' length must be 80..1024 chars, got {len(desc)}")
    desc_low = desc.lower()
    if "use when" not in desc_low:
        errors.append("Frontmatter 'description' should include explicit 'Use when' trigger guidance")
    if "do not use" not in desc_low:
        errors.append("Frontmatter 'description' should include explicit 'Do not use' negative trigger guidance")

    if not fm.get("license"):
        errors.append("Frontmatter missing 'license' field")

    md_files = [p for p in skill_root.rglob("*.md") if not (set(p.relative_to(skill_root).parts) & SKIP_DIRS)]
    for md in sorted(md_files):
        text = md.read_text(encoding="utf-8")
        for match in REL_LINK_RE.finditer(text):
            rel_target = match.group(1)
            resolved = (md.parent / rel_target).resolve()
            if not resolved.exists():
                errors.append(f"Broken relative link in {md.relative_to(skill_root).as_posix()}: {rel_target}")

    evals_path = skill_root / "evals" / "evals.json"
    if not evals_path.is_file():
        errors.append("Missing required evals/evals.json")
    else:
        try:
            evals_data = json.loads(evals_path.read_text(encoding="utf-8"))
            trig = evals_data.get("trigger_evals", [])
            pos = sum(1 for item in trig if item.get("should_trigger") is True)
            neg = sum(1 for item in trig if item.get("should_trigger") is False)
            if pos < 4 or neg < 4:
                errors.append(f"evals/evals.json requires >=4 positive and >=4 negative trigger_evals (got +{pos}/-{neg})")
            behav = evals_data.get("evals", [])
            if len(behav) < 2:
                errors.append(f"evals/evals.json requires >=2 behavioral evals (got {len(behav)})")
            for idx, ev in enumerate(behav):
                if not ev.get("prompt") or not ev.get("assertions"):
                    errors.append(f"evals/evals.json evals[{idx}] missing prompt or assertions")
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Invalid evals/evals.json: {exc}")

    for p in sorted(skill_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(skill_root)
        if set(rel.parts) & SKIP_DIRS:
            continue
        try:
            content = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in PII_PATH_RE.finditer(content):
            errors.append(f"Hardcoded user path in {rel.as_posix()}: {match.group(0)}")
        for prefix in SECRET_PREFIXES:
            if prefix in content:
                errors.append(f"Potential secret token prefix found in {rel.as_posix()}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate an agentskills.io + skill-creator skill bundle.")
    parser.add_argument(
        "skill_dir",
        nargs="?",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Path to the skill root directory (default: parent of scripts/)",
    )
    args = parser.parse_args(argv)
    skill_root = args.skill_dir.resolve()

    errors = validate_bundle(skill_root)
    if errors:
        print(f"FAIL ({len(errors)} error(s)) validating {skill_root}:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(f"PASS: {skill_root.name} validated cleanly (frontmatter, links, evals, 0 PII)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
