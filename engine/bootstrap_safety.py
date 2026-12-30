"""Non-destructive bootstrap safety checks, backups, and settings merging.

Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import shutil
from typing import Any

_IGNORED_NAMES = frozenset({"__pycache__", ".DS_Store", "Thumbs.db"})
_IGNORED_SUFFIXES = (".pyc", ".pyo")
_BACKUP_DIR_NAME = ".coarchitect_backup"
_PROMPT_FILES = frozenset({"CLAUDE.md", "AGENTS.md", "GEMINI.md", "SYSTEM_PROMPT.md"})
PRESERVED_EXTERNAL_SYNC_REL_PATHS = frozenset({
    ".agents/scripts/kernel/policy/outbound_allowlist.json",
})


def _read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _files_match_bytes(a: Path, b: Path) -> bool:
    try:
        return a.read_bytes() == b.read_bytes()
    except OSError:
        return False


def _is_ignored_artifact(path: Path) -> bool:
    if any(part in _IGNORED_NAMES for part in path.parts):
        return True
    return path.name.endswith(_IGNORED_SUFFIXES)


def _norm_rel_posix(raw: str) -> str:
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_coarchitect_hook_command(cmd: str) -> bool:
    return "workspace_hooks.py" in (cmd or "").replace("\\", "/")


def is_coarchitect_workspace_config(target_dir: Path) -> bool:
    """Return True when target_dir already contains a Co-Architect workspace_config.json."""
    cfg_p = target_dir / "state" / "workspace_config.json"
    if not cfg_p.is_file():
        return False
    try:
        data = json.loads(cfg_p.read_text(encoding="utf-8"))
    except Exception:
        return False
    return (
        isinstance(data, dict)
        and "architect_name" in data
        and "debug_phrase" in data
        and "locked_rel_paths" in data
    )


def is_coarchitect_markdown_prompt(text: str) -> bool:
    """Return True when markdown text matches a Co-Architect starter or rendered prompt."""
    if "# CO-ARCHITECT: BOOTSTRAP MODE" in text:
        return True
    return "# SYSTEM IDENTITY:" in text and "**Core Architecture Lock (" in text


def is_coarchitect_cursor_rule(text: str) -> bool:
    """Return True when text matches the Co-Architect Cursor rule template."""
    return (
        "Co-Architect governance, anti-slop rules" in text
        or "Follow `SYSTEM_PROMPT.md` and `AGENTS.md`" in text
    )


def is_coarchitect_git_precommit(text: str) -> bool:
    """Return True when a git pre-commit script invokes Co-Architect check-files."""
    return "workspace_hooks.py" in text and "check-files" in text


def is_coarchitect_hooks_json(text: str) -> bool:
    """Return True when JSON text is a Co-Architect .agents/hooks.json config."""
    try:
        data = json.loads(text)
    except Exception:
        return False
    if not isinstance(data, dict) or not data:
        return False
    return all(isinstance(k, str) and k.endswith("-coarchitect-guard") for k in data)


def is_coarchitect_hydration_md(text: str) -> bool:
    """Return True when text starts with the Co-Architect Turn-Zero hydration heading."""
    return text.lstrip().startswith("# TURN-ZERO L1 STATE HYDRATION")


def is_pure_coarchitect_claude_settings(text: str) -> bool:
    """Return True only when .claude/settings.json contains exclusively Co-Architect hooks."""
    try:
        data = json.loads(text)
    except Exception:
        return False
    if not isinstance(data, dict) or set(data.keys()) != {"hooks"}:
        return False
    hooks_obj = data.get("hooks")
    if not isinstance(hooks_obj, dict) or not hooks_obj:
        return False
    found_hook = False
    for groups in hooks_obj.values():
        if not isinstance(groups, list):
            return False
        for group in groups:
            if not isinstance(group, dict):
                return False
            inner = group.get("hooks")
            if isinstance(inner, list):
                if not inner:
                    return False
                for item in inner:
                    if not isinstance(item, dict):
                        return False
                    cmd = item.get("command")
                    if not isinstance(cmd, str) or not _is_coarchitect_hook_command(cmd):
                        return False
                    found_hook = True
            elif isinstance(group.get("command"), str):
                if not _is_coarchitect_hook_command(str(group["command"])):
                    return False
                found_hook = True
            else:
                return False
    return found_hook


def detect_bootstrap_conflicts(
    target_dir: Path,
    *,
    starter_root: Path,
    planned_writes: dict[str, str],
    install_git_hook: bool = False,
) -> list[str]:
    """Return sorted relative paths of pre-existing non-Co-Architect files that would be affected."""
    resolved_target = target_dir.resolve()
    resolved_starter = starter_root.resolve()
    is_existing_coarch_ws = (
        is_coarchitect_workspace_config(resolved_target) or resolved_target == resolved_starter
    )
    conflicts: set[str] = set()

    for rel_raw in planned_writes:
        rel_posix = _norm_rel_posix(rel_raw)
        dst = resolved_target / rel_posix
        if not (dst.is_file() or dst.is_symlink()):
            continue
        if rel_posix in _PROMPT_FILES:
            if not is_coarchitect_markdown_prompt(_read_text_safe(dst)):
                conflicts.add(rel_posix)
        elif rel_posix == ".claude/settings.json":
            if not is_pure_coarchitect_claude_settings(_read_text_safe(dst)):
                conflicts.add(rel_posix)
        elif rel_posix == ".cursor/rules/coarchitect.mdc":
            if not is_coarchitect_cursor_rule(_read_text_safe(dst)):
                conflicts.add(rel_posix)
        elif rel_posix == ".agents/hooks.json":
            if not is_coarchitect_hooks_json(_read_text_safe(dst)):
                conflicts.add(rel_posix)
        elif rel_posix == ".agents/rules/state-hydration.md":
            if not is_coarchitect_hydration_md(_read_text_safe(dst)):
                conflicts.add(rel_posix)
        else:
            starter_match = resolved_starter / rel_posix
            if not is_existing_coarch_ws and not (
                starter_match.is_file() and _files_match_bytes(dst, starter_match)
            ):
                conflicts.add(rel_posix)

    agents_dir = resolved_target / ".agents"
    if agents_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(agents_dir):
            dirnames[:] = [d for d in sorted(dirnames) if d not in _IGNORED_NAMES]
            for fn in sorted(filenames):
                fp = Path(dirpath) / fn
                if _is_ignored_artifact(fp):
                    continue
                rel_p = fp.relative_to(resolved_target).as_posix()
                if rel_p == ".agents/hooks.json":
                    if not is_coarchitect_hooks_json(_read_text_safe(fp)):
                        conflicts.add(rel_p)
                elif rel_p == ".agents/rules/state-hydration.md":
                    if not is_coarchitect_hydration_md(_read_text_safe(fp)):
                        conflicts.add(rel_p)
                else:
                    starter_cand = resolved_starter / rel_p
                    if starter_cand.is_file() and _files_match_bytes(fp, starter_cand):
                        continue
                    if not is_existing_coarch_ws:
                        conflicts.add(rel_p)

    if install_git_hook and (resolved_target / ".git").is_dir():
        precommit_p = resolved_target / ".git" / "hooks" / "pre-commit"
        if (precommit_p.is_file() or precommit_p.is_symlink()) and not is_coarchitect_git_precommit(
            _read_text_safe(precommit_p)
        ):
            conflicts.add(".git/hooks/pre-commit")

    return sorted(conflicts)


def _has_symlink_component(target_dir: Path, rel_posix: str) -> bool:
    cur = target_dir
    parts = [p for p in _norm_rel_posix(rel_posix).split("/") if p]
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def detect_bootstrap_hazards(
    target_dir: Path,
    *,
    planned_writes: dict[str, str],
    install_git_hook: bool = False,
) -> dict[str, list[str]]:
    """Detect symlinked targets (live or dangling) and invalid-JSON .claude/settings.json."""
    resolved_target = target_dir.resolve()
    check_rels = set(_norm_rel_posix(r) for r in planned_writes)
    check_rels.update({
        ".agents/rules/company-style.md",
        ".agents/scripts/kernel/policy/outbound_allowlist.json",
        ".gitignore",
        "CLAUDE.md",
        "GEMINI.md",
    })
    if install_git_hook:
        check_rels.add(".git/hooks/pre-commit")
    symlinks = sorted(rel for rel in check_rels if _has_symlink_component(resolved_target, rel))
    invalid_json: list[str] = []
    if ".claude/settings.json" in planned_writes and ".claude/settings.json" not in symlinks:
        settings_p = resolved_target / ".claude" / "settings.json"
        if settings_p.is_file():
            raw = _read_text_safe(settings_p)
            if raw.strip():
                try:
                    parsed = json.loads(raw)
                    if not isinstance(parsed, dict):
                        invalid_json.append(".claude/settings.json")
                except (json.JSONDecodeError, ValueError):
                    invalid_json.append(".claude/settings.json")
    return {"symlinks": symlinks, "invalid_json": invalid_json}


def format_hazard_refusal_message(target_dir: Path, preflight: dict[str, Any]) -> str:
    """Format an actionable refusal message for symlink or invalid-JSON hazards."""
    status = str(preflight.get("status") or "")
    if status == "SYMLINK_REFUSED":
        lines = [f"Bootstrap refused symlinked target(s) in '{target_dir}' (never writes through symlinks):"]
        for rel_p in preflight.get("symlinks") or []:
            lines.append(f"  - {rel_p}")
        lines.append("Replace the symlink with a regular file or remove it before running bootstrap.py build.")
        return "\n".join(lines) + "\n"
    if status == "INVALID_SETTINGS_JSON":
        lines = [f"Bootstrap refused to overwrite invalid JSON in '{target_dir}':"]
        for rel_p in preflight.get("invalid_json") or []:
            lines.append(f"  - {rel_p}")
        lines.append("Fix the JSON syntax error so existing permissions and env settings are preserved, then re-run.")
        return "\n".join(lines) + "\n"
    return format_conflict_refusal_message(target_dir, list(preflight.get("conflicts") or []))


def ensure_target_gitignore_entries(target_dir: Path) -> bool:
    """Ensure target .gitignore excludes .coarchitect_backup/ (and secrets when newly created)."""
    gi_p = target_dir / ".gitignore"
    if gi_p.is_symlink():
        return False
    existing = _read_text_safe(gi_p) if gi_p.is_file() else ""
    entries = {
        ln.strip().strip("/")
        for ln in existing.splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    }
    needed: list[str] = []
    if not gi_p.is_file():
        for req in (".env", ".mcp.json", ".coarchitect_backup/"):
            if req.strip("/") not in entries:
                needed.append(req)
    elif ".coarchitect_backup" not in entries:
        needed.append(".coarchitect_backup/")
    if not needed:
        return False
    prefix = existing
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    gi_p.write_text(prefix + "\n".join(needed) + "\n", encoding="utf-8")
    return True


def evaluate_bootstrap_preflight(
    target_dir: Path,
    *,
    starter_root: Path,
    planned_writes: dict[str, str],
    install_git_hook: bool = False,
    backup: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Fail closed on symlinks, invalid settings JSON, or pre-existing conflicts without --backup/--force."""
    hazards = detect_bootstrap_hazards(
        target_dir,
        planned_writes=planned_writes,
        install_git_hook=install_git_hook,
    )
    if hazards["symlinks"]:
        return {
            "ok": False,
            "status": "SYMLINK_REFUSED",
            "symlinks": hazards["symlinks"],
            "conflicts": [],
        }
    if hazards["invalid_json"]:
        return {
            "ok": False,
            "status": "INVALID_SETTINGS_JSON",
            "invalid_json": hazards["invalid_json"],
            "conflicts": [],
        }
    conflicts = detect_bootstrap_conflicts(
        target_dir,
        starter_root=starter_root,
        planned_writes=planned_writes,
        install_git_hook=install_git_hook,
    )
    if conflicts and not backup and not force:
        return {"ok": False, "status": "CONFLICT", "conflicts": conflicts}
    return {"ok": True, "status": "OK", "conflicts": conflicts}


def format_conflict_refusal_message(target_dir: Path, conflicts: list[str]) -> str:
    """Format an actionable refusal message listing every conflicting relative path."""
    lines = [
        f"Bootstrap refused to overwrite pre-existing non-Co-Architect files in '{target_dir}':",
    ]
    for rel_p in conflicts:
        lines.append(f"  - {rel_p}")
    lines.append(
        "Re-run with --backup to snapshot overwritten files into .coarchitect_backup/<timestamp>/ "
        "and merge .claude/settings.json, or pass --force to overwrite conflicts without a backup."
    )
    return "\n".join(lines) + "\n"


def _strip_coarchitect_hooks_from_groups(groups: Any) -> list[Any]:
    if not isinstance(groups, list):
        return []
    preserved: list[Any] = []
    for entry in groups:
        if not isinstance(entry, dict):
            preserved.append(copy.deepcopy(entry))
            continue
        inner = entry.get("hooks")
        if isinstance(inner, list):
            kept_inner = [
                copy.deepcopy(item)
                for item in inner
                if not (
                    isinstance(item, dict)
                    and isinstance(item.get("command"), str)
                    and _is_coarchitect_hook_command(str(item["command"]))
                )
            ]
            if kept_inner:
                new_group = copy.deepcopy(entry)
                new_group["hooks"] = kept_inner
                preserved.append(new_group)
            continue
        if isinstance(entry.get("command"), str) and _is_coarchitect_hook_command(str(entry["command"])):
            continue
        preserved.append(copy.deepcopy(entry))
    return preserved


def merge_claude_settings_json(existing_raw: str, coarchitect_raw: str) -> str:
    """Merge Co-Architect hooks into an existing .claude/settings.json preserving user config."""
    coarch_obj = json.loads(coarchitect_raw)
    if not (existing_raw or "").strip():
        return coarchitect_raw
    try:
        existing_obj = json.loads(existing_raw)
    except Exception as exc:
        raise ValueError(f"Existing .claude/settings.json is invalid JSON: {exc}") from exc
    if not isinstance(existing_obj, dict):
        raise ValueError("Existing .claude/settings.json must decode to a JSON object.")

    merged: dict[str, Any] = copy.deepcopy(existing_obj)
    existing_hooks = merged.get("hooks")
    merged_hooks: dict[str, Any] = copy.deepcopy(existing_hooks) if isinstance(existing_hooks, dict) else {}
    coarch_hooks = coarch_obj.get("hooks") if isinstance(coarch_obj, dict) else {}
    if isinstance(coarch_hooks, dict):
        for event_name, coarch_groups in coarch_hooks.items():
            preserved = _strip_coarchitect_hooks_from_groups(merged_hooks.get(event_name))
            base_groups = copy.deepcopy(coarch_groups) if isinstance(coarch_groups, list) else []
            merged_hooks[event_name] = base_groups + preserved
    merged["hooks"] = merged_hooks
    return json.dumps(merged, indent=2) + "\n"


def _collect_external_sync_pairs(starter_root: Path, target_dir: Path) -> list[tuple[Path, Path, str]]:
    """Collect (src_file, dst_file, rel_posix) pairs copied when targeting an external workspace."""
    if starter_root.resolve() == target_dir.resolve():
        return []
    pairs: list[tuple[Path, Path, str]] = []
    src_agents = starter_root / ".agents"
    for sub_rel in ("rules/human-voice.md", "scripts", "skills"):
        s_path = src_agents / sub_rel
        if s_path.is_file():
            rel_p = f".agents/{sub_rel}"
            pairs.append((s_path, target_dir / rel_p, rel_p))
        elif s_path.is_dir():
            for dirpath, dirnames, filenames in os.walk(s_path):
                dirnames[:] = [d for d in sorted(dirnames) if d not in _IGNORED_NAMES]
                for fn in sorted(filenames):
                    sf = Path(dirpath) / fn
                    if _is_ignored_artifact(sf):
                        continue
                    rel_p = sf.relative_to(starter_root).as_posix()
                    dst_p = target_dir / rel_p
                    if rel_p in PRESERVED_EXTERNAL_SYNC_REL_PATHS and dst_p.is_file() and not dst_p.is_symlink():
                        continue
                    pairs.append((sf, dst_p, rel_p))
    src_reg = starter_root / "state" / "model_registry.json"
    if src_reg.is_file():
        pairs.append((src_reg, target_dir / "state" / "model_registry.json", "state/model_registry.json"))
    return pairs


def _allocate_backup_dir(target_dir: Path, timestamp_slug: str) -> Path:
    safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", (timestamp_slug or "backup").strip()) or "backup"
    backup_root = target_dir / _BACKUP_DIR_NAME
    cand = backup_root / safe_slug
    idx = 1
    while cand.exists():
        cand = backup_root / f"{safe_slug}_{idx:02d}"
        idx += 1
    return cand


def snapshot_files_for_backup(
    target_dir: Path,
    *,
    starter_root: Path,
    planned_writes: dict[str, str],
    extra_conflicts: list[str],
    install_git_hook: bool,
    timestamp_slug: str,
) -> tuple[Path | None, list[str]]:
    """Copy existing files slated for overwrite or merge into .coarchitect_backup/<timestamp>/."""
    resolved_target = target_dir.resolve()
    conflict_set = {_norm_rel_posix(c) for c in extra_conflicts}
    to_backup: set[str] = set()

    for rel_raw in planned_writes:
        rel_p = _norm_rel_posix(rel_raw)
        dst = resolved_target / rel_p
        if dst.is_file() or dst.is_symlink():
            to_backup.add(rel_p)

    for src_f, dst_f, rel_p in _collect_external_sync_pairs(starter_root, resolved_target):
        if (dst_f.is_file() or dst_f.is_symlink()) and (
            rel_p in conflict_set or not _files_match_bytes(dst_f, src_f)
        ):
            to_backup.add(rel_p)

    for rel_p in conflict_set:
        dst = resolved_target / rel_p
        if dst.is_file() or dst.is_symlink():
            to_backup.add(rel_p)

    if install_git_hook and (resolved_target / ".git").is_dir():
        hook_p = resolved_target / ".git" / "hooks" / "pre-commit"
        if hook_p.is_file() or hook_p.is_symlink():
            to_backup.add(".git/hooks/pre-commit")

    if not to_backup:
        return None, []

    backup_dir = _allocate_backup_dir(resolved_target, timestamp_slug)
    backed_up: list[str] = []
    for rel_p in sorted(to_backup):
        src_p = resolved_target / rel_p
        dst_p = backup_dir / rel_p
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        if src_p.is_symlink():
            if dst_p.is_symlink() or dst_p.exists():
                dst_p.unlink()
            os.symlink(os.readlink(src_p), dst_p)
        else:
            shutil.copy2(src_p, dst_p)
        backed_up.append(rel_p)
    return backup_dir, backed_up


def sync_external_agents_and_registry(starter_root: Path, target_dir: Path) -> None:
    """Copy Co-Architect .agents files and model_registry.json without wiping unrelated user files."""
    for src_f, dst_f, _rel_p in _collect_external_sync_pairs(starter_root, target_dir):
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_f, dst_f)


def resolve_platforms(raw_platform: str, host_info: dict[str, Any]) -> list[str]:
    """Resolve CLI --platform selector into canonical platform identifiers."""
    mode = (raw_platform or "auto").strip().lower()
    if mode == "all":
        return ["antigravity", "claude", "cursor", "codex", "agents_md"]
    if mode == "antigravity":
        return ["antigravity", "agents_md"]
    if mode == "claude":
        return ["claude", "agents_md"]
    if mode == "cursor":
        return ["cursor", "agents_md"]
    if mode in ("codex", "generic"):
        return ["codex", "agents_md"] if mode == "codex" else ["agents_md"]
    detected = [p for p in (host_info.get("detected_platforms") or []) if p != "agents_md"]
    if "agents_md" not in detected:
        detected.append("agents_md")
    return detected


def resolve_ssot_args(
    ssot: str,
    ssot_target: str,
    notebook_id: str,
    ssot_specs: dict[str, dict[str, str]],
    ssot_aliases: dict[str, str],
) -> tuple[str, str]:
    """Normalize SSoT backend and default target path."""
    raw_backend = (ssot or "local").strip().lower()
    backend = ssot_aliases.get(raw_backend, raw_backend)
    if backend not in ssot_specs:
        backend = "custom"
    target = (ssot_target or "").strip()
    nb_id = (notebook_id or "").strip()
    if nb_id and backend == "local":
        backend = "notebooklm"
    if backend == "notebooklm" and not target and nb_id:
        target = nb_id
    if not target:
        target = ssot_specs[backend]["default_target"]
    return backend, target


def ensure_posix_exec_bits(target_dir: Path) -> None:
    """Set executable bits on .agents Python scripts on POSIX hosts."""
    if os.name == "nt":
        return
    for py_file in (target_dir / ".agents").rglob("*.py"):
        try:
            py_file.chmod(py_file.stat().st_mode | 0o111)
        except OSError:
            pass


_RESET_REMOVE_REL_PATHS: tuple[str, ...] = (
    "SYSTEM_PROMPT.md",
    ".agents/hooks.json",
    ".agents/rules/state-hydration.md",
    ".claude/settings.json",
    ".cursor/rules/coarchitect.mdc",
    "ssot/00_STATE_PROJECT_CANON.md",
    "state/workspace_config.json",
    "state/operator_profile.md",
    "state/routing_matrix.md",
    "state/active_sprint.md",
    "state/archive_decisions.md",
    "state/audit_log.jsonl",
    "state/audit_log.jsonl.lock",
    "state/.pre_tool_hashes.json",
    "state/epistemic_manifest.json",
    "state/epistemic_manifest.json.lock",
    "state/memory_index.sqlite",
    "state/memory_index.sqlite-wal",
    "state/memory_index.sqlite-shm",
    "state/memory_index.sqlite.lock",
    "state/anti_wirehead_status.json",
    "state/anti_wirehead_report.md",
)


def reset_workspace_to_bootstrap(starter_root: Path, target_dir: Path) -> tuple[bool, str]:
    """Restore target_dir to unconfigured Bootstrap Mode using bootstrap_onboarding.md."""
    tmpl = starter_root / "templates" / "bootstrap_onboarding.md"
    if not tmpl.is_file():
        return False, f"Missing template: {tmpl}"
    for entry_name in ("AGENTS.md", "CLAUDE.md", "GEMINI.md"):
        shutil.copy2(tmpl, target_dir / entry_name)
    for rel_rm in _RESET_REMOVE_REL_PATHS:
        fp = target_dir / rel_rm
        if fp.is_file():
            fp.unlink()
    for empty_dir in (".claude", ".cursor/rules", ".cursor", "ssot"):
        dp = target_dir / empty_dir
        try:
            if dp.is_dir() and not any(dp.iterdir()):
                dp.rmdir()
        except OSError:
            pass
    return True, ""
