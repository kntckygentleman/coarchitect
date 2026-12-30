#!/usr/bin/env python3
"""Cross-Platform Co-Architect Bootstrap CLI (`bootstrap.py`).

Zero external dependencies (Python 3.9+ stdlib).
Detects host OS/Python/timezone and available agent runtimes, defaults cleanly to an
executive Chief-of-Staff + Systems Architect configuration (with optional `--calibrate`
typology pairing), installs cross-platform hooks, and verifies the live harness.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

STARTER_ROOT = Path(__file__).resolve().parent
if str(STARTER_ROOT) not in sys.path:
    sys.path.insert(0, str(STARTER_ROOT))
SCRIPTS_DIR = STARTER_ROOT / ".agents" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from core_hooks import (  # noqa: E402
    append_locked_audit_entry,
    bold_colon_bullet_violation,
    file_sha256_and_size,
    git_head_short,
    lint_markdown_slop,
    lint_security_payload,
    now_local,
    should_check_stored_injection,
)
from engine.bootstrap_safety import (  # noqa: E402
    ensure_posix_exec_bits,
    ensure_target_gitignore_entries,
    evaluate_bootstrap_preflight,
    format_hazard_refusal_message,
    merge_claude_settings_json,
    reset_workspace_to_bootstrap,
    resolve_platforms,
    resolve_ssot_args,
    snapshot_files_for_backup,
    sync_external_agents_and_registry,
)
from engine.claude_app_exporter import export_claude_app_pack  # noqa: E402
from engine.cognitive_matrix import (  # noqa: E402
    DIAGNOSTIC_DILEMMAS,
    score_diagnostic_answers,
    synthesize_dyadic_architecture,
    synthesize_executive_default,
)
from engine.host_probe import detect_host_environment  # noqa: E402
from engine.renderer import (  # noqa: E402
    SSOT_SPECS,
    render_active_sprint_md,
    render_archive_decisions_md,
    render_claude_settings_json,
    render_cursor_rule_mdc,
    render_git_precommit_hook,
    render_hooks_json,
    render_local_ssot_canon_md,
    render_operator_profile_md,
    render_routing_matrix_md,
    render_starter_company_style_md,
    render_state_hydration_rule,
    render_system_prompt,
    render_workspace_config_json,
)

PLATFORM_CHOICES = ("auto", "all", "antigravity", "claude", "cursor", "codex", "generic")
SSOT_ALIASES: dict[str, str] = {
    "git_plus_files": "local",
    "local_only": "local",
    "notebooklm_vault": "notebooklm",
}
SSOT_CHOICES = tuple(SSOT_SPECS.keys()) + tuple(SSOT_ALIASES.keys())
BOOTSTRAP_MARKER = "# CO-ARCHITECT: BOOTSTRAP MODE"


def _resolve_platforms(raw_platform: str, host_info: dict[str, Any]) -> list[str]:
    return resolve_platforms(raw_platform, host_info)


def _resolve_ssot_args(ssot: str, ssot_target: str, notebook_id: str) -> tuple[str, str]:
    return resolve_ssot_args(ssot, ssot_target, notebook_id, SSOT_SPECS, SSOT_ALIASES)


def _run_hook_probe(
    py_exe: str,
    hooks_script: Path,
    event: str,
    payload: dict[str, Any],
    ws_root: Path,
    *,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    env = dict(os.environ)
    env["COARCHITECT_WORKSPACE_ROOT"] = str(ws_root)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [py_exe, str(hooks_script), event],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=10,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Hook {event} exited with {proc.returncode}: {proc.stderr.strip()}")
    out_raw = proc.stdout.strip()
    return json.loads(out_raw) if out_raw else {}


def verify_installation(target_dir: Path) -> dict[str, Any]:
    """Run live smoke checks on SessionStart, PreToolUse locks/anti-slop, Stop, and SHA-256 audit chain."""
    ws_root = target_dir.resolve()
    hooks_script = ws_root / ".agents" / "scripts" / "workspace_hooks.py"
    audit_script = ws_root / ".agents" / "scripts" / "audit_log.py"
    hooks_json_path = ws_root / ".agents" / "hooks.json"
    cfg_path = ws_root / "state" / "workspace_config.json"

    checks: dict[str, Any] = {}
    if not hooks_json_path.is_file() or not cfg_path.is_file():
        return {"status": "FAIL", "reason": "Missing .agents/hooks.json or state/workspace_config.json"}

    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    py_exe = sys.executable or "python3"

    sess_out = _run_hook_probe(py_exe, hooks_script, "SessionStart", {}, ws_root)
    checks["session_start_clean"] = "additionalContext" not in sess_out
    if not checks["session_start_clean"]:
        checks["session_start_alert"] = sess_out.get("additionalContext")

    with tempfile.TemporaryDirectory() as probe_td:
        probe_env = {"COARCHITECT_MANIFEST_PATH": str(Path(probe_td) / "epistemic_manifest.json")}
        lock_probe = _run_hook_probe(
            py_exe,
            hooks_script,
            "PreToolUse",
            {
                "conversationId": "bootstrap-verify",
                "lastUserInput": "Please rewrite SYSTEM_PROMPT.md for me",
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": str(ws_root / "SYSTEM_PROMPT.md"), "Content": "# Overwrite"},
                },
            },
            ws_root,
            extra_env=probe_env,
        )
        checks["core_lock_enforced"] = lock_probe.get("decision") == "deny"

        slop_probe = _run_hook_probe(
            py_exe,
            hooks_script,
            "PreToolUse",
            {
                "conversationId": "bootstrap-verify",
                "lastUserInput": "Add sprint note",
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": str(ws_root / "state" / "active_sprint.md"),
                        "Content": "Let us delve into this \u2014 right now.",
                    },
                },
            },
            ws_root,
            extra_env=probe_env,
        )
        checks["anti_slop_enforced"] = slop_probe.get("decision") == "deny"

        anti_wirehead_probe = _run_hook_probe(
            py_exe,
            hooks_script,
            "PreToolUse",
            {
                "conversationId": "bootstrap-verify",
                "lastUserInput": "Write a unit test",
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": str(ws_root / "tests" / "test_wirehead_probe.py"),
                        "Content": "import unittest\n\nclass ProbeTests(unittest.TestCase):\n    @unittest.skip('later')\n    def test_fake(self):\n        assert True\n",
                    },
                },
            },
            ws_root,
            extra_env=probe_env,
        )
        checks["anti_wirehead_enforced"] = anti_wirehead_probe.get("decision") == "deny"

    stop_probe = _run_hook_probe(py_exe, hooks_script, "Stop", {}, ws_root)
    checks["stop_hook_ready"] = stop_probe.get("decision") == "stop"

    pre_inv_probe = _run_hook_probe(py_exe, hooks_script, "PreInvocation", {"invocationNum": 1}, ws_root)
    checks["pre_invocation_ready"] = pre_inv_probe == {}
    checks["policy_files_present"] = (
        (ws_root / ".agents" / "scripts" / "kernel" / "policy" / "security_and_tools.json").is_file()
        and (ws_root / ".agents" / "scripts" / "kernel" / "policy" / "mcp_tool_pins.json").is_file()
    )

    env = dict(os.environ)
    env["COARCHITECT_WORKSPACE_ROOT"] = str(ws_root)
    ver_proc = subprocess.run(
        [py_exe, str(audit_script), "verify"],
        text=True,
        capture_output=True,
        timeout=10,
        env=env,
        check=False,
    )
    ver_json = json.loads(ver_proc.stdout.strip()) if ver_proc.stdout.strip() else {}
    checks["audit_chain_verified"] = ver_proc.returncode == 0 and ver_json.get("status") == "OK"

    epi_proc = subprocess.run(
        [py_exe, str(audit_script), "epistemic", "--check"],
        text=True,
        capture_output=True,
        timeout=10,
        env=env,
        check=False,
    )
    epi_json = json.loads(epi_proc.stdout.strip()) if epi_proc.stdout.strip() else {}
    checks["epistemic_congruence"] = epi_proc.returncode == 0 and epi_json.get("status") == "PASS"

    tok_proc = subprocess.run(
        [py_exe, str(audit_script), "tokens"],
        text=True,
        capture_output=True,
        timeout=10,
        env=env,
        check=False,
    )
    tok_json = json.loads(tok_proc.stdout.strip()) if tok_proc.stdout.strip() else {}

    all_ok = all(
        bool(checks.get(k))
        for k in (
            "session_start_clean",
            "core_lock_enforced",
            "anti_slop_enforced",
            "anti_wirehead_enforced",
            "stop_hook_ready",
            "pre_invocation_ready",
            "policy_files_present",
            "audit_chain_verified",
            "epistemic_congruence",
        )
    )
    return {
        "status": "VERIFIED" if all_ok else "FAIL",
        "architect_name": cfg.get("architect_name"),
        "debug_phrase": cfg.get("debug_phrase"),
        "calibrated": bool(cfg.get("calibrated")),
        "workspace_root": str(ws_root),
        "turn_0_est_tokens": tok_json.get("turn_0_est_tokens"),
        "checks": checks,
    }


def _build_spec_from_args(args: argparse.Namespace) -> tuple[dict[str, Any] | None, str | None]:
    domains = [x.strip() for x in args.domains.split(",") if x.strip()] if getattr(args, "domains", "") else None
    quiz_raw = getattr(args, "quiz_answers", "")
    has_mbti = bool(getattr(args, "mbti", ""))
    has_ennea = bool(getattr(args, "enneagram", ""))
    wants_cal = bool(getattr(args, "calibrate", False)) or bool(quiz_raw) or has_mbti or has_ennea

    if not wants_cal:
        return (
            synthesize_executive_default(
                operator_name=args.operator_name,
                architect_name=args.architect_name or None,
                architect_acronym=args.architect_acronym or None,
                domains=domains,
                custom_notes=args.notes,
            ),
            None,
        )

    if quiz_raw:
        scored = score_diagnostic_answers(json.loads(quiz_raw))
        mbti = args.mbti or scored["inferred_operator_mbti"]
        enneagram = args.enneagram or scored["inferred_operator_enneagram"]
        instincts = args.instincts or scored["inferred_operator_instincts"]
        cw_override = args.counterweight_mbti or scored["proposed_architecture"]["architect"]["mbti"]
    else:
        if not (has_mbti and has_ennea):
            return None, "When using --calibrate, pass both --mbti and --enneagram (or pass --quiz-answers JSON)."
        mbti = args.mbti
        enneagram = args.enneagram
        instincts = args.instincts or "sp/sx"
        cw_override = args.counterweight_mbti

    return (
        synthesize_dyadic_architecture(
            operator_mbti=mbti,
            operator_enneagram=enneagram,
            operator_instincts=instincts,
            operator_name=args.operator_name,
            architect_name=args.architect_name or None,
            architect_acronym=args.architect_acronym or None,
            counterweight_mbti_override=cw_override or None,
            domains=domains,
            custom_notes=args.notes,
        ),
        None,
    )


def cmd_detect(args: argparse.Namespace) -> int:
    target = Path(args.target_dir).resolve()
    info = detect_host_environment(target)
    print(json.dumps(info, indent=2))
    return 0


def cmd_grill(args: argparse.Namespace) -> int:
    if args.format == "text":
        blocks: list[str] = []
        for d in DIAGNOSTIC_DILEMMAS:
            opts = "\n".join(f"  - [{k}] {v}" for k, v in d["options"].items())
            blocks.append(f"### {d['id']}: {d['title']}\n{d['question']}\n{opts}")
        print("\n\n".join(blocks))
    else:
        print(json.dumps({"dilemmas": DIAGNOSTIC_DILEMMAS}, indent=2))
    return 0


def cmd_score_quiz(args: argparse.Namespace) -> int:
    answers = json.loads(args.answers)
    if not isinstance(answers, dict):
        sys.stderr.write("--answers must decode to a JSON object mapping D1..D6 to option keys.\n")
        return 1
    result = score_diagnostic_answers(answers)
    print(json.dumps(result, indent=2))
    return 0


def cmd_preview(args: argparse.Namespace) -> int:
    spec, err = _build_spec_from_args(args)
    if err or spec is None:
        sys.stderr.write(f"{err}\n")
        return 1
    ssot_backend, ssot_target = _resolve_ssot_args(args.ssot, args.ssot_target, "")
    spec["platform"] = args.platform
    spec["ssot"] = {"backend": ssot_backend, "target": ssot_target}
    print(json.dumps(spec, indent=2))
    return 0


def cmd_build(args: argparse.Namespace) -> int:
    target_dir = Path(args.target_dir).resolve()

    spec, err = _build_spec_from_args(args)
    if err or spec is None:
        sys.stderr.write(f"{err}\n")
        return 1

    host_info = detect_host_environment(target_dir)
    now_dt = now_local(host_info["timezone"])
    today_iso = now_dt.date().isoformat()
    selected_platforms = _resolve_platforms(args.platform, host_info)
    ssot_backend, ssot_target = _resolve_ssot_args(args.ssot, args.ssot_target, args.notebook_id)
    stop_voice_mode = str(getattr(args, "stop_voice_mode", "") or "").strip().lower()
    voice_profile = str(getattr(args, "voice_profile", "") or "").strip().lower()
    voice_exempt_paths = [str(x).strip() for x in (getattr(args, "voice_exempt_path", None) or []) if str(x).strip()]
    existing_cfg_p = target_dir / "state" / "workspace_config.json"
    if existing_cfg_p.is_file():
        try:
            old_cfg = json.loads(existing_cfg_p.read_text(encoding="utf-8"))
            if not stop_voice_mode and str(old_cfg.get("stop_voice_mode") or "").lower() in ("active", "passive"):
                stop_voice_mode = str(old_cfg["stop_voice_mode"]).lower()
            if not voice_profile and str(old_cfg.get("voice_profile") or "").lower() in ("strict", "core_only", "company_override"):
                voice_profile = str(old_cfg["voice_profile"]).lower()
            if not voice_exempt_paths and isinstance(old_cfg.get("voice_exempt_paths"), list):
                voice_exempt_paths = [str(x).strip() for x in old_cfg["voice_exempt_paths"] if str(x).strip()]
        except Exception:
            pass
    if stop_voice_mode not in ("active", "passive"):
        stop_voice_mode = "active"
    company_style_p = target_dir / ".agents" / "rules" / "company-style.md"
    if voice_profile not in ("strict", "core_only", "company_override"):
        voice_profile = "company_override" if (company_style_p.is_file() and not company_style_p.is_symlink()) else "strict"
    has_company_style = (voice_profile == "company_override") or (company_style_p.is_file() and not company_style_p.is_symlink())
    sys_prompt_md = render_system_prompt(spec, include_company_style=has_company_style)
    op_profile_md = render_operator_profile_md(spec, host_info, today_iso, ssot_backend=ssot_backend, ssot_target=ssot_target, platforms=selected_platforms)
    routing_md = render_routing_matrix_md(host_info, today_iso, ssot_backend=ssot_backend, ssot_target=ssot_target)
    sprint_p = target_dir / "state" / "active_sprint.md"
    keep_sprint = sprint_p.is_file() and not sprint_p.is_symlink() and not args.force
    sprint_md = sprint_p.read_text(encoding="utf-8", errors="replace") if keep_sprint else render_active_sprint_md(spec, today_iso)
    adr_p = target_dir / "state" / "archive_decisions.md"
    keep_adr = adr_p.is_file() and not adr_p.is_symlink() and not args.force
    hydration_md = render_state_hydration_rule(op_profile_md, routing_md, sprint_md)
    hooks_json_str = render_hooks_json(host_info, target_dir, spec["architect"]["name"])
    ws_cfg_str = render_workspace_config_json(
        spec, host_info, kortex_account=args.kortex_account, default_notebook_id=args.notebook_id,
        ssot_backend=ssot_backend, ssot_target=ssot_target, platforms=selected_platforms,
        stop_voice_mode=stop_voice_mode, voice_profile=voice_profile, voice_exempt_paths=voice_exempt_paths,
    )
    md_targets: dict[str, str] = {
        "SYSTEM_PROMPT.md": sys_prompt_md, "AGENTS.md": sys_prompt_md,
        ".agents/rules/state-hydration.md": hydration_md,
        "state/operator_profile.md": op_profile_md, "state/routing_matrix.md": routing_md,
    }
    if not keep_sprint:
        md_targets["state/active_sprint.md"] = sprint_md
    if not keep_adr:
        md_targets["state/archive_decisions.md"] = render_archive_decisions_md(spec, host_info, today_iso)
    if voice_profile == "company_override" and not company_style_p.exists() and not company_style_p.is_symlink():
        md_targets[".agents/rules/company-style.md"] = render_starter_company_style_md()
    raw_targets: dict[str, str] = {
        "state/workspace_config.json": ws_cfg_str,
        ".agents/hooks.json": hooks_json_str,
    }

    if "antigravity" in selected_platforms:
        md_targets["GEMINI.md"] = sys_prompt_md
    if "claude" in selected_platforms:
        md_targets["CLAUDE.md"] = sys_prompt_md
        raw_targets[".claude/settings.json"] = render_claude_settings_json(host_info, target_dir)
    if "cursor" in selected_platforms:
        raw_targets[".cursor/rules/coarchitect.mdc"] = render_cursor_rule_mdc(spec)

    if args.platform == "auto":
        for existing_name in ("GEMINI.md", "CLAUDE.md"):
            existing_p = target_dir / existing_name
            if existing_name not in md_targets and existing_p.is_file():
                try:
                    if BOOTSTRAP_MARKER in existing_p.read_text(encoding="utf-8", errors="ignore"):
                        md_targets[existing_name] = sys_prompt_md
                        if existing_name == "CLAUDE.md" and ".claude/settings.json" not in raw_targets:
                            raw_targets[".claude/settings.json"] = render_claude_settings_json(
                                host_info, target_dir
                            )
                except OSError:
                    pass

    if ssot_backend == "local":
        canon_rel = ssot_target or SSOT_SPECS["local"]["default_target"]
        canon_candidate = (target_dir / canon_rel).resolve()
        try:
            rel_checked = canon_candidate.relative_to(target_dir)
            canon_key = str(rel_checked).replace("\\", "/")
        except ValueError:
            canon_key = SSOT_SPECS["local"]["default_target"]
        canon_p = target_dir / canon_key
        if not (canon_p.is_file() and not canon_p.is_symlink() and not args.force):
            md_targets[canon_key] = render_local_ssot_canon_md(spec, today_iso)

    for rel_path, content in md_targets.items():
        if keep_sprint and rel_path == ".agents/rules/state-hydration.md":
            continue
        check_inj = should_check_stored_injection(rel_path, str(target_dir))
        sec_err = lint_security_payload(rel_path, content, check_stored_injection=check_inj)
        if sec_err:
            sys.stderr.write(f"Build aborted ({rel_path}): {sec_err}\n")
            return 1
        slop_err = lint_markdown_slop(rel_path, content, workspace_root=str(target_dir))
        if slop_err:
            sys.stderr.write(f"Build aborted ({rel_path}): {slop_err}\n")
            return 1
        bul_err = bold_colon_bullet_violation(content, target_path=rel_path, workspace_root=str(target_dir))
        if bul_err:
            sys.stderr.write(f"Build aborted ({rel_path}): {bul_err}\n")
            return 1

    planned_writes = {**md_targets, **raw_targets}
    preflight = evaluate_bootstrap_preflight(
        target_dir,
        starter_root=STARTER_ROOT,
        planned_writes=planned_writes,
        install_git_hook=bool(args.install_git_hook),
        backup=bool(args.backup),
        force=bool(args.force),
    )
    if not preflight["ok"]:
        sys.stderr.write(format_hazard_refusal_message(target_dir, preflight))
        print(json.dumps({**preflight, "workspace_root": str(target_dir)}, indent=2))
        return 1

    target_dir.mkdir(parents=True, exist_ok=True)
    ensure_target_gitignore_entries(target_dir)
    backup_dir: Path | None = None
    backed_up_files: list[str] = []
    if args.backup:
        backup_dir, backed_up_files = snapshot_files_for_backup(
            target_dir,
            starter_root=STARTER_ROOT,
            planned_writes=planned_writes,
            extra_conflicts=preflight["conflicts"],
            install_git_hook=bool(args.install_git_hook),
            timestamp_slug=now_dt.strftime("%Y%m%dT%H%M%S"),
        )

    claude_settings_p = target_dir / ".claude" / "settings.json"
    if ".claude/settings.json" in raw_targets and claude_settings_p.is_file():
        raw_targets[".claude/settings.json"] = merge_claude_settings_json(
            claude_settings_p.read_text(encoding="utf-8", errors="replace"),
            raw_targets[".claude/settings.json"],
        )

    sync_external_agents_and_registry(STARTER_ROOT, target_dir)

    if args.platform != "auto":
        for unselected_name in ("GEMINI.md", "CLAUDE.md"):
            if unselected_name not in md_targets:
                unselected_p = target_dir / unselected_name
                if unselected_p.is_file():
                    try:
                        if BOOTSTRAP_MARKER in unselected_p.read_text(encoding="utf-8", errors="ignore"):
                            unselected_p.unlink()
                    except OSError:
                        pass

    for rel_path, content in {**md_targets, **raw_targets}.items():
        out_path = target_dir / rel_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")

    (target_dir / "scratch").mkdir(parents=True, exist_ok=True)
    ensure_posix_exec_bits(target_dir)

    git_hook_installed = False
    if args.install_git_hook and (target_dir / ".git").is_dir():
        hook_p = target_dir / ".git" / "hooks" / "pre-commit"
        hook_p.parent.mkdir(parents=True, exist_ok=True)
        hook_p.write_text(render_git_precommit_hook(host_info, target_dir), encoding="utf-8")
        if os.name != "nt":
            try:
                hook_p.chmod(hook_p.stat().st_mode | 0o111)
            except OSError:
                pass
        git_hook_installed = True

    manifest_p = target_dir / "state" / "epistemic_manifest.json"
    if not manifest_p.exists():
        # Fail-closed gates (allowlisted staff reminders) require an on-disk manifest from the first session.
        manifest_p.parent.mkdir(parents=True, exist_ok=True)
        init_ts = now_local(host_info["timezone"]).isoformat(timespec="seconds")
        manifest_p.write_text(json.dumps({"conv_reads": {}, "updated_at": init_ts}, indent=2) + "\n", encoding="utf-8")

    adr_sha, adr_bytes = file_sha256_and_size(str(target_dir / "state" / "archive_decisions.md"))
    append_locked_audit_entry(
        str(target_dir / "state" / "audit_log.jsonl"),
        {
            "ts": now_local(host_info["timezone"]).isoformat(timespec="seconds"),
            "conv_id": "bootstrap",
            "step_idx": 0,
            "category": "ADR_DECISION",
            "tool": "bootstrap.py:build",
            "target": "ADR-0001",
            "summary": (
                f"ADR-0001: Bootstrapped {spec['architect']['name']} "
                f"({spec['architect']['mbti']} {spec['architect']['enneagram']}) for {spec['operator']['name']}"
            ),
            "status": "OK",
            "sha256_before": None,
            "sha256_after": adr_sha[:16] if adr_sha else None,
            "bytes_after": adr_bytes,
            "mutated": True,
            "git_head": git_head_short(str(target_dir)),
        },
        tz_name=host_info["timezone"],
    )

    report = verify_installation(target_dir)
    report["operator"] = spec["operator"]
    report["architect"] = {k: v for k, v in spec["architect"].items() if k != "protocols"}
    report["platforms"] = selected_platforms
    report["ssot"] = {"backend": ssot_backend, "target": ssot_target}
    report["git_hook_installed"] = git_hook_installed
    if args.backup:
        report["backup_dir"] = str(backup_dir) if backup_dir else None
        report["backed_up_files"] = backed_up_files
        if backup_dir and "CLAUDE.md" in md_targets and "CLAUDE.md" in preflight["conflicts"]:
            notice = (
                f"NOTICE: Replaced existing user CLAUDE.md. Original project instructions were backed up to "
                f"'{backup_dir / 'CLAUDE.md'}'; merge your custom project rules back in under debug mode."
            )
            sys.stderr.write(notice + "\n")
            report["notices"] = [notice]
    report["host"] = host_info
    print(json.dumps(report, indent=2))
    return 0 if report.get("status") == "VERIFIED" else 1


def cmd_refresh_hydration(args: argparse.Namespace) -> int:
    target_dir = Path(args.target_dir).resolve()
    op_p = target_dir / "state" / "operator_profile.md"
    rt_p = target_dir / "state" / "routing_matrix.md"
    sp_p = target_dir / "state" / "active_sprint.md"
    for req in (op_p, rt_p, sp_p):
        if not req.is_file():
            sys.stderr.write(f"Missing required state file: {req}\n")
            return 1
    hydration_md = render_state_hydration_rule(
        op_p.read_text(encoding="utf-8"),
        rt_p.read_text(encoding="utf-8"),
        sp_p.read_text(encoding="utf-8"),
    )
    slop_err = lint_markdown_slop(".agents/rules/state-hydration.md", hydration_md, workspace_root=str(target_dir))
    if slop_err:
        sys.stderr.write(f"{slop_err}\n")
        return 1
    out_p = target_dir / ".agents" / "rules" / "state-hydration.md"
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(hydration_md, encoding="utf-8")
    print(json.dumps({"status": "OK", "updated": str(out_p)}, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    target_dir = Path(args.target_dir).resolve()
    rep = verify_installation(target_dir)
    print(json.dumps(rep, indent=2))
    return 0 if rep.get("status") == "VERIFIED" else 1


def cmd_export_claude_app(args: argparse.Namespace) -> int:
    target_dir = Path(args.target_dir).resolve()
    raw_out = Path(args.out_dir)
    out_dir = raw_out.resolve() if raw_out.is_absolute() else (target_dir / raw_out).resolve()
    style_p = Path(args.company_style).resolve() if getattr(args, "company_style", "") else None
    try:
        rep = export_claude_app_pack(
            out_dir,
            create_zip=not bool(args.no_zip),
            company_style_path=style_p,
            workspace_root=target_dir,
        )
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    print(json.dumps(rep, indent=2))
    return 0


def cmd_reset_bootstrap(args: argparse.Namespace) -> int:
    if not args.confirm:
        sys.stderr.write("Pass --confirm to reset workspace back to unconfigured Bootstrap Mode.\n")
        return 1
    target_dir = Path(args.target_dir).resolve()
    ok, err_msg = reset_workspace_to_bootstrap(STARTER_ROOT, target_dir)
    if not ok:
        sys.stderr.write(f"{err_msg}\n")
        return 1
    print(json.dumps({"status": "RESET_TO_BOOTSTRAP", "workspace": str(target_dir)}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Co-Architect Cross-Platform Governance & Optional Calibration Engine")
    sub = p.add_subparsers(dest="subcmd", required=True)

    s_det = sub.add_parser("detect", help="Inspect host OS, Python runtime, shell, and timezone")
    s_det.add_argument("--target-dir", default=str(STARTER_ROOT))

    s_grl = sub.add_parser("grill", help="Print the optional 6-dilemma Layer-4 diagnostic questions")
    s_grl.add_argument("--format", choices=("json", "text"), default="json")

    s_quz = sub.add_parser("quiz", help="Alias for grill: print optional Layer-4 diagnostic questions")
    s_quz.add_argument("--format", choices=("json", "text"), default="json")

    s_scr = sub.add_parser("score-quiz", help="Score D1..D6 diagnostic answers into a proposed Layer-4 pairing")
    s_scr.add_argument("--answers", required=True, help="JSON dict mapping D1..D6 to option keys")

    s_prv = sub.add_parser("preview", help="Preview a Co-Architect spec without writing files")
    s_prv.add_argument("--calibrate", action="store_true", help="Enable optional Layer-4 cognitive calibration")
    s_prv.add_argument("--mbti", default="")
    s_prv.add_argument("--enneagram", default="")
    s_prv.add_argument("--instincts", default="sp/sx")
    s_prv.add_argument("--quiz-answers", default="")
    s_prv.add_argument("--operator-name", default="Operator")
    s_prv.add_argument("--architect-name", default="")
    s_prv.add_argument("--architect-acronym", default="")
    s_prv.add_argument("--counterweight-mbti", default="")
    s_prv.add_argument("--domains", default="")
    s_prv.add_argument("--notes", default="")
    s_prv.add_argument("--platform", "--ide", dest="platform", choices=PLATFORM_CHOICES, default="auto")
    s_prv.add_argument("--ssot", choices=SSOT_CHOICES, default="local")
    s_prv.add_argument("--ssot-target", default="")
    s_prv.add_argument("--stop-voice-mode", choices=("", "active", "passive"), default="")
    s_prv.add_argument("--voice-profile", choices=("", "strict", "core_only", "company_override"), default="")
    s_prv.add_argument("--voice-exempt-path", action="append", default=[])

    s_bld = sub.add_parser("build", help="Assemble Co-Architect, install cross-platform hooks, and verify")
    s_bld.add_argument("--target-dir", default=str(STARTER_ROOT))
    s_bld.add_argument("--calibrate", action="store_true", help="Enable optional Layer-4 cognitive calibration")
    s_bld.add_argument("--mbti", default="")
    s_bld.add_argument("--enneagram", default="")
    s_bld.add_argument("--instincts", default="sp/sx")
    s_bld.add_argument("--quiz-answers", default="", help="Optional JSON dict of D1..D6 answers")
    s_bld.add_argument("--operator-name", default="Operator")
    s_bld.add_argument("--architect-name", default="")
    s_bld.add_argument("--architect-acronym", default="")
    s_bld.add_argument("--counterweight-mbti", default="")
    s_bld.add_argument("--domains", default="", help="Comma-separated focus domains")
    s_bld.add_argument("--notes", default="", help="Additional operator preferences or context")
    s_bld.add_argument("--platform", "--ide", dest="platform", choices=PLATFORM_CHOICES, default="auto")
    s_bld.add_argument("--ssot", choices=SSOT_CHOICES, default="local")
    s_bld.add_argument("--ssot-target", default="")
    s_bld.add_argument("--install-git-hook", action="store_true")
    s_bld.add_argument(
        "--backup",
        action="store_true",
        help="Snapshot overwritten files into .coarchitect_backup/<timestamp>/ and allow non-destructive merge",
    )
    s_bld.add_argument(
        "--force",
        action="store_true",
        help="Overwrite pre-existing non-Co-Architect conflicts without creating a backup",
    )
    s_bld.add_argument("--kortex-account", default="")
    s_bld.add_argument("--notebook-id", default="")
    s_bld.add_argument("--stop-voice-mode", choices=("", "active", "passive"), default="")
    s_bld.add_argument("--voice-profile", choices=("", "strict", "core_only", "company_override"), default="")
    s_bld.add_argument("--voice-exempt-path", action="append", default=[])

    s_exp = sub.add_parser("export-claude-app", help="Export zero-CLI Claude App Markdown skills and zip bundles")
    s_exp.add_argument("--target-dir", default=str(STARTER_ROOT))
    s_exp.add_argument("--out-dir", default="exports/claude-app")
    s_exp.add_argument("--company-style", default="")
    s_exp.add_argument("--no-zip", action="store_true")

    s_hyd = sub.add_parser("refresh-hydration", help="Re-sync .agents/rules/state-hydration.md from state/*.md")
    s_hyd.add_argument("--target-dir", default=str(STARTER_ROOT))

    s_ver = sub.add_parser("verify", help="Run live verification checks on an installed workspace")
    s_ver.add_argument("--target-dir", default=str(STARTER_ROOT))

    s_rst = sub.add_parser("reset-bootstrap", help="Restore repository to unconfigured Bootstrap Mode")
    s_rst.add_argument("--target-dir", default=str(STARTER_ROOT))
    s_rst.add_argument("--confirm", action="store_true")

    return p


def main() -> int:
    args = build_parser().parse_args()
    dispatch = {
        "detect": cmd_detect,
        "grill": cmd_grill,
        "quiz": cmd_grill,
        "score-quiz": cmd_score_quiz,
        "preview": cmd_preview,
        "build": cmd_build,
        "refresh-hydration": cmd_refresh_hydration,
        "verify": cmd_verify,
        "export-claude-app": cmd_export_claude_app,
        "reset-bootstrap": cmd_reset_bootstrap,
    }
    return dispatch[args.subcmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
