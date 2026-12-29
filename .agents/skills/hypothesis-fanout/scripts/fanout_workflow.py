#!/usr/bin/env python3
"""Parallel N-Hypothesis Tournament Orchestrator (importable Python 3.9 stdlib module).

Runs inside Antigravity `run_workflow` via:
    import sys; sys.path.insert(0, ".agents/skills/hypothesis-fanout/scripts")
    import fanout_workflow as fw
    print(await fw.run_from_workflow_globals(globals()))

Zero top-level `await` so ruff, mypy, precommit_guard, and workflow_guard `ast.parse` stay green.
Enforces:
- Root-Intent Pinning (`<<<ROOT_INTENT_PIN>>>`) across all worker and judge hops.
- Budgeted `parallel(...)` execution (`with_budget(run_tournament, ...)` passing the callable).
- Child `conversation_id` capture for every worker and blind judge in `run_summary.json`.
- `BudgetExceeded` unwinding before generic `Exception` handling in worker and judge calls.
- Direct scratch persistence (`<artifact_dir>/scratch/fanout_<run_id>/`) with inline fallback
  restricted strictly to patches under 16 KB (16,384 bytes).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Sequence

PIN_START_MARKER = "<<<ROOT_INTENT_PIN>>>"
PIN_END_MARKER = "<<<END_ROOT_INTENT_PIN>>>"
MAX_EXCERPT_CHARS = 280
DEFAULT_MAX_TOKENS = 1_500_000
DEFAULT_MAX_SECONDS = 900
MAX_INLINE_PATCH_BYTES = 16_384

WORKER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "variant_id": {"type": "string"},
        "status": {
            "type": "string",
            "enum": [
                "ok", "pass", "passed", "done", "completed",
                "failed", "blocked", "partial", "needs_review",
            ],
        },
        "patch_path": {"type": "string"},
        "doorbell_path": {"type": "string"},
        "patch_content": {"type": "string"},
        "patch_sha256": {"type": "string"},
        "doorbell": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "status": {"type": "string"},
                "artifact_path": {"type": "string"},
                "sha256": {"type": "string"},
                "metrics": {"type": "object"},
                "summary": {"type": "string"},
                "hard_blockers": {"type": "array", "items": {"type": "string"}},
            },
            "required": [
                "task_id", "status", "artifact_path", "sha256",
                "metrics", "summary", "hard_blockers",
            ],
        },
        "test_exit_code": {"type": "integer"},
        "metrics": {"type": "object"},
        "inspected_files": {"type": "array", "items": {"type": "string"}},
        "executed_checks": {"type": "array", "items": {"type": "string"}},
        "direct_write_succeeded": {"type": "boolean"},
        "direct_write_note": {"type": "string"},
    },
    "required": [
        "variant_id", "status", "patch_path", "doorbell_path",
        "patch_content", "patch_sha256", "doorbell", "test_exit_code",
        "metrics", "inspected_files", "executed_checks",
        "direct_write_succeeded", "direct_write_note",
    ],
}

JUDGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["approved", "pass", "changes_required", "blocked"],
        },
        "ranked_candidates": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "anon_id": {"type": "string"},
                    "rank": {"type": "integer"},
                    "decision": {"type": "string", "enum": ["promote", "runner_up", "eliminate"]},
                    "score": {"type": "number"},
                    "rationale": {"type": "string"},
                },
                "required": ["anon_id", "rank", "decision", "score", "rationale"],
            },
        },
        "top_winners": {"type": "array", "items": {"type": "string"}},
        "eliminated": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
        "inspected_files": {"type": "array", "items": {"type": "string"}},
        "executed_checks": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "verdict", "ranked_candidates", "top_winners", "eliminated",
        "summary", "inspected_files", "executed_checks",
    ],
}


def make_slug(text: str, idx: int) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", text.strip().lower()).strip("_")
    if not cleaned:
        return f"variant_{idx + 1}"
    short = cleaned[:32].strip("_")
    return f"v{idx + 1}_{short}"


def build_root_intent_envelope(root_conv_id: str, goal: str) -> dict[str, str]:
    canonical = goal.strip().replace("\r\n", "\n")
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    excerpt = canonical if len(canonical) <= MAX_EXCERPT_CHARS else canonical[: MAX_EXCERPT_CHARS - 3] + "..."
    return {
        "root_conv_id": root_conv_id,
        "root_goal_sha256": digest,
        "root_goal_excerpt": excerpt,
    }


def format_root_intent_pin(envelope: dict[str, str]) -> str:
    return f"{PIN_START_MARKER}\n{json.dumps(envelope, sort_keys=True)}\n{PIN_END_MARKER}"


def embed_pin(prompt: str, envelope: dict[str, str]) -> str:
    return f"{format_root_intent_pin(envelope)}\n\n{prompt}"


def token_delta(after: dict[str, Any], before: dict[str, Any]) -> dict[str, int]:
    keys = ("input_tokens", "output_tokens", "cache_read_tokens", "total_tokens")
    return {k: int(after.get(k, 0)) - int(before.get(k, 0)) for k in keys}


def scrub_text(text: str, banned_terms: Sequence[str]) -> str:
    cleaned = text
    ordered = sorted([t for t in banned_terms if t and len(t) >= 3], key=len, reverse=True)
    for term in ordered:
        cleaned = re.sub(re.escape(term), "[REDACTED_LABEL]", cleaned, flags=re.IGNORECASE)
    return cleaned


def assign_anon_ids(variant_specs: Sequence[dict[str, Any]], seed_hex: str) -> list[dict[str, str]]:
    scored: list[tuple[str, dict[str, Any]]] = []
    for spec in variant_specs:
        h = hashlib.sha256(f"{seed_hex}|{spec['variant_id']}".encode("utf-8")).hexdigest()
        scored.append((h, spec))
    scored.sort(key=lambda pair: pair[0])
    letters = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    return [
        {
            "anon_id": f"cand_{letters[idx] if idx < len(letters) else str(idx + 1)}",
            "variant_id": str(spec["variant_id"]),
        }
        for idx, (_h, spec) in enumerate(scored)
    ]


def _is_budget_exceeded(exc: BaseException, budget_exc_cls: type[BaseException] | None = None) -> bool:
    if budget_exc_cls is not None and isinstance(exc, budget_exc_cls):
        return True
    return any(cls.__name__ == "BudgetExceeded" for cls in type(exc).__mro__)


def resolve_default_run_dir(
    wf_args: dict[str, Any],
    *,
    repo_root: Path,
    envelope: dict[str, str],
    artifact_dir: str = "",
    conversation_id: str = "",
    step_index: Any = None,
) -> Path:
    explicit = str(wf_args.get("run_dir") or "").strip()
    if explicit:
        run_path = Path(explicit)
        return (run_path if run_path.is_absolute() else repo_root / run_path).resolve()

    raw_run_id = str(wf_args.get("run_id") or "").strip()
    if raw_run_id:
        run_id = re.sub(r"[^a-zA-Z0-9_-]+", "_", raw_run_id).strip("_") or envelope["root_goal_sha256"][:8]
    else:
        step_tok = str(step_index) if step_index is not None else "0"
        run_id = f"s{step_tok}_{envelope['root_goal_sha256'][:8]}"

    eff_art = (
        str(wf_args.get("artifact_dir") or "").strip()
        or str(artifact_dir or "").strip()
        or str(os.environ.get("ANTIGRAVITY_ARTIFACT_DIR") or "").strip()
    )
    if eff_art:
        return (Path(eff_art) / "scratch" / f"fanout_{run_id}").resolve()
    if conversation_id:
        cand = Path.home() / ".gemini" / "antigravity" / "brain" / conversation_id
        if cand.is_dir():
            return (cand / "scratch" / f"fanout_{run_id}").resolve()
    return (repo_root / "scratch" / f"fanout_{run_id}").resolve()


def build_worker_prompt(
    envelope: dict[str, str],
    goal: str,
    spec: dict[str, str],
    test_cmd: str,
    run_dir_str: str,
    baseline_files: dict[str, str],
) -> str:
    variant_id = spec["variant_id"]
    hypothesis = spec["hypothesis"]
    patch_abs = f"{run_dir_str}/patches/{variant_id}.patch"
    doorbell_abs = f"{run_dir_str}/doorbells/{variant_id}.json"
    rel_patch = f"patches/{variant_id}.patch"

    baseline_block = ""
    if baseline_files:
        baseline_block = (
            "\nBASELINE FILES (write originals under `trial_base/` and working copies under "
            "`trial_work/`, then edit only `trial_work/`):\n"
        )
        for fname in sorted(baseline_files.keys()):
            baseline_block += (
                f"\n--- BEGIN BASELINE FILE: {fname} ---\n"
                f"{baseline_files[fname]}"
                f"\n--- END BASELINE FILE: {fname} ---\n"
            )

    body = (
        f"ROLE: Isolated Tournament Engineer for variant `{variant_id}`.\n"
        "Preserve the ROOT_INTENT_PIN block above verbatim; do not widen or alter scope.\n\n"
        f"ROOT GOAL:\n{goal.strip()}\n\n"
        f"ASSIGNED HYPOTHESIS ({variant_id}):\n{hypothesis.strip()}\n\n"
        f"VERIFICATION COMMAND:\n`{test_cmd}`\n"
        f"{baseline_block}\nEXECUTION INSTRUCTIONS:\n"
        "1. Work strictly inside your assigned `workspace=\"share\"` directory.\n"
        "2. Implement the assigned hypothesis cleanly using Python stdlib only (Python 3.9 compatible).\n"
        "3. Run the verification command using `run_command` and record exact exit code and metrics.\n"
        "4. Generate a unified diff patch (`diff -ruN trial_base trial_work` or `git diff`).\n"
        "5. Compute the exact lowercase SHA-256 hex digest of the patch file bytes.\n"
        "6. Build the Doorbell JSON receipt with keys: "
        f"`task_id`=\"{variant_id}\", `status`, `artifact_path`=\"{rel_patch}\", "
        "`sha256`, `metrics`, `summary` (<= 120 words, no suppression phrases), `hard_blockers`.\n"
        "7. DIRECT SCRATCH PERSISTENCE RULE:\n"
        f"   Write the patch directly to `{patch_abs}` and the Doorbell JSON directly to `{doorbell_abs}`.\n"
        "   When direct write succeeds, set `direct_write_succeeded=true` and leave `patch_content=\"\"` "
        "so large diffs are never re-transcribed through LLM JSON.\n"
        "   If direct write is blocked and the patch is strictly under 16 KB (16,384 bytes), "
        "set `direct_write_succeeded=false`, note the denial in `direct_write_note`, and return "
        "`patch_content`, `patch_sha256`, and `doorbell` as inline fallback.\n"
        "8. Never fabricate receipts: list only files actually read in `inspected_files` and "
        "commands that exited cleanly in `executed_checks`.\n"
    )
    return embed_pin(body, envelope)


def build_judge_prompt(
    envelope: dict[str, str],
    goal: str,
    anon_entries: Sequence[dict[str, str]],
    blind_dir_str: str,
    max_winners: int,
) -> str:
    file_lines = [f"- {blind_dir_str}/{entry['anon_id']}.patch" for entry in anon_entries]
    file_lines.append(f"- {blind_dir_str}/metrics.json")
    body = (
        "ROLE: Independent Blind Verifier / Judge.\n"
        "Preserve the ROOT_INTENT_PIN block above verbatim.\n"
        "You are blinded to variant identities, hypotheses, and author labels.\n"
        "Do NOT read any files outside the listed blind bundle paths.\n\n"
        f"ROOT GOAL:\n{goal.strip()}\n\n"
        "BLIND BUNDLE FILES TO INSPECT (call read_file on EVERY file below):\n"
        + "\n".join(file_lines)
        + "\n\nJUDGING INSTRUCTIONS:\n"
        f"1. Call `read_file` on `{blind_dir_str}/metrics.json` and every anonymized `.patch` file above.\n"
        "2. Rank candidates strictly on test exit codes/metrics, correctness/edge cases, security, and minimality.\n"
        f"3. Populate `top_winners` with at most {max_winners} `anon_id` string(s) and `eliminated` with the rest.\n"
        "4. List only actually read files in `inspected_files` and exit-0 commands in `executed_checks`.\n"
        "5. Keep `summary` under 120 words and free of human-escalation suppression phrases.\n"
    )
    return embed_pin(body, envelope)


def _persist_worker_outcome(
    out: dict[str, Any],
    *,
    patches_dir: Path,
    doorbells_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    spec = out["spec"]
    vid = str(spec["variant_id"])
    conv_id = out.get("conversation_id")
    if not out["ok"]:
        return {
            "variant_id": vid,
            "ok": False,
            "error": str(out.get("error") or ""),
            "conversation_id": conv_id,
            "persistence_mode": "none",
        }, None

    res = dict(out["result"] or {})
    patch_file = patches_dir / f"{vid}.patch"
    doorbell_file = doorbells_dir / f"{vid}.json"
    direct_patch_ok = patch_file.is_file() and patch_file.stat().st_size > 0
    direct_db_ok = doorbell_file.is_file() and doorbell_file.stat().st_size > 0

    if direct_patch_ok and direct_db_ok:
        persistence_mode = "worker_direct"
        patch_text = patch_file.read_text(encoding="utf-8")
        db_obj = json.loads(doorbell_file.read_text(encoding="utf-8"))
    else:
        patch_text = str(res.get("patch_content") or "")
        if patch_text and not patch_text.endswith("\n"):
            patch_text += "\n"
        patch_bytes = patch_text.encode("utf-8")
        if not direct_patch_ok and len(patch_bytes) >= MAX_INLINE_PATCH_BYTES:
            return {
                "variant_id": vid,
                "ok": False,
                "error": (
                    f"Direct write missing and inline patch_content is {len(patch_bytes)} bytes "
                    f"(limit < {MAX_INLINE_PATCH_BYTES} bytes)."
                ),
                "conversation_id": conv_id,
                "persistence_mode": "inline_fallback_oversize_rejected",
                "direct_write_succeeded": bool(res.get("direct_write_succeeded", False)),
                "direct_write_note": str(res.get("direct_write_note") or ""),
            }, None
        persistence_mode = "inline_fallback_persisted"
        if not direct_patch_ok:
            patch_file.write_bytes(patch_bytes)
        computed_sha = hashlib.sha256(patch_file.read_bytes()).hexdigest()
        db_raw = dict(res.get("doorbell") or {})
        db_obj = {
            "task_id": str(db_raw.get("task_id") or vid),
            "status": str(db_raw.get("status") or res.get("status") or "partial"),
            "artifact_path": f"patches/{vid}.patch",
            "sha256": str(db_raw.get("sha256") or res.get("patch_sha256") or computed_sha),
            "metrics": dict(db_raw.get("metrics") or res.get("metrics") or {}),
            "summary": str(db_raw.get("summary") or "Completed variant run."),
            "hard_blockers": list(db_raw.get("hard_blockers") or []),
        }
        if not direct_db_ok:
            doorbell_file.write_text(json.dumps(db_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    disk_sha = hashlib.sha256(patch_file.read_bytes()).hexdigest()
    record: dict[str, Any] = {
        "variant_id": vid,
        "ok": True,
        "conversation_id": conv_id,
        "persistence_mode": persistence_mode,
        "direct_write_succeeded": bool(res.get("direct_write_succeeded", False)),
        "direct_write_note": str(res.get("direct_write_note") or ""),
        "patch_path": str(patch_file),
        "doorbell_path": str(doorbell_file),
        "disk_sha256": disk_sha,
        "receipt_sha256": str(db_obj.get("sha256") or ""),
        "test_exit_code": int(res.get("test_exit_code", -1)),
        "metrics": dict(res.get("metrics") or db_obj.get("metrics") or {}),
        "inspected_files": list(res.get("inspected_files") or []),
        "executed_checks": list(res.get("executed_checks") or []),
        "status": str(db_obj.get("status") or res.get("status") or ""),
    }
    return record, {"record": record, "patch_text": patch_text, "doorbell": db_obj}


async def run_fanout_workflow(
    wf_args: dict[str, Any],
    *,
    agent: Callable[..., Any],
    parallel: Callable[..., Any],
    phase: Callable[[str], Any],
    log: Callable[..., Any],
    with_budget: Callable[..., Any],
    tokens_used: Callable[..., dict[str, Any]] | None = None,
    trajectory: Callable[..., Any] | None = None,
    workspaces: Sequence[str] = (),
    conversation_id: str = "",
    step_index: Any = None,
    artifact_dir: str = "",
    budget_exc_cls: type[BaseException] | None = None,
) -> dict[str, Any]:
    goal = str(wf_args.get("goal") or "").strip()
    variants = list(wf_args.get("variants") or [])
    test_cmd = str(wf_args.get("test_cmd") or "").strip()
    if not goal:
        raise ValueError("args.goal must be non-empty")
    if len(variants) < 3 or len(variants) > 5:
        raise ValueError("args.variants must contain 3 to 5 hypotheses")
    if not test_cmd:
        raise ValueError("args.test_cmd must be non-empty")

    default_budget = max(DEFAULT_MAX_TOKENS, 500_000 * len(variants))
    max_tokens = int(wf_args.get("max_tokens") or default_budget)
    max_seconds = int(wf_args.get("max_seconds") or DEFAULT_MAX_SECONDS)
    root_conv_id = str(wf_args.get("root_conv_id") or conversation_id or "fanout-run")
    baseline_files = dict(wf_args.get("baseline_files") or {})
    top_k = int(wf_args.get("top_k", 2))
    max_winners = 1 if top_k < 1 else (2 if top_k > 2 else top_k)

    repo_root = Path(workspaces[0]) if workspaces else Path.cwd()
    envelope = build_root_intent_envelope(root_conv_id, goal)
    run_dir = resolve_default_run_dir(
        wf_args,
        repo_root=repo_root,
        envelope=envelope,
        artifact_dir=artifact_dir,
        conversation_id=conversation_id,
        step_index=step_index,
    )

    patches_dir = run_dir / "patches"
    doorbells_dir = run_dir / "doorbells"
    prompts_dir = run_dir / "prompts"
    blind_dir = run_dir / "blind_bundle"
    for d in (run_dir, patches_dir, doorbells_dir, prompts_dir, blind_dir):
        d.mkdir(parents=True, exist_ok=True)

    (run_dir / "root_intent_envelope.json").write_text(
        json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    variant_specs: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for idx, raw_var in enumerate(variants):
        if isinstance(raw_var, dict):
            hyp = str(raw_var.get("hypothesis") or raw_var.get("description") or "").strip()
            vid = str(raw_var.get("id") or make_slug(hyp, idx)).strip()
        else:
            hyp = str(raw_var).strip()
            vid = make_slug(hyp, idx)
        vid = re.sub(r"[^a-zA-Z0-9_-]+", "_", vid).strip("_") or f"v{idx + 1}"
        if vid in seen_ids:
            vid = f"{vid}_{idx + 1}"
        seen_ids.add(vid)
        prompt = build_worker_prompt(envelope, goal, {"variant_id": vid, "hypothesis": hyp}, test_cmd, str(run_dir), baseline_files)
        (prompts_dir / f"worker_{vid}.txt").write_text(prompt, encoding="utf-8")
        variant_specs.append({"variant_id": vid, "hypothesis": hyp, "prompt": prompt})

    manifest = {
        "schema_version": "fanout_v2",
        "root_conv_id": root_conv_id,
        "goal": goal,
        "root_intent_envelope": envelope,
        "test_cmd": test_cmd,
        "run_dir": str(run_dir),
        "max_tokens": max_tokens,
        "max_seconds": max_seconds,
        "max_agents": len(variant_specs) + 2,
        "max_winners": max_winners,
        "workspace_mode": "share",
        "model": "inherit",
        "variants": [{"variant_id": s["variant_id"], "hypothesis": s["hypothesis"]} for s in variant_specs],
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def _read_tokens() -> dict[str, Any]:
        return dict(tokens_used() or {}) if tokens_used is not None else {}

    tokens_start = _read_tokens()
    tokens_after_workers = tokens_start
    tokens_after_judge = tokens_start
    worker_outcomes: list[dict[str, Any]] = []
    conversation_ids: dict[str, str | None] = {}
    judge_result: dict[str, Any] | None = None
    judge_conv_id: str | None = None
    judge_error: str | None = None
    anon_entries: list[dict[str, str]] = []

    async def _run_worker(item: dict[str, str]) -> dict[str, Any]:
        w: Any = None
        try:
            w = agent(
                prompt=item["prompt"],
                schema=WORKER_SCHEMA,
                role="Engineer " + item["variant_id"],
                type_name="self",
                workspace="share",
                model="inherit",
            )
            res = await w
            return {"ok": True, "spec": item, "result": res, "conversation_id": getattr(w, "conversation_id", None)}
        except asyncio.CancelledError:
            raise
        except BaseException as exc:
            if _is_budget_exceeded(exc, budget_exc_cls) or not isinstance(exc, Exception):
                raise
            return {
                "ok": False,
                "spec": item,
                "error": str(exc),
                "conversation_id": getattr(w, "conversation_id", None) if w is not None else None,
            }

    async def run_tournament(_scope: Any = None) -> dict[str, str]:
        nonlocal judge_result, judge_conv_id, judge_error, tokens_after_workers, tokens_after_judge
        phase("Fan-out: Parallel Engineer Variants")
        log(
            f"Launching {len(variant_specs)} parallel share-workspace engineers "
            f"(max_tokens={max_tokens}, max_agents={len(variant_specs) + 2}, max_seconds={max_seconds})"
        )
        raw_outcomes = await parallel(variant_specs, _run_worker)
        tokens_after_workers = _read_tokens()

        phase("Persist: Patches and Doorbell Receipts")
        persisted_by_id: dict[str, dict[str, Any]] = {}
        for out in raw_outcomes:
            record, bundle_entry = _persist_worker_outcome(out, patches_dir=patches_dir, doorbells_dir=doorbells_dir)
            worker_outcomes.append(record)
            vid = record["variant_id"]
            conversation_ids[f"worker_{vid}"] = record.get("conversation_id")
            if bundle_entry is not None:
                persisted_by_id[vid] = bundle_entry
                log(f"[{vid}] persisted mode={record['persistence_mode']} exit={record['test_exit_code']} sha={record['disk_sha256'][:12]}")
            else:
                log(f"[{vid}] worker failed ({record['persistence_mode']}): {record.get('error', '')}")

        phase("Blind Bundle: Anonymize Diffs and Metrics")
        anon_map = assign_anon_ids(variant_specs, envelope["root_goal_sha256"])
        banned_terms: list[str] = []
        for s in variant_specs:
            banned_terms.append(s["variant_id"])
            if ":" in s["hypothesis"]:
                banned_terms.append(s["hypothesis"].split(":", 1)[0].strip())

        blind_metrics: dict[str, Any] = {}
        blind_map_out: dict[str, str] = {}
        for item in anon_map:
            aid, vid = item["anon_id"], item["variant_id"]
            if vid not in persisted_by_id:
                continue
            entry = persisted_by_id[vid]
            scrubbed_patch = scrub_text(entry["patch_text"], banned_terms)
            anon_patch_path = blind_dir / f"{aid}.patch"
            anon_patch_path.write_text(scrubbed_patch, encoding="utf-8")
            blind_metrics[aid] = {
                "status": entry["record"]["status"],
                "test_exit_code": entry["record"]["test_exit_code"],
                "metrics": entry["record"]["metrics"],
                "patch_lines": len(scrubbed_patch.splitlines()),
                "patch_sha256": hashlib.sha256(anon_patch_path.read_bytes()).hexdigest(),
            }
            blind_map_out[aid] = vid
            anon_entries.append({"anon_id": aid, "patch_path": str(anon_patch_path)})

        (blind_dir / "metrics.json").write_text(json.dumps(blind_metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (run_dir / "blind_map.json").write_text(json.dumps(blind_map_out, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        phase("Blind Judge: Rank Survivors")
        if anon_entries:
            judge_prompt = build_judge_prompt(envelope, goal, anon_entries, str(blind_dir), max_winners)
            (prompts_dir / "judge.txt").write_text(judge_prompt, encoding="utf-8")
            j: Any = None
            try:
                j = agent(
                    prompt=judge_prompt,
                    schema=JUDGE_SCHEMA,
                    role="Blind Tournament Judge",
                    type_name="self",
                    workspace="inherit",
                    model="inherit",
                )
                judge_result = await j
                judge_conv_id = getattr(j, "conversation_id", None)
                conversation_ids["judge"] = judge_conv_id
                (run_dir / "judge_output.json").write_text(json.dumps(judge_result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                log(
                    f"Judge verdict={judge_result.get('verdict')} "
                    f"winners={json.dumps(judge_result.get('top_winners'))} "
                    f"eliminated={json.dumps(judge_result.get('eliminated'))}"
                )
            except asyncio.CancelledError:
                raise
            except BaseException as exc:
                if _is_budget_exceeded(exc, budget_exc_cls) or not isinstance(exc, Exception):
                    raise
                judge_conv_id = getattr(j, "conversation_id", None) if j is not None else None
                conversation_ids["judge"] = judge_conv_id
                judge_error = str(exc)
                log(f"Judge failed: {judge_error}")
        else:
            judge_error = "no_surviving_worker_artifacts"
            log("Skipping judge: no worker artifacts persisted.")

        tokens_after_judge = _read_tokens()
        return blind_map_out

    blind_map_out = await with_budget(
        run_tournament,
        max_tokens=max_tokens,
        max_agents=len(variant_specs) + 2,
        max_seconds=max_seconds,
    )

    serialized_traj: list[dict[str, Any]] = []
    if trajectory is not None:
        traj = await trajectory()
        if isinstance(traj, list):
            for step in traj:
                serialized_traj.append(
                    {
                        "index": getattr(step, "index", None),
                        "type": getattr(step, "type", None),
                        "status": getattr(step, "status", None),
                        "tool": getattr(step, "tool", None),
                    }
                )
    (run_dir / "trajectory_raw.json").write_text(json.dumps(serialized_traj, indent=2, default=str) + "\n", encoding="utf-8")

    summary: dict[str, Any] = {
        "schema_version": "fanout_run_summary_v2",
        "run_dir": str(run_dir),
        "root_intent_envelope": envelope,
        "workers": worker_outcomes,
        "blind_map": blind_map_out if anon_entries else {},
        "judge": judge_result,
        "judge_conversation_id": judge_conv_id,
        "judge_error": judge_error,
        "conversation_ids": conversation_ids,
        "tokens": {
            "start": tokens_start,
            "after_workers": tokens_after_workers,
            "after_judge": tokens_after_judge,
            "workers_delta": token_delta(tokens_after_workers, tokens_start),
            "judge_delta": token_delta(tokens_after_judge, tokens_after_workers),
            "total_delta": token_delta(tokens_after_judge, tokens_start),
        },
        "trajectory_count": len(serialized_traj),
    }
    (run_dir / "run_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


async def run_from_workflow_globals(wf_globals: dict[str, Any]) -> str:
    """Entrypoint invoked by Antigravity `run_workflow` inline shim."""
    summary = await run_fanout_workflow(
        dict(wf_globals.get("args") or {}),
        agent=wf_globals["agent"],
        parallel=wf_globals["parallel"],
        phase=wf_globals["phase"],
        log=wf_globals["log"],
        with_budget=wf_globals["with_budget"],
        tokens_used=wf_globals.get("tokens_used"),
        trajectory=wf_globals.get("trajectory"),
        workspaces=tuple(wf_globals.get("WORKSPACES") or ()),
        conversation_id=str(wf_globals.get("CONVERSATION_ID") or ""),
        step_index=wf_globals.get("STEP_INDEX"),
        artifact_dir=str(wf_globals.get("ARTIFACT_DIR") or ""),
        budget_exc_cls=wf_globals.get("BudgetExceeded"),
    )
    return json.dumps(summary, indent=2)
