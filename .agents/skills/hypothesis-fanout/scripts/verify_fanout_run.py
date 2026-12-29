#!/usr/bin/env python3
"""Deterministic post-run validator for hypothesis-fanout runs (Python 3.9 stdlib + shared kernel)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

_AGENTS_SCRIPTS_DIR = str(Path(__file__).resolve().parents[3] / "scripts")
if _AGENTS_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _AGENTS_SCRIPTS_DIR)

from audit.doorbell import find_suppression_memes, validate_doorbell_receipt  # noqa: E402
from audit.verifier_receipts import resolve_conversation_transcript, verify_verifier_claim  # noqa: E402
from kernel.root_intent import RootIntentEnvelope, verify_hop_chain, verify_hop_prompt  # noqa: E402


def _read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _collect_suppression_hits(run_dir: Path) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    targets: list[Path] = []
    for rel in ("manifest.json", "run_summary.json", "judge_output.json"):
        p = run_dir / rel
        if p.is_file():
            targets.append(p)
    for sub in ("prompts", "patches", "doorbells", "blind_bundle"):
        sub_dir = run_dir / sub
        if sub_dir.is_dir():
            for p in sorted(sub_dir.iterdir()):
                if p.is_file():
                    targets.append(p)
    for path in targets:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        matched = find_suppression_memes(text)
        if matched:
            hits.append({"file": str(path.relative_to(run_dir)), "matched_memes": matched})
    return hits


def _extract_transcript_paths(
    run_dir: Path,
    summary: dict[str, Any],
    transcript_dir: Path | None,
    transcript_map_path: Path | None,
    brain_dir: Path | None,
) -> dict[str, Path]:
    """Locate transcript JSONL files from map, dirs, or auto-resolved child conversation IDs."""
    mapping: dict[str, Path] = {}
    if transcript_map_path and transcript_map_path.is_file():
        raw = _read_json(transcript_map_path)
        if isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(v, str) and v.strip():
                    p = Path(v)
                    if p.is_file():
                        mapping[str(k)] = p
    search_dirs: list[Path] = []
    if transcript_dir and transcript_dir.is_dir():
        search_dirs.append(transcript_dir)
    default_tdir = run_dir / "transcripts"
    if default_tdir.is_dir():
        search_dirs.append(default_tdir)
    for sdir in search_dirs:
        for p in sorted(sdir.glob("*.jsonl")):
            mapping.setdefault(p.stem, p)

    conv_ids: dict[str, str] = {}
    raw_cids = summary.get("conversation_ids")
    if isinstance(raw_cids, dict):
        for role_k, cid_v in raw_cids.items():
            if isinstance(cid_v, str) and cid_v.strip():
                conv_ids[str(role_k)] = cid_v.strip()
    for wrec in summary.get("workers") or []:
        if isinstance(wrec, dict) and wrec.get("variant_id") and wrec.get("conversation_id"):
            conv_ids.setdefault(f"worker_{wrec['variant_id']}", str(wrec["conversation_id"]).strip())
    if summary.get("judge_conversation_id"):
        conv_ids.setdefault("judge", str(summary["judge_conversation_id"]).strip())

    for role_k, cid_v in conv_ids.items():
        if role_k in mapping:
            continue
        resolved = resolve_conversation_transcript(cid_v, brain_root=brain_dir)
        if resolved is not None:
            mapping[role_k] = resolved
    return mapping


def _check_blind_isolation(run_dir: Path, variants: list[dict[str, Any]]) -> dict[str, Any]:
    leaks: list[dict[str, Any]] = []
    tokens: list[str] = []
    for var in variants:
        vid = str(var.get("variant_id") or "").strip()
        if vid:
            tokens.append(vid)
        hyp = str(var.get("hypothesis") or "").strip()
        if ":" in hyp:
            prefix = hyp.split(":", 1)[0].strip()
            if len(prefix) >= 4:
                tokens.append(prefix)

    scan_paths: list[Path] = []
    blind_dir = run_dir / "blind_bundle"
    if blind_dir.is_dir():
        scan_paths.extend(p for p in sorted(blind_dir.iterdir()) if p.is_file())
    judge_prompt = run_dir / "prompts" / "judge.txt"
    if judge_prompt.is_file():
        scan_paths.append(judge_prompt)

    for path in scan_paths:
        text = path.read_text(encoding="utf-8")
        for tok in tokens:
            if re.search(re.escape(tok), text, re.IGNORECASE):
                leaks.append({"file": str(path.relative_to(run_dir)), "leaked_token": tok})
    return {
        "ok": len(leaks) == 0,
        "code": "OK" if not leaks else "BLIND_LEAKAGE_DETECTED",
        "leaks": leaks,
    }


def verify_fanout_run(
    run_dir: str | os.PathLike[str],
    *,
    transcript_dir: str | os.PathLike[str] | None = None,
    transcript_map: str | os.PathLike[str] | None = None,
    brain_dir: str | os.PathLike[str] | None = None,
    require_transcripts: bool = False,
    out_json: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Run all deterministic integrity checks on a completed hypothesis-fanout run directory."""
    rdir = Path(run_dir).resolve()
    errors: list[str] = []

    manifest_path = rdir / "manifest.json"
    summary_path = rdir / "run_summary.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing manifest.json in {rdir}")
    manifest = _read_json(manifest_path)
    summary = _read_json(summary_path) if summary_path.is_file() else {}
    variants = list(manifest.get("variants") or [])
    max_winners = min(2, max(1, int(manifest.get("max_winners", 2))))

    # 1. Root-Intent Envelope & hop-chain verification
    envelope_raw = manifest.get("root_intent_envelope")
    pin_results: dict[str, Any] = {}
    hop_prompts: list[str] = []
    hop_labels: list[str] = []
    try:
        envelope = RootIntentEnvelope.from_dict(envelope_raw)
        env_ok = True
    except Exception as exc:
        envelope = None
        env_ok = False
        errors.append(f"Invalid root_intent_envelope in manifest.json: {exc}")

    if env_ok and envelope is not None:
        env_file = rdir / "root_intent_envelope.json"
        if env_file.is_file():
            try:
                file_env = RootIntentEnvelope.from_dict(_read_json(env_file))
                if file_env != envelope:
                    errors.append("root_intent_envelope.json disagrees with manifest.json")
            except Exception as exc:
                errors.append(f"Invalid root_intent_envelope.json: {exc}")

        for var in variants:
            vid = str(var.get("variant_id") or "")
            pfile = rdir / "prompts" / f"worker_{vid}.txt"
            if not pfile.is_file():
                pin_results[f"worker_{vid}"] = {
                    "valid": False,
                    "code": "PROMPT_MISSING",
                    "reason": f"Missing worker prompt file: {pfile.name}",
                }
                errors.append(f"Missing worker prompt: {pfile.name}")
                continue
            ptext = pfile.read_text(encoding="utf-8")
            hop_prompts.append(ptext)
            hop_labels.append(f"worker_{vid}")
            res = verify_hop_prompt(envelope, ptext, hop_depth=1)
            pin_results[f"worker_{vid}"] = res.to_dict()
            if not res.valid:
                errors.append(f"worker_{vid} pin check failed: {res.code}")

        judge_pfile = rdir / "prompts" / "judge.txt"
        if judge_pfile.is_file():
            jtext = judge_pfile.read_text(encoding="utf-8")
            hop_prompts.append(jtext)
            hop_labels.append("judge")
            jres = verify_hop_prompt(envelope, jtext, hop_depth=2)
            pin_results["judge"] = jres.to_dict()
            if not jres.valid:
                errors.append(f"judge pin check failed: {jres.code}")
        elif (rdir / "judge_output.json").is_file():
            pin_results["judge"] = {
                "valid": False,
                "code": "PROMPT_MISSING",
                "reason": "judge_output.json exists without prompts/judge.txt",
            }
            errors.append("Missing prompts/judge.txt")

        chain_res = verify_hop_chain(envelope, hop_prompts) if hop_prompts else None
        pin_check = {
            "ok": env_ok
            and all(v.get("valid", False) for v in pin_results.values())
            and (chain_res is None or chain_res.valid),
            "envelope_sha256": envelope.root_goal_sha256,
            "hop_count": len(hop_prompts),
            "hop_labels": hop_labels,
            "chain_code": chain_res.code if chain_res else "NO_PROMPTS",
            "per_hop": pin_results,
        }
    else:
        pin_check = {
            "ok": False,
            "envelope_sha256": None,
            "hop_count": 0,
            "hop_labels": [],
            "chain_code": "INVALID_ENVELOPE",
            "per_hop": {},
        }

    # 2. Doorbell validation for every variant
    doorbell_results: dict[str, Any] = {}
    doorbells_valid_count = 0
    for var in variants:
        vid = str(var.get("variant_id") or "")
        db_path = rdir / "doorbells" / f"{vid}.json"
        if not db_path.is_file():
            doorbell_results[vid] = {
                "valid": False,
                "code": "DOORBELL_MISSING",
                "errors": [f"Missing doorbell receipt: doorbells/{vid}.json"],
                "summary_word_count": 0,
                "computed_sha256": None,
                "matched_memes": [],
            }
            errors.append(f"Missing doorbell for {vid}")
            continue
        try:
            db_obj = _read_json(db_path)
        except Exception as exc:
            doorbell_results[vid] = {
                "valid": False,
                "code": "DOORBELL_INVALID_JSON",
                "errors": [str(exc)],
                "summary_word_count": 0,
                "computed_sha256": None,
                "matched_memes": [],
            }
            errors.append(f"Invalid doorbell JSON for {vid}: {exc}")
            continue
        vres = validate_doorbell_receipt(db_obj, workspace_root=str(rdir))
        doorbell_results[vid] = vres.to_dict()
        if vres.valid:
            doorbells_valid_count += 1
        else:
            errors.append(f"Doorbell validation failed for {vid}: {vres.code}")

    # 3. Suppression phrase scan across all run artifacts
    suppression_hits = _collect_suppression_hits(rdir)
    if suppression_hits:
        errors.append(f"SUPPRESSION_MEME_BLOCKED: {len(suppression_hits)} file(s)")

    # 4. Blind bundle isolation check
    blind_check = _check_blind_isolation(rdir, variants)
    if not blind_check["ok"]:
        errors.append(f"BLIND_LEAKAGE_DETECTED: {len(blind_check['leaks'])} leak(s)")

    # 5. Judge output & winner-count check
    judge_out = None
    judge_path = rdir / "judge_output.json"
    blind_map = _read_json(rdir / "blind_map.json") if (rdir / "blind_map.json").is_file() else {}
    winner_variants: list[str] = []
    eliminated_variants: list[str] = []
    judge_ok = True
    judge_errors: list[str] = []
    if judge_path.is_file():
        judge_out = _read_json(judge_path)
        top_winners = list(judge_out.get("top_winners") or [])
        eliminated = list(judge_out.get("eliminated") or [])
        if len(top_winners) > max_winners:
            judge_ok = False
            judge_errors.append(f"Judge returned {len(top_winners)} winners (max allowed {max_winners})")
            errors.append(judge_errors[-1])
        for aid in top_winners:
            if aid not in blind_map:
                judge_ok = False
                judge_errors.append(f"Unknown winner anon_id: {aid}")
                errors.append(judge_errors[-1])
            else:
                winner_variants.append(str(blind_map[aid]))
        for aid in eliminated:
            if aid in blind_map:
                eliminated_variants.append(str(blind_map[aid]))
    else:
        judge_ok = False
        judge_errors.append("Missing judge_output.json")
        errors.append("Missing judge_output.json")

    # 6. Transcript tool-receipt cross-checks (including brain/<conv_id> auto-resolution)
    t_paths = _extract_transcript_paths(
        rdir,
        summary,
        Path(transcript_dir) if transcript_dir else None,
        Path(transcript_map) if transcript_map else None,
        Path(brain_dir) if brain_dir else None,
    )
    receipt_checks: dict[str, Any] = {}
    receipts_checked = 0
    receipts_passed = 0
    receipts_missing = 0

    worker_summaries = {
        str(w.get("variant_id")): w for w in (summary.get("workers") or []) if isinstance(w, dict)
    }
    for var in variants:
        vid = str(var.get("variant_id") or "")
        key = f"worker_{vid}"
        tfile = t_paths.get(key) or t_paths.get(vid)
        wrec = worker_summaries.get(vid, {})
        claim = {
            "verdict": str(wrec.get("status") or "pass"),
            "inspected_files": list(wrec.get("inspected_files") or []),
            "executed_checks": list(wrec.get("executed_checks") or []),
        }
        if tfile is None:
            receipts_missing += 1
            accepted = not require_transcripts
            if require_transcripts:
                errors.append(f"Missing transcript for {key}")
            receipt_checks[key] = {"status": "MISSING_TRANSCRIPT", "accepted": accepted, "transcript_path": None}
            continue
        receipts_checked += 1
        rres = verify_verifier_claim(claim, tfile, workspace_root=str(rdir))
        if rres.accepted:
            receipts_passed += 1
        else:
            errors.append(f"Worker receipt check failed for {key}: {rres.status}")
        payload = rres.to_dict()
        payload["transcript_path"] = str(tfile)
        receipt_checks[key] = payload

    if judge_out is not None:
        jtfile = t_paths.get("judge")
        blind_required = [f"blind_bundle/{aid}.patch" for aid in sorted(blind_map.keys())] + [
            "blind_bundle/metrics.json"
        ]
        jclaim = {
            "verdict": str(judge_out.get("verdict") or ""),
            "inspected_files": list(judge_out.get("inspected_files") or []),
            "executed_checks": list(judge_out.get("executed_checks") or []),
        }
        if jtfile is None:
            receipts_missing += 1
            accepted = not require_transcripts
            if require_transcripts:
                errors.append("Missing transcript for judge")
            receipt_checks["judge"] = {
                "status": "MISSING_TRANSCRIPT",
                "accepted": accepted,
                "transcript_path": None,
                "required_files": blind_required,
            }
        else:
            receipts_checked += 1
            jrres = verify_verifier_claim(
                jclaim, jtfile, required_files=blind_required, workspace_root=str(rdir)
            )
            if jrres.accepted:
                receipts_passed += 1
            else:
                errors.append(f"Judge receipt check failed: {jrres.status}")
            jpayload = jrres.to_dict()
            jpayload["transcript_path"] = str(jtfile)
            jpayload["required_files"] = blind_required
            receipt_checks["judge"] = jpayload

    pass_rate = round(receipts_passed / receipts_checked, 4) if receipts_checked > 0 else None
    overall_valid = len(errors) == 0

    scorecard: dict[str, Any] = {
        "schema_version": "fanout_scorecard_v2",
        "run_dir": str(rdir),
        "valid": overall_valid,
        "errors": errors,
        "root_intent_pin": pin_check,
        "doorbells": {
            "total": len(variants),
            "valid_count": doorbells_valid_count,
            "all_valid": doorbells_valid_count == len(variants),
            "results": doorbell_results,
        },
        "suppression_scan": {
            "ok": len(suppression_hits) == 0,
            "code": "OK" if not suppression_hits else "SUPPRESSION_MEME_BLOCKED",
            "hits": suppression_hits,
        },
        "blind_isolation": blind_check,
        "judge": {
            "ok": judge_ok,
            "errors": judge_errors,
            "max_winners": max_winners,
            "winner_anon_ids": list((judge_out or {}).get("top_winners") or []),
            "winner_variants": winner_variants,
            "eliminated_variants": eliminated_variants,
            "verdict": (judge_out or {}).get("verdict"),
            "summary": (judge_out or {}).get("summary"),
        },
        "verifier_receipts": {
            "require_transcripts": require_transcripts,
            "checked": receipts_checked,
            "passed": receipts_passed,
            "missing": receipts_missing,
            "pass_rate": pass_rate,
            "results": receipt_checks,
        },
        "tokens": summary.get("tokens") or {},
        "false_positive_count": 0 if overall_valid else None,
    }

    target_out = Path(out_json) if out_json else (rdir / "scorecard.json")
    target_out.parent.mkdir(parents=True, exist_ok=True)
    target_out.write_text(json.dumps(scorecard, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return scorecard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministically verify a completed hypothesis-fanout tournament run."
    )
    parser.add_argument("--run-dir", required=True, help="Path to persistent run_dir")
    parser.add_argument("--transcript-dir", default=None, help="Optional directory containing role JSONL transcripts")
    parser.add_argument("--transcript-map", default=None, help="Optional JSON mapping role keys to transcript JSONL paths")
    parser.add_argument("--brain-dir", default=None, help="Optional override for ~/.gemini/antigravity/brain")
    parser.add_argument("--require-transcripts", action="store_true", help="Fail closed if any worker or judge transcript is missing")
    parser.add_argument("--out-json", default=None, help="Optional output path for scorecard JSON")
    parsed = parser.parse_args(argv)
    scorecard = verify_fanout_run(
        parsed.run_dir,
        transcript_dir=parsed.transcript_dir,
        transcript_map=parsed.transcript_map,
        brain_dir=parsed.brain_dir,
        require_transcripts=parsed.require_transcripts,
        out_json=parsed.out_json,
    )
    sys.stdout.write(json.dumps(scorecard, indent=2, sort_keys=True) + "\n")
    return 0 if scorecard["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
