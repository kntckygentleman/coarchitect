"""Portable PreInvocation JIT context hydration, Vault nudges, and FTS5 BM25 recall (cross-platform)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any

from .constants import _path_is_within, exclusive_file_lock, now_local
from .schemas import PreInvocationDecision
from .security_and_locks import lint_security_payload
from .session_and_stop import _normalize_stop_user_text, _read_stop_transcript_steps

JIT_STATE_FILENAME = ".jit_hydration_state.json"
JIT_LOCAL_PREFIX = "JIT LOCAL STATE HYDRATION"
JIT_FTS_PREFIX = "JIT ARCHITECTURAL MEMORY (FTS5 BM25 recall; read-only prior ADR/doctrine context):"
MAX_TRACKED_CONVERSATIONS = 32
DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "policy" / "jit_rules.json"

_AMBIGUOUS_ARCH_TRIGGERS = frozenset({
    "hook", "hooks", "sidecar", "sidecars", "subagent", "subagents",
    "swarm", "kernel", "harness", "camel", "taint",
})
_STRUCTURAL_CODE_MARKER_RE = re.compile(
    r"(?:[A-Za-z0-9]+_[A-Za-z0-9_]+"
    r"|\b[A-Za-z0-9_-]+\.(?:py|md|json|jsonl|pth|sqlite|toml)\b"
    r"|(?:^|\s)--[a-z0-9][a-z0-9-]+"
    r"|\b[A-Za-z_]+\s*=\s*['\"A-Za-z0-9_]"
    r"|\b(?:PreToolUse|PostToolUse|PreInvocation|SessionStart|PostInvocation|CaMeL)\b"
    r"|\b(?:tier-[123]|parent-slot|slot-[0-3])\b"
    r"|[a-z]+/[a-z_]+)"
)
_EXPLICIT_ADR_RE = re.compile(r"\badr[-_ ]?0*(\d{1,4})\b", re.IGNORECASE)
_FTS_STOPWORDS = frozenset({
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "had", "her", "was", "one", "our",
    "out", "day", "get", "has", "him", "his", "how", "new", "now", "old", "see", "two", "way", "who",
    "did", "its", "let", "put", "say", "she", "too", "use", "run",
    "that", "this", "with", "from", "have", "were", "what", "when", "where", "which", "will",
    "would", "could", "should", "about", "into", "your", "ours", "their", "there", "these",
    "those", "then", "than", "also", "just", "like", "more", "some", "only", "very", "here",
    "does", "done", "make", "made", "need", "needs", "check", "show", "give", "tell", "list",
    "please", "help", "work", "file", "files", "code", "update", "using", "across", "before",
    "after", "under", "over", "each", "both", "same", "they", "them",
})
_GENERIC_PREAMBLE_STOPWORDS = _FTS_STOPWORDS | frozenset({
    "goal", "task", "tasks", "mode", "model", "session", "today", "recent", "full",
    "fleet", "pass", "plus", "post", "band", "high", "low", "medium", "read", "write",
    "runs", "running", "build", "review", "audit", "verify", "confirm", "draft",
    "send", "reply", "notes", "note", "state", "status", "report", "digest", "latest",
    "morning", "afternoon", "evening", "tonight", "tomorrow", "yesterday", "week",
})


def _load_jit_policy(policy_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _is_nonzero_invocation(payload: dict[str, Any]) -> bool:
    """Return False only when invocationNum is absent, None, False, empty, 0, or '0'."""
    if not isinstance(payload, dict):
        return False
    raw = payload.get("invocationNum")
    if raw is None or raw is False or raw == "" or raw == 0 or raw == "0":
        return False
    if raw is True:
        return True
    try:
        return int(raw) != 0
    except (TypeError, ValueError):
        return True


def _build_pre_invocation_result(messages: list[str]) -> PreInvocationDecision:
    """Build strict protojson PreInvocationHookResult with zero unknown top-level keys."""
    cleaned = [m for m in messages if isinstance(m, str) and m.strip()]
    if not cleaned:
        return {}
    return {
        "injectSteps": [{"systemMessage": {"systemMessage": m}} for m in cleaned],
        "terminationBehavior": "",
    }


def _jit_state_path(payload: dict[str, Any]) -> str | None:
    artifact_dir = str((payload or {}).get("artifactDirectoryPath") or "").strip()
    return os.path.join(artifact_dir, "scratch", JIT_STATE_FILENAME) if artifact_dir else None


def _load_jit_state_unlocked(fh: Any) -> dict[str, Any]:
    fh.seek(0)
    raw = fh.read().strip()
    if not raw:
        return {"conversations": {}}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {"conversations": {}}
    return data if isinstance(data, dict) and isinstance(data.get("conversations"), dict) else {"conversations": {}}


def _prune_conversations(convs: dict[str, Any]) -> dict[str, Any]:
    if len(convs) <= MAX_TRACKED_CONVERSATIONS:
        return convs
    ordered = sorted(
        convs.items(),
        key=lambda kv: str(kv[1].get("updated_at") or "") if isinstance(kv[1], dict) else "",
        reverse=True,
    )
    return dict(ordered[:MAX_TRACKED_CONVERSATIONS])


def _read_conv_jit_state(state_path: str | None, conv_id: str) -> dict[str, Any]:
    if not state_path or not os.path.isfile(state_path):
        return {"files": {}, "vault_nudges": {}, "fts_docs": {}}
    try:
        with open(state_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        conv = (data.get("conversations") or {}).get(conv_id) if isinstance(data, dict) else None
        if isinstance(conv, dict):
            return {
                "files": dict(conv.get("files") or {}),
                "vault_nudges": dict(conv.get("vault_nudges") or {}),
                "fts_docs": dict(conv.get("fts_docs") or {}),
            }
    except Exception:
        pass
    return {"files": {}, "vault_nudges": {}, "fts_docs": {}}


def _record_conv_jit_state(
    state_path: str | None,
    conv_id: str,
    *,
    file_updates: dict[str, int],
    vault_updates: list[str],
    fts_updates: list[str],
) -> None:
    if not state_path or (not file_updates and not vault_updates and not fts_updates):
        return
    try:
        os.makedirs(os.path.dirname(state_path), exist_ok=True)
        now_iso = now_local().isoformat(timespec="seconds")
        with open(state_path, "a+", encoding="utf-8") as fh:
            with exclusive_file_lock(fh):
                data = _load_jit_state_unlocked(fh)
                convs = data["conversations"]
                conv = convs.get(conv_id)
                if not isinstance(conv, dict):
                    conv = {"updated_at": now_iso, "files": {}, "vault_nudges": {}, "fts_docs": {}}
                    convs[conv_id] = conv
                files_map = conv.setdefault("files", {}) if isinstance(conv.get("files"), dict) else {}
                conv["files"] = files_map
                for rel_p, mtime_ns in file_updates.items():
                    files_map[rel_p] = {"mtime_ns": mtime_ns, "injected_at": now_iso}
                nudges_map = conv.setdefault("vault_nudges", {}) if isinstance(conv.get("vault_nudges"), dict) else {}
                conv["vault_nudges"] = nudges_map
                for sid in vault_updates:
                    nudges_map[sid.lower()] = {"nudged_at": now_iso}
                fts_map = conv.setdefault("fts_docs", {}) if isinstance(conv.get("fts_docs"), dict) else {}
                conv["fts_docs"] = fts_map
                for doc_id in fts_updates:
                    fts_map[str(doc_id)] = {"injected_at": now_iso}
                conv["updated_at"] = now_iso
                data["conversations"] = _prune_conversations(convs)
                fh.seek(0)
                fh.truncate()
                fh.write(json.dumps(data, indent=2) + "\n")
                fh.flush()
    except OSError:
        pass


def _maybe_parse_json(val: Any) -> Any:
    if isinstance(val, str):
        stripped = val.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                return val
    return val


def _extract_source_read_args_text(tc: dict[str, Any]) -> str | None:
    name = str(tc.get("name") or "")
    raw_args = _maybe_parse_json(tc.get("args"))
    if not isinstance(raw_args, dict):
        return None
    if name.endswith("get_source_content"):
        return json.dumps(raw_args, ensure_ascii=False).lower()
    if name == "call_mcp_tool":
        t_name = str(_maybe_parse_json(raw_args.get("ToolName")) or "").strip().strip('"')
        inner_args = _maybe_parse_json(raw_args.get("Arguments"))
        if t_name == "get_source_content":
            return json.dumps(inner_args if inner_args is not None else raw_args, ensure_ascii=False).lower()
        if t_name == "bulk" and isinstance(inner_args, dict):
            sub_tool = str(_maybe_parse_json(inner_args.get("tool")) or "").strip().strip('"')
            if sub_tool == "get_source_content":
                calls = _maybe_parse_json(inner_args.get("calls"))
                return json.dumps(calls if calls is not None else inner_args, ensure_ascii=False).lower()
    return None


def _transcript_has_source_read(transcript_path: str, source_ids: tuple[str, ...]) -> set[str]:
    targets = {str(s).lower() for s in source_ids if s}
    if not transcript_path or not targets:
        return set()
    found: set[str] = set()
    for step in _read_stop_transcript_steps(transcript_path):
        tcs = step.get("tool_calls")
        if not isinstance(tcs, list):
            continue
        for tc in tcs:
            blob = _extract_source_read_args_text(tc) if isinstance(tc, dict) else None
            if not blob:
                continue
            for tid in targets:
                if tid in blob:
                    found.add(tid)
            if len(found) == len(targets):
                return found
    return found


def _query_layer3_fts_memory(
    user_text: str,
    *,
    workspace_root: str,
    prev_fts_docs: dict[str, Any],
    max_chars: int = 700,
    bm25_threshold: float = -3.5,
    max_results: int = 2,
    trigger_pattern: str = "",
) -> tuple[str | None, list[str]]:
    db_path = os.path.join(workspace_root, "state", "memory_index.sqlite")
    if not os.path.isfile(db_path):
        return None, []

    trigger_hits = [m.group(0).lower() for m in re.finditer(trigger_pattern, user_text, re.IGNORECASE)] if trigger_pattern else []
    explicit_adr_ids: list[str] = []
    for m_adr in _EXPLICIT_ADR_RE.finditer(user_text):
        norm_id = f"ADR-{int(m_adr.group(1)):04d}"
        if norm_id not in explicit_adr_ids:
            explicit_adr_ids.append(norm_id)

    distinct_triggers = {re.sub(r"\s+", " ", h.strip()) for h in trigger_hits}
    only_ambiguous = bool(distinct_triggers) and distinct_triggers.issubset(_AMBIGUOUS_ARCH_TRIGGERS) and not explicit_adr_ids
    if only_ambiguous and not _STRUCTURAL_CODE_MARKER_RE.search(user_text) and len(distinct_triggers) < 2:
        return None, []

    anchor_tokens: list[str] = []
    seen: set[str] = set()
    for hit in trigger_hits:
        for sub_tok in re.findall(r"[a-z0-9_]{3,}", hit):
            if sub_tok not in _GENERIC_PREAMBLE_STOPWORDS and sub_tok not in seen:
                seen.add(sub_tok)
                anchor_tokens.append(sub_tok)

    body_tokens: list[str] = []
    for raw_tok in re.findall(r"[a-z0-9_]{3,}", user_text.lower()):
        if raw_tok in _GENERIC_PREAMBLE_STOPWORDS or raw_tok in seen:
            continue
        seen.add(raw_tok)
        body_tokens.append(raw_tok)
    body_tokens.sort(
        key=lambda tok: (1 if "_" in tok else 0, 1 if any(ch.isdigit() for ch in tok) else 0, min(len(tok), 14)),
        reverse=True,
    )
    selected_tokens = (anchor_tokens + body_tokens)[:12]
    if not explicit_adr_ids and not selected_tokens:
        return None, []

    eff_threshold = min(bm25_threshold, -5.5) if (only_ambiguous and bm25_threshold <= -3.5) else bm25_threshold
    uri_path = Path(db_path).resolve().as_uri() + "?mode=ro"
    rows: list[tuple[Any, ...]] = []
    seen_docs: set[str] = set()
    try:
        conn = sqlite3.connect(uri_path, uri=True, timeout=0.05)
        try:
            if explicit_adr_ids:
                id_placeholders = ",".join("?" for _ in explicit_adr_ids)
                for r in conn.execute(
                    f"SELECT doc_id, doc_type, title, substr(content, 1, 260), -25.0 AS score "
                    f"FROM memory_fts WHERE doc_type = 'adr' AND doc_id IN ({id_placeholders})",
                    tuple(explicit_adr_ids),
                ).fetchall():
                    did = str(r[0])
                    if did not in seen_docs:
                        seen_docs.add(did)
                        rows.append(r)
            if selected_tokens:
                fts_expr = " OR ".join(f'"{t}"' for t in selected_tokens)
                for r in conn.execute(
                    "SELECT doc_id, doc_type, title, substr(content, 1, 260), "
                    "bm25(memory_fts, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 4.0, 1.0) AS score "
                    "FROM memory_fts "
                    "WHERE memory_fts MATCH ? AND doc_type IN ('adr', 'doctrine_md', 'state_md') "
                    "ORDER BY score ASC LIMIT ?",
                    (fts_expr, max(8, max_results + 2)),
                ).fetchall():
                    did = str(r[0])
                    if did not in seen_docs:
                        seen_docs.add(did)
                        rows.append(r)
        finally:
            conn.close()
    except Exception:
        return None, []

    lines: list[str] = []
    injected_ids: list[str] = []
    total_len = len(JIT_FTS_PREFIX)
    for row in rows:
        doc_id, doc_type, title, snippet, score = (
            str(row[0]),
            str(row[1]),
            str(row[2]),
            str(row[3] or ""),
            float(row[4]),
        )
        clean_snip = " ".join(snippet.split())
        dedupe_key = f"{doc_id}:{hashlib.sha256((title + clean_snip).encode('utf-8')).hexdigest()[:8]}"
        if score > eff_threshold or doc_id in prev_fts_docs or dedupe_key in prev_fts_docs:
            continue
        if lint_security_payload(doc_id, f"{title}\n{clean_snip}", check_stored_injection=True):
            continue
        entry = f"\n- [{doc_type}] {title}: {clean_snip}"
        if total_len + len(entry) > max_chars:
            remaining = max_chars - total_len - 3
            if remaining < 40:
                break
            entry = entry[:remaining] + "..."
        lines.append(entry)
        injected_ids.append(dedupe_key)
        total_len += len(entry)
        if len(injected_ids) >= max_results:
            break
    if not lines:
        return None, []
    return JIT_FTS_PREFIX + "".join(lines), injected_ids


def evaluate_pre_invocation_jit(
    payload: dict[str, Any],
    *,
    workspace_root: str,
    policy_path: str | Path | None = None,
    enable_layer1: bool = True,
    enable_layer2: bool = True,
    enable_layer3: bool = True,
) -> PreInvocationDecision:
    """Run Layer 1 local hydration, Layer 2 Vault nudges, and Layer 3 FTS5 recall on invocationNum == 0."""
    if not isinstance(payload, dict) or _is_nonzero_invocation(payload):
        return {}
    user_text = _normalize_stop_user_text(str(payload.get("lastUserInput") or ""))
    if not user_text:
        return {}

    policy = _load_jit_policy(policy_path)
    l1_rules = policy.get("local_hydration_rules") if enable_layer1 else []
    l1_matches: list[str] = []
    if isinstance(l1_rules, list):
        for item in l1_rules:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                rel_p, pat = str(item[0]), str(item[1])
                if rel_p and pat and re.search(pat, user_text, re.IGNORECASE):
                    l1_matches.append(rel_p)

    l2_raw = policy.get("vault_nudge_rules") if enable_layer2 else {}
    l2_matches: list[tuple[str, str, str]] = []
    if isinstance(l2_raw, dict):
        nb_id = str(l2_raw.get("notebook_id") or "").strip()
        sources = l2_raw.get("sources") or []
        if nb_id and isinstance(sources, list):
            for entry in sources:
                if isinstance(entry, (list, tuple)) and len(entry) == 3:
                    sid, lbl, pat = str(entry[0]), str(entry[1]), str(entry[2])
                    if sid and pat and re.search(pat, user_text, re.IGNORECASE):
                        l2_matches.append((nb_id, sid, lbl))

    raw_fts = policy.get("fts_recall")
    fts_cfg: dict[str, Any] = raw_fts if isinstance(raw_fts, dict) else {}
    fts_trigger = str(fts_cfg.get("trigger_pattern") or "")
    l3_triggered = bool(
        enable_layer3
        and fts_cfg.get("enabled", True)
        and fts_trigger
        and re.search(fts_trigger, user_text, re.IGNORECASE)
    )
    if not l1_matches and not l2_matches and not l3_triggered:
        return {}

    conv_id = str(payload.get("conversationId") or "default").strip() or "default"
    state_path = _jit_state_path(payload)
    conv_state = _read_conv_jit_state(state_path, conv_id)
    prev_files, prev_nudges, prev_fts = conv_state["files"], conv_state["vault_nudges"], conv_state["fts_docs"]

    messages: list[str] = []
    file_updates: dict[str, int] = {}
    vault_updates: list[str] = []
    fts_updates: list[str] = []

    if l1_matches:
        ws_real = os.path.realpath(workspace_root)
        for rel_p in l1_matches:
            real_cand = os.path.realpath(os.path.join(workspace_root, *rel_p.split("/")))
            if not _path_is_within(real_cand, ws_real) or real_cand == ws_real or not os.path.isfile(real_cand):
                continue
            try:
                mtime_ns = int(os.stat(real_cand).st_mtime_ns)
            except OSError:
                continue
            prev_rec = prev_files.get(rel_p)
            if isinstance(prev_rec, dict) and prev_rec.get("mtime_ns") == mtime_ns:
                continue
            try:
                content = Path(real_cand).read_text(encoding="utf-8")
            except OSError:
                continue
            if not content.strip() or lint_security_payload(rel_p, content, check_stored_injection=True):
                continue
            messages.append(
                f"{JIT_LOCAL_PREFIX} ({rel_p}, read-only snapshot; skip read_file unless edited):\n\n{content.strip()}"
            )
            file_updates[rel_p] = mtime_ns

    if l2_matches:
        already_read = _transcript_has_source_read(
            str(payload.get("transcriptPath") or ""), tuple(sid for _, sid, _ in l2_matches)
        )
        pending = [
            (nb_id, sid, lbl)
            for nb_id, sid, lbl in l2_matches
            if sid.lower() not in already_read and sid.lower() not in prev_nudges
        ]
        if pending:
            vault_updates.extend(sid.lower() for _, sid, _ in pending)
            by_nb: dict[str, list[str]] = {}
            for nb_id, sid, lbl in pending:
                by_nb.setdefault(nb_id, []).append(f"{lbl} (source_id={sid})")
            for nb_id, items in by_nb.items():
                messages.append(
                    f"JIT VAULT LOOKUP (notebook_id={nb_id}): Relevant Vault source(s) not yet read "
                    f"in this session -> {'; '.join(items)}. Call get_source_content before quoting details."
                )

    if l3_triggered:
        l3_msg, l3_ids = _query_layer3_fts_memory(
            user_text,
            workspace_root=workspace_root,
            prev_fts_docs=prev_fts,
            max_chars=int(fts_cfg.get("max_chars") or 700),
            bm25_threshold=float(fts_cfg.get("bm25_threshold") or -3.5),
            max_results=int(fts_cfg.get("max_results") or 2),
            trigger_pattern=fts_trigger,
        )
        if l3_msg:
            messages.append(l3_msg)
            fts_updates.extend(l3_ids)

    if file_updates or vault_updates or fts_updates:
        _record_conv_jit_state(
            state_path,
            conv_id,
            file_updates=file_updates,
            vault_updates=vault_updates,
            fts_updates=fts_updates,
        )
    return _build_pre_invocation_result(messages)
