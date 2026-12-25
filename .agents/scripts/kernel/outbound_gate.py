"""Canonical direct-invocation outbound shell parsing and PreToolUse gating."""

from __future__ import annotations

import os
import re
import shlex
from typing import Any, Callable

from .constants import APPROVAL_ID_TOKEN_PAT, now_local
from .security_and_locks import (
    _is_staged_reply_active,
    _record_manifest_user_input_sha,
    _user_input_confirms_single_staged_sms,
)

_OUTBOUND_SCRIPTS = ("outbound_comms_gate.py",)
_OUTBOUND_MENTION_RE = re.compile(r"outbound_comms_gate\.py", re.IGNORECASE)
_SHELL_SEP_CHARS = frozenset(";&|()\n")
_TRANSPORT_FLAG_RE = re.compile(
    r"^--t(?:r(?:a(?:n(?:s(?:p(?:o(?:r(?:t(?:-[a-z-]*)?)?)?)?)?)?)?)?)?$"
)
_PYTHON_HEAD_RE = re.compile(r"^(?:python3?(?:\.\d+)?|py)$")
_LEAF_METADATA_READERS = frozenset({"wc", "ls", "stat", "file"})
_KNOWN_OUTBOUND_SUBCMDS = frozenset({
    "triage", "voice-sample", "stage-reply", "stage-email", "stage-gmail",
    "send-staged", "list-staged", "drop-staged",
})
_RPL_TOKEN_PAT = APPROVAL_ID_TOKEN_PAT
_RPL_FULL_RE = re.compile(rf"^{APPROVAL_ID_TOKEN_PAT}$", re.IGNORECASE)
_RPL_FIND_RE = re.compile(rf"\b({APPROVAL_ID_TOKEN_PAT})\b", re.IGNORECASE)
_DROP_GRAMMAR_RE = re.compile(
    rf"(?<![A-Za-z0-9_.-])(?P<verb>drop-staged|--drop-reply)"
    rf"(?:\s+--approval-id(?:=|\s+)|\s+)"
    rf"(?P<targets>(?:{_RPL_TOKEN_PAT}|ALL)(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+|\s+)(?:{_RPL_TOKEN_PAT}|ALL))*)",
    re.IGNORECASE,
)
_ANSI_ESC_MAP = {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"', "e": "\x1b"}


_ANSI_HEX_RE = re.compile(r"x([0-9a-fA-F]{1,2})")
_ANSI_U4_RE = re.compile(r"u([0-9a-fA-F]{1,4})")
_ANSI_U8_RE = re.compile(r"U([0-9a-fA-F]{1,8})")
_ANSI_OCT_RE = re.compile(r"([0-7]{1,3})")


def _decode_ansi_c_body(s: str, start: int) -> tuple[str, int, bool]:
    """Decode bash $'...' ANSI-C body starting right after opening quote; returns (text, next_idx, closed)."""
    n = len(s)
    j = start
    buf: list[str] = []
    while j < n and s[j] != "'":
        if s[j] == "\\" and j + 1 < n:
            nxt = s[j + 1]
            if nxt == "x":
                mh = _ANSI_HEX_RE.match(s, j + 1)
                if mh:
                    buf.append(chr(int(mh.group(1), 16)))
                    j = mh.end()
                    continue
            if nxt in ("u", "U"):
                mu = (_ANSI_U4_RE if nxt == "u" else _ANSI_U8_RE).match(s, j + 1)
                if mu:
                    cp = int(mu.group(1), 16)
                    if 0 <= cp <= 0x10FFFF:
                        buf.append(chr(cp))
                    j = mu.end()
                    continue
            if nxt in "01234567":
                mo = _ANSI_OCT_RE.match(s, j + 1)
                if mo:
                    buf.append(chr(int(mo.group(1), 8) % 256))
                    j = mo.end()
                    continue
            buf.append(_ANSI_ESC_MAP.get(nxt, nxt))
            j += 2
            continue
        buf.append(s[j])
        j += 1
    if j < n and s[j] == "'":
        return "".join(buf), j + 1, True
    return "".join(buf), n, False


def _scan_shell_text(cmd_line: str) -> dict[str, Any]:
    """Single-pass POSIX shell scanner preserving line-continuation vs # comment semantics."""
    s = cmd_line or ""
    n = len(s)
    i = 0
    in_sq = False
    in_dq = False
    in_bt = False
    at_word_boundary = True
    had_special_quote = False
    has_cmd_subst = False
    has_redir = False
    malformed = False
    shlex_buf: list[str] = []
    decoded_buf: list[str] = []
    while i < n:
        ch = s[i]
        if in_sq:
            shlex_buf.append(ch)
            decoded_buf.append(ch)
            if ch == "'":
                in_sq = False
                at_word_boundary = False
            i += 1
            continue
        if in_dq:
            if s[i : i + 2] == "\\\n":
                i += 2
                continue
            if s[i : i + 3] == "\\\r\n":
                i += 3
                continue
            if ch == "\\" and i + 1 < n:
                shlex_buf.append(s[i : i + 2])
                decoded_buf.append(s[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
                at_word_boundary = False
                shlex_buf.append('"')
                decoded_buf.append('"')
                i += 1
                continue
            if ch == "`" or s[i : i + 2] == "$(":
                has_cmd_subst = True
            shlex_buf.append(ch)
            decoded_buf.append(ch)
            i += 1
            continue
        if s[i : i + 2] == "\\\n":
            i += 2
            continue
        if s[i : i + 3] == "\\\r\n":
            i += 3
            continue
        if ch == "\\" and i + 1 < n:
            shlex_buf.append(s[i : i + 2])
            decoded_buf.append(s[i + 1])
            at_word_boundary = False
            i += 2
            continue
        if ch == "#" and at_word_boundary and not in_bt:
            nl = s.find("\n", i)
            if nl < 0:
                break
            shlex_buf.append("\n")
            decoded_buf.append("\n")
            at_word_boundary = True
            i = nl + 1
            continue
        if s[i : i + 2] == "$'":
            had_special_quote = True
            has_cmd_subst = True
            at_word_boundary = False
            body, nxt_i, closed = _decode_ansi_c_body(s, i + 2)
            decoded_buf.append(body)
            shlex_buf.append("'" + body.replace("'", "'\\''") + "'")
            if not closed:
                malformed = True
            i = nxt_i
            continue
        if s[i : i + 2] == '$"':
            had_special_quote = True
            has_cmd_subst = True
            in_dq = True
            at_word_boundary = False
            shlex_buf.append('"')
            decoded_buf.append('"')
            i += 2
            continue
        if ch == "'":
            in_sq = True
            at_word_boundary = False
            shlex_buf.append("'")
            decoded_buf.append("'")
            i += 1
            continue
        if ch == '"':
            in_dq = True
            at_word_boundary = False
            shlex_buf.append('"')
            decoded_buf.append('"')
            i += 1
            continue
        if ch == "`":
            has_cmd_subst = True
            in_bt = not in_bt
            at_word_boundary = False
            shlex_buf.append("`")
            decoded_buf.append("`")
            i += 1
            continue
        if s[i : i + 2] in ("$(", "<(", ">("):
            has_cmd_subst = True
        if ch in ("<", ">"):
            has_redir = True
        at_word_boundary = ch in " \t\r\n;|&()"
        shlex_buf.append(ch)
        decoded_buf.append(ch)
        i += 1
    if in_sq or in_dq or in_bt or ((len(s) - len(s.rstrip("\\"))) % 2 == 1):
        malformed = True
    return {
        "shlex_text": "".join(shlex_buf),
        "decoded_text": "".join(decoded_buf),
        "had_special_quote": had_special_quote,
        "has_cmd_subst": has_cmd_subst,
        "has_redir": has_redir,
        "malformed": malformed,
    }


def _is_sep_token(tok: str) -> bool:
    return bool(tok) and all(c in _SHELL_SEP_CHARS for c in tok)


def _is_leaf_metadata_reader(seg: list[str]) -> bool:
    if not seg or os.path.basename(seg[0]).lower() not in _LEAF_METADATA_READERS:
        return False
    operands: list[str] = []
    for tok in seg[1:]:
        if tok.startswith("-"):
            if not re.fullmatch(r"-[A-Za-z0-9]+", tok):
                return False
        else:
            operands.append(tok)
    return bool(operands) and all(os.path.basename(op).lower() in _OUTBOUND_SCRIPTS for op in operands)


def parse_outbound_comms_shell(cmd_line: str) -> dict[str, Any]:
    """Parse canonical direct outbound CLI invocations and pure leaf readers; fail closed otherwise."""
    scan = _scan_shell_text(cmd_line)
    unq_probe = re.sub(r"""['"\\]+""", "", scan["decoded_text"])
    mentions_raw = bool(_OUTBOUND_MENTION_RE.search(unq_probe))
    if not mentions_raw and scan["malformed"]:
        mentions_raw = bool(_OUTBOUND_MENTION_RE.search(re.sub(r"""['"\\]+""", "", cmd_line or "")))
    invocations: list[tuple[str, list[str]]] = []
    env_names: set[str] = set()
    all_tokens: list[str] = []
    all_segments: list[list[str]] = []
    had_error = False
    any_leaf_reader = False

    if mentions_raw and (scan["malformed"] or scan["had_special_quote"] or scan["has_cmd_subst"]):
        had_error = True
    try:
        lex = shlex.shlex(scan["shlex_text"], posix=True, punctuation_chars=";&|()\n")
        lex.whitespace = " \t\r"
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        had_error = True
        toks = []

    segments: list[list[str]] = []
    cur_seg: list[str] = []
    for tok in toks:
        if _is_sep_token(tok):
            if cur_seg:
                segments.append(cur_seg)
                cur_seg = []
        else:
            cur_seg.append(tok)
    if cur_seg:
        segments.append(cur_seg)

    for seg in segments:
        all_segments.append(seg)
        all_tokens.extend(seg)
        for i, tok in enumerate(seg):
            m_env = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=", tok)
            if m_env:
                env_names.add(m_env.group(1))
            elif tok == "export" and i + 1 < len(seg):
                m_exp = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=", seg[i + 1])
                if m_exp:
                    env_names.add(m_exp.group(1))
        seg_mentions = any(
            _OUTBOUND_MENTION_RE.search(re.sub(r"""['"\\]+""", "", t)) for t in seg
        )
        if not seg_mentions:
            continue
        if _is_leaf_metadata_reader(seg) and len(segments) == 1 and not scan["has_redir"]:
            any_leaf_reader = True
            continue
        head_idx = 0
        while head_idx < len(seg) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[head_idx]):
            head_idx += 1
        if head_idx >= len(seg):
            had_error = True
            continue
        head_bn = os.path.basename(seg[head_idx]).lower()
        script_idx = -1
        if head_bn in _OUTBOUND_SCRIPTS:
            script_idx = head_idx
        elif (
            _PYTHON_HEAD_RE.fullmatch(head_bn)
            and head_idx + 1 < len(seg)
            and os.path.basename(seg[head_idx + 1]).lower() in _OUTBOUND_SCRIPTS
        ):
            script_idx = head_idx + 1
        if script_idx < 0:
            had_error = True
            continue
        inv_toks = seg[script_idx + 1 :]
        if any(_OUTBOUND_MENTION_RE.search(re.sub(r"""['"\\]+""", "", t)) for t in inv_toks):
            had_error = True
            continue
        subcmd = next((t.lower() for t in inv_toks if not t.startswith("-")), "")
        if subcmd in ("send-staged", "drop-staged") and any("$" in t for t in inv_toks):
            had_error = True
        if subcmd not in _KNOWN_OUTBOUND_SUBCMDS and not any(t in ("-h", "--help") for t in inv_toks):
            had_error = True
        invocations.append((subcmd, inv_toks))

    if mentions_raw and not invocations and not any_leaf_reader:
        had_error = True
    return {
        "invocations": invocations,
        "env_names": env_names,
        "all_tokens": all_tokens,
        "segments": all_segments,
        "had_error": had_error,
        "mentions_outbound_raw": mentions_raw,
    }


def _extract_drop_targets(inv_toks: list[str]) -> list[str]:
    targets: list[str] = []
    i = 0
    while i < len(inv_toks):
        tok = inv_toks[i]
        if tok == "--approval-id" and i + 1 < len(inv_toks):
            targets.append(inv_toks[i + 1].strip())
            i += 2
            continue
        if tok.startswith("--approval-id="):
            targets.append(tok.split("=", 1)[1].strip())
            i += 1
            continue
        if tok.upper() == "ALL" or _RPL_FULL_RE.fullmatch(tok):
            targets.append(tok.strip())
        i += 1
    return targets


def evaluate_outbound_comms_pre_tool_gate(
    *,
    cmd_line: str,
    manifest_path: str,
    user_input_sha: str,
    last_user_input: str,
    in_debug_mode: bool,
    tz_name: str | None,
    load_manifest_fn: Callable[[str], dict[str, Any]],
    auth_cmd_fn: Callable[..., bool],
) -> dict[str, Any] | None:
    """Enforce PreToolUse outbound staging, send-staged, drop-staged, manifest, and transport gates."""
    parsed = parse_outbound_comms_shell(cmd_line)
    if parsed["had_error"] and parsed["mentions_outbound_raw"]:
        return {
            "decision": "deny",
            "reason": (
                "Outbound Direct-Invocation Gate: Invoke outbound_comms_gate.py directly without "
                "shell wrappers, subshells, indirect executors, or malformed quoting."
            ),
        }
    invocations: list[tuple[str, list[str]]] = parsed["invocations"]
    comms_subcmds = [sc for sc, _ in invocations if sc]
    has_stage = any(sc in ("stage-reply", "stage-email", "stage-gmail") for sc in comms_subcmds)
    has_send = "send-staged" in comms_subcmds
    has_drop = "drop-staged" in comms_subcmds
    any_outbound = bool(invocations) or parsed["mentions_outbound_raw"]

    if has_stage and has_send:
        return {
            "decision": "deny",
            "reason": "Outbound Human-Turn Gate: Cannot chain staging and 'send-staged' in the same command.",
        }
    if any_outbound and "COARCHITECT_MANIFEST_PATH" in parsed["env_names"] and not in_debug_mode:
        return {
            "decision": "deny",
            "reason": "Outbound Manifest Gate: Inline 'COARCHITECT_MANIFEST_PATH=' overrides are blocked outside debug mode.",
        }
    if (
        any_outbound
        and ({"COARCHITECT_OUTBOUND_TRANSPORT_CMD", "COARCHITECT_ALLOW_CLI_TRANSPORT_CMD"} & parsed["env_names"])
        and not (in_debug_mode or auth_cmd_fn(last_user_input, "--transport-cmd"))
    ):
        return {
            "decision": "deny",
            "reason": "Outbound Transport Gate: '--transport-cmd' or inline transport env overrides require explicit '--transport-cmd' operator authorization.",
        }
    if has_drop and not in_debug_mode:
        drop_targets: list[str] = []
        for sc, inv_toks in invocations:
            if sc == "drop-staged":
                drop_targets.extend(_extract_drop_targets(inv_toks))
        if not drop_targets:
            return {
                "decision": "deny",
                "reason": "Epistemic Integrity Gate: 'drop-staged' requires explicit 'drop-staged' authorization naming target RPL-xxxxxx (or 'ALL').",
            }
        has_all = any(t.upper() == "ALL" for t in drop_targets)
        explicit_ids = [t.upper() for t in drop_targets if _RPL_FULL_RE.fullmatch(t)]
        if len(explicit_ids) + (1 if has_all else 0) < len(drop_targets):
            return {
                "decision": "deny",
                "reason": "Epistemic Integrity Gate: 'drop-staged' target must be a valid RPL-xxxxxx ID or 'ALL'.",
            }
        grammar_all = False
        grammar_ids: set[str] = set()
        for gm in _DROP_GRAMMAR_RE.finditer(last_user_input or ""):
            if not auth_cmd_fn(last_user_input, gm.group("verb")):
                continue
            for tok in re.findall(rf"{_RPL_TOKEN_PAT}|ALL|all", gm.group("targets"), re.IGNORECASE):
                if tok == "ALL":
                    try:
                        if bool(auth_cmd_fn(last_user_input, "ALL", True)):
                            grammar_all = True
                    except TypeError:
                        pass
                elif _RPL_FULL_RE.fullmatch(tok) and auth_cmd_fn(last_user_input, tok.upper()):
                    grammar_ids.add(tok.upper())
        if has_all and not grammar_all:
            return {
                "decision": "deny",
                "reason": "Epistemic Integrity Gate: 'drop-staged ALL' requires explicit 'drop-staged ALL' (uppercase ALL) operator authorization.",
            }
        if not all(rid in grammar_ids for rid in explicit_ids):
            return {
                "decision": "deny",
                "reason": "Epistemic Integrity Gate: 'drop-staged' requires explicit 'drop-staged <RPL-xxxxxx>' operator authorization for every target ID.",
            }
    if has_stage:
        _record_manifest_user_input_sha(manifest_path, user_input_sha)
    if has_send:
        if comms_subcmds.count("send-staged") > 1:
            return {
                "decision": "deny",
                "reason": "Outbound Approval Gate: Run only one 'send-staged' command per tool call.",
            }
        send_inv_toks = next((toks for sc, toks in invocations if sc == "send-staged"), [])
        has_transport_flag = any(
            _TRANSPORT_FLAG_RE.fullmatch(t.split("=", 1)[0]) for t in (send_inv_toks + parsed["all_tokens"])
        )
        if has_transport_flag and not (in_debug_mode or auth_cmd_fn(last_user_input, "--transport-cmd")):
            return {
                "decision": "deny",
                "reason": "Outbound Transport Gate: '--transport-cmd' or inline transport env overrides require explicit '--transport-cmd' operator authorization.",
            }
        raw_rpl_ids = [m for tok in send_inv_toks for m in _RPL_FIND_RE.findall(tok)]
        seen_upper: dict[str, str] = {}
        for rid in raw_rpl_ids:
            seen_upper.setdefault(rid.upper(), rid)
        rpl_ids = list(seen_upper.values())
        if not rpl_ids:
            return {
                "decision": "deny",
                "reason": "Outbound Approval Gate: 'send-staged' requires an explicit approval_id (RPL-xxxxxx).",
            }
        if len(rpl_ids) > 1:
            return {
                "decision": "deny",
                "reason": "Outbound Approval Gate: Reference exactly one approval_id (RPL-xxxxxx) per 'send-staged' command.",
            }
        rpl_id = rpl_ids[0]
        m_data = load_manifest_fn(manifest_path)
        staged_map = m_data.get("staged_replies") or {}
        rpl_rec = None
        if isinstance(staged_map, dict):
            rpl_rec = staged_map.get(rpl_id)
            if rpl_rec is None:
                for k_rec, v_rec in staged_map.items():
                    if k_rec.upper() == rpl_id.upper():
                        rpl_id, rpl_rec = k_rec, v_rec
                        break
        now_dt = now_local(tz_name)
        if not isinstance(rpl_rec, dict) or rpl_rec.get("status") != "STAGED":
            return {
                "decision": "deny",
                "reason": (
                    f"Outbound Approval Gate: Approval ID '{rpl_id}' is not in STAGED state in "
                    "epistemic_manifest.json. Stage the draft first via 'stage-reply' or 'stage-email'."
                ),
            }
        if not _is_staged_reply_active(rpl_rec, now_dt):
            return {
                "decision": "deny",
                "reason": (
                    f"Outbound Approval Gate: Approval ID '{rpl_id}' has expired (>24h) in "
                    "epistemic_manifest.json. Re-stage the draft via 'stage-reply' or 'stage-email' before sending."
                ),
            }
        staged_input_sha = str(rpl_rec.get("user_input_sha256") or "").strip()
        if not staged_input_sha or staged_input_sha == user_input_sha:
            return {
                "decision": "deny",
                "reason": (
                    f"Outbound Human-Turn Gate: Cannot run 'stage-reply' and 'send-staged' "
                    f"({rpl_id}) in the same turn or without turn-hash provenance. Show {rpl_id} "
                    "to the operator and wait for their confirmation turn."
                ),
            }
        pending_count = sum(
            1
            for v in (staged_map.values() if isinstance(staged_map, dict) else ())
            if _is_staged_reply_active(v, now_dt)
        )
        authorized = auth_cmd_fn(last_user_input, rpl_id) or (
            pending_count == 1 and _user_input_confirms_single_staged_sms(last_user_input)
        )
        if not authorized:
            return {
                "decision": "deny",
                "reason": (
                    f"Outbound Approval Gate: 'send-staged' requires operator confirmation "
                    f"(referencing '{rpl_id}' or an affirmative reply when one draft is pending)."
                ),
            }
    return None


def _check_drop_reply_target_auth(cmd_seg: str, last_user_input: str, auth_cmd_fn: Callable[..., bool]) -> dict[str, Any] | None:
    """Enforce single-flag, per-ID, and uppercase-ALL grammar on `audit_log.py epistemic --drop-reply`."""
    matches = list(re.finditer(r"--drop-reply(?:=|\s+)(?:'([^']*)'|\"([^\"]*)\"|(\S+))", cmd_seg, re.IGNORECASE))
    if not matches:
        return {
            "decision": "deny",
            "reason": "Epistemic Integrity Gate: '--drop-reply' requires an explicit RPL-xxxxxx ID or uppercase ALL.",
        }
    if len(matches) > 1:
        return {
            "decision": "deny",
            "reason": "Epistemic Integrity Gate: Duplicate '--drop-reply' flags are blocked; pass exactly one RPL-xxxxxx ID or uppercase ALL.",
        }
    m = matches[0]
    target = (m.group(1) or m.group(2) or m.group(3) or "").strip()
    grammar_all = False
    grammar_ids: set[str] = set()
    for gm in _DROP_GRAMMAR_RE.finditer(last_user_input or ""):
        if not auth_cmd_fn(last_user_input, gm.group("verb")):
            continue
        for tok in re.findall(rf"{_RPL_TOKEN_PAT}|ALL|all", gm.group("targets"), re.IGNORECASE):
            if tok == "ALL":
                try:
                    if bool(auth_cmd_fn(last_user_input, "ALL", True)):
                        grammar_all = True
                except TypeError:
                    pass
            elif _RPL_FULL_RE.fullmatch(tok) and auth_cmd_fn(last_user_input, tok.upper()):
                grammar_ids.add(tok.upper())
    if target.upper() == "ALL":
        if not grammar_all:
            return {
                "decision": "deny",
                "reason": "Epistemic Integrity Gate: '--drop-reply ALL' requires explicit uppercase 'ALL' drop authorization in the current prompt.",
            }
        return None
    if not _RPL_FULL_RE.fullmatch(target):
        return {
            "decision": "deny",
            "reason": f"Epistemic Integrity Gate: Invalid '--drop-reply' target '{target}'. Pass an exact RPL-xxxxxx ID or uppercase ALL.",
        }
    if target.upper() not in grammar_ids:
        return {
            "decision": "deny",
            "reason": f"Epistemic Integrity Gate: '--drop-reply {target}' requires explicit operator authorization for '{target}' in the current prompt.",
        }
    return None


def check_audit_log_shell_locks(
    cmd_line: str,
    last_user_input: str,
    in_debug_mode: bool,
    debug_phrase: str,
    clear_flag_re: re.Pattern[str],
    auth_cmd_fn: Callable[..., bool],
) -> dict[str, Any] | None:
    """Enforce epistemic clear flags, mcp-pins locks, and env-override locks on raw + decoded shell text."""
    if in_debug_mode:
        return None
    scan = _scan_shell_text(cmd_line)
    decoded_txt = str(scan.get("decoded_text") or "")
    dequoted_txt = re.sub(r"['\"\\]+", "", decoded_txt)
    raw_views = (cmd_line, decoded_txt, dequoted_txt, str(scan.get("shlex_text") or ""))
    views = tuple(dict.fromkeys(v for v in raw_views if v))
    mentions_audit = any(re.search(r"\baudit_log\.py\b", v, re.IGNORECASE) for v in views)
    if mentions_audit and (scan.get("has_cmd_subst") or scan.get("malformed")):
        return {
            "decision": "deny",
            "reason": (
                "Core Architecture Lock (Shell Guard): Cannot verify 'audit_log.py' command containing "
                "command substitution or malformed shell syntax outside debug mode."
            ),
        }
    for view in views:
        if re.search(r"(?:^|[\s;&|(`])(?:env\s+(?:\S+=\S+\s+)*|export\s+)?COARCHITECT_MCP_ROOT=", view):
            return {
                "decision": "deny",
                "reason": f"Core Architecture Lock (Shell Guard): Inline 'COARCHITECT_MCP_ROOT=' overrides require '{debug_phrase}'.",
            }
        if mentions_audit and re.search(r"(?:^|[\s;&|(`])(?:env\s+(?:\S+=\S+\s+)*|export\s+)?COARCHITECT_MANIFEST_PATH=", view):
            return {
                "decision": "deny",
                "reason": f"Core Architecture Lock (Shell Guard): Inline 'COARCHITECT_MANIFEST_PATH=' overrides on 'audit_log.py' require '{debug_phrase}'.",
            }
        for cmd_seg in re.split(r"[;&|\n]+", view):
            if not re.search(r"\baudit_log\.py\b", cmd_seg, re.IGNORECASE):
                continue
            if re.search(r"\bmcp-pins\b[^\n;|&]*(?:--refresh|--mcp-root|--pins-path)\b", cmd_seg, re.IGNORECASE):
                return {
                    "decision": "deny",
                    "reason": f"Core Architecture Lock (Shell Guard): 'audit_log.py mcp-pins' override flags (--refresh/--mcp-root/--pins-path) require '{debug_phrase}'.",
                }
            is_epistemic_sub = bool(re.search(r"\bepistemic\b", cmd_seg, re.IGNORECASE))
            for clear_m in clear_flag_re.finditer(cmd_seg):
                flag_tok = clear_m.group(1) or clear_m.group(2) or ""
                fl_low = flag_tok.lower()
                if fl_low == "--drop-reply":
                    drop_err = _check_drop_reply_target_auth(cmd_seg, last_user_input, auth_cmd_fn)
                    if drop_err is not None:
                        return drop_err
                    continue
                if fl_low == "clear-taint" and not is_epistemic_sub:
                    is_auth = auth_cmd_fn(last_user_input, "clear-taint") or auth_cmd_fn(last_user_input, "--clear-taint")
                elif fl_low == "--clear-taint":
                    is_auth = auth_cmd_fn(last_user_input, "--clear-taint")
                else:
                    is_auth = auth_cmd_fn(last_user_input, flag_tok)
                if not is_auth:
                    return {
                        "decision": "deny",
                        "reason": (
                            f"Epistemic Integrity Gate: '{flag_tok}' resets security/taint telemetry and "
                            f"cannot be self-executed unless the operator explicitly includes '{flag_tok}' in the current prompt."
                        ),
                    }
    return None


def check_run_workflow_pre_tool_gate(
    args: dict[str, Any],
    payload: dict[str, Any],
    *,
    in_debug_mode: bool,
    any_debug_mode_re: re.Pattern[str],
    registry: dict[str, Any],
    banned_legacy: frozenset[str] | set[str],
    check_secret_fn: Callable[[str, bool], str | None],
    is_banned_fn: Callable[[str, dict[str, Any]], bool],
) -> dict[str, Any] | None:
    """Validate run_workflow ScriptPath secret/size bounds, debug-header injection, and model tiering."""
    import json

    wf_script = str(args.get("Script") or "")
    wf_path = str(args.get("ScriptPath") or "").strip()
    wf_desc = str(args.get("Description") or "")
    wf_args_txt = json.dumps(args.get("Args") or {}, ensure_ascii=False)
    wf_script_full = wf_script
    if wf_path:
        wf_sec_err = check_secret_fn(wf_path, in_debug_mode)
        if wf_sec_err:
            return {"decision": "deny", "reason": wf_sec_err}
        resolved_wf = os.path.realpath(os.path.abspath(os.path.expanduser(wf_path)))
        if os.path.isfile(resolved_wf):
            if os.path.getsize(resolved_wf) > 262144:
                return {
                    "decision": "deny",
                    "reason": "Workflow Security Gate: 'run_workflow' ScriptPath exceeds 256 KB scan ceiling; split the script before executing.",
                }
            try:
                with open(resolved_wf, "r", encoding="utf-8", errors="replace") as wff:
                    wf_script_full += "\n" + wff.read()
            except OSError:
                return {
                    "decision": "deny",
                    "reason": "Workflow Security Gate: Could not read 'run_workflow' ScriptPath for pre-flight scanning.",
                }
    wf_dbg_re = re.compile(
        r"(?:^|[\r\n>'\"`])\s*\[\s*[a-z0-9_-]+(?:\s+[a-z0-9_-]+)?\s+debug\s+mode\s*\]",
        re.IGNORECASE,
    )
    if not in_debug_mode and any(
        any_debug_mode_re.search(s) or wf_dbg_re.search(s)
        for s in (wf_script_full, wf_desc, wf_args_txt)
    ):
        return {
            "decision": "deny",
            "reason": (
                "Subagent Privilege-Escalation Gate: 'run_workflow' cannot inject a "
                "'[... Debug Mode]' header when the parent session is not in debug mode."
            ),
        }
    parent_model = str(payload.get("modelName") or "").strip()
    if is_banned_fn(parent_model, registry):
        return {
            "decision": "deny",
            "reason": (
                f"Workflow Model Tiering Gate: Parent model {parent_model!r} matches a banned legacy pattern. "
                "Switch to an active slot before dispatching 'run_workflow'."
            ),
        }
    for wf_mod_m in re.finditer(r"""\bmodel\s*=\s*['"]([^'"]+)['"]""", wf_script_full, re.IGNORECASE):
        m_raw = wf_mod_m.group(1).strip()
        m_low = m_raw.lower()
        if m_low in banned_legacy or is_banned_fn(m_low, registry):
            return {
                "decision": "deny",
                "reason": (
                    f"Workflow Model Tiering Gate: Legacy model alias {m_raw!r} is banned in 'run_workflow' "
                    "(omit model or use model='inherit' on active slot parents)."
                ),
            }

    def _walk_args_models(obj: Any) -> str | None:
        if isinstance(obj, dict):
            for k_a, v_a in obj.items():
                if str(k_a).lower() == "model" and isinstance(v_a, str):
                    vl = v_a.strip().lower()
                    if vl in banned_legacy or is_banned_fn(vl, registry):
                        return v_a.strip()
                hit = _walk_args_models(v_a)
                if hit:
                    return hit
        elif isinstance(obj, list):
            for it_a in obj:
                hit = _walk_args_models(it_a)
                if hit:
                    return hit
        return None

    bad_arg_model = _walk_args_models(args.get("Args"))
    if bad_arg_model:
        return {
            "decision": "deny",
            "reason": f"Workflow Model Tiering Gate: Legacy model alias {bad_arg_model!r} is banned in 'run_workflow' Args.",
        }
    return None
