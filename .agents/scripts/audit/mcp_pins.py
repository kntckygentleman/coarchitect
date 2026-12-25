"""Portable SHA-256 pinning and drift verification for local MCP tool JSON schemas (stdlib-only)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from typing import Any

from core_hooks import append_locked_audit_entry, file_sha256_and_size, git_head_short, now_local

from .common import _atomic_write_text, _ws_root


def default_mcp_root() -> str:
    env_override = os.environ.get("COARCHITECT_MCP_ROOT", "").strip()
    return os.path.expanduser(env_override) if env_override else os.path.expanduser("~/.gemini/antigravity/mcp")


def default_pins_path(workspace_root: str | None = None) -> str:
    ws = workspace_root or _ws_root()
    return os.path.join(ws, ".agents", "scripts", "kernel", "policy", "mcp_tool_pins.json")


def _canonical_json_sha256(path: str) -> str:
    with open(path, "rb") as f:
        raw_bytes = f.read()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
        canon = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "raw:" + hashlib.sha256(raw_bytes).hexdigest()


def compute_live_mcp_pins(
    mcp_root: str | None = None,
    servers: tuple[str, ...] | None = None,
) -> tuple[dict[str, dict[str, str]], list[str]]:
    root = default_mcp_root() if mcp_root is None else mcp_root
    if servers is None:
        if not os.path.isdir(root):
            return {}, []
        targets = tuple(
            sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)))
        )
    else:
        targets = servers

    servers_map: dict[str, dict[str, str]] = {}
    missing_dirs: list[str] = []
    for srv in targets:
        srv_dir = os.path.join(root, srv)
        if not os.path.isdir(srv_dir):
            missing_dirs.append(srv)
            continue
        digests: dict[str, str] = {}
        for fn in sorted(os.listdir(srv_dir)):
            if not fn.endswith(".json"):
                continue
            fp = os.path.join(srv_dir, fn)
            if os.path.isfile(fp):
                digests[fn] = _canonical_json_sha256(fp)
        servers_map[srv] = digests
    return servers_map, missing_dirs


def write_mcp_tool_pins(
    pins_path: str | None = None,
    mcp_root: str | None = None,
    servers: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    p_path = default_pins_path() if pins_path is None else pins_path
    servers_map, missing_dirs = compute_live_mcp_pins(mcp_root=mcp_root, servers=servers)
    if missing_dirs:
        raise RuntimeError(f"Missing MCP server schema directory(ies): {', '.join(missing_dirs)}")
    empty_srvs = [srv for srv, tools in servers_map.items() if not tools]
    if empty_srvs:
        raise RuntimeError(f"Empty MCP server schema directory(ies): {', '.join(empty_srvs)}")
    merged_servers: dict[str, dict[str, str]] = {}
    if servers is not None and os.path.isfile(p_path):
        try:
            with open(p_path, "r", encoding="utf-8") as ef:
                existing = json.load(ef)
            if not isinstance(existing, dict) or not isinstance(existing.get("servers"), dict):
                raise RuntimeError(f"Existing MCP pin policy is invalid: {p_path}")
            merged_servers = {}
            for k, v in existing["servers"].items():
                if not isinstance(v, dict):
                    raise RuntimeError(f"Existing MCP pin policy has invalid entry for '{k}': {p_path}")
                merged_servers[str(k)] = dict(v)
        except RuntimeError:
            raise
        except Exception as exc:
            raise RuntimeError(f"Refusing partial MCP pin refresh; failed reading existing policy {p_path}: {exc}") from exc
    merged_servers.update(servers_map)
    payload: dict[str, Any] = {
        "schema_version": 1,
        "updated_at": now_local().isoformat(timespec="seconds"),
        "servers": merged_servers,
    }
    _atomic_write_text(p_path, json.dumps(payload, indent=2, sort_keys=False) + "\n")
    return payload


def verify_mcp_tool_pins(
    pins_path: str | None = None,
    mcp_root: str | None = None,
) -> dict[str, Any]:
    p_path = default_pins_path() if pins_path is None else pins_path
    root = default_mcp_root() if mcp_root is None else mcp_root
    if not os.path.isfile(p_path):
        return {"ok": False, "skipped": False, "checked_tools": 0, "violations": [f"missing MCP pin policy: {p_path}"]}
    try:
        with open(p_path, "r", encoding="utf-8") as f:
            pinned_doc = json.load(f)
    except Exception as exc:
        return {"ok": False, "skipped": False, "checked_tools": 0, "violations": [f"invalid MCP pin policy JSON: {exc}"]}
    if not isinstance(pinned_doc, dict) or not isinstance(pinned_doc.get("servers"), dict):
        return {"ok": False, "skipped": False, "checked_tools": 0, "violations": ["MCP pin policy missing 'servers' map"]}
    pinned_servers: dict[str, Any] = pinned_doc["servers"]
    if not pinned_servers:
        return {"ok": True, "skipped": True, "checked_tools": 0, "violations": []}
    if not os.path.isdir(root):
        return {
            "ok": False,
            "skipped": False,
            "checked_tools": 0,
            "violations": [f"MCP schema root missing while {len(pinned_servers)} server(s) are pinned: {root}"],
        }

    violations: list[str] = []
    checked_tools = 0
    for srv, expected_map in sorted(pinned_servers.items()):
        if not isinstance(expected_map, dict):
            violations.append(f"mcp/{srv}: invalid pinned entry")
            continue
        live_map_all, missing_dirs = compute_live_mcp_pins(mcp_root=root, servers=(srv,))
        if srv in missing_dirs:
            violations.append(f"mcp/{srv}: directory missing")
            continue
        live_map = live_map_all.get(srv, {})
        for fn in sorted(set(live_map) - set(expected_map)):
            violations.append(f"mcp/{srv}/{fn}: unpinned tool schema added")
        for fn in sorted(set(expected_map) - set(live_map)):
            violations.append(f"mcp/{srv}/{fn}: pinned tool schema removed")
        for fn in sorted(set(expected_map) & set(live_map)):
            checked_tools += 1
            if live_map[fn] != expected_map[fn]:
                violations.append(f"mcp/{srv}/{fn}: SHA-256 mismatch (schema or description mutated)")
    return {"ok": not violations, "skipped": False, "checked_tools": checked_tools, "violations": violations}


def diff_mcp_tool_pins(
    pins_path: str | None = None,
    mcp_root: str | None = None,
) -> dict[str, Any]:
    p_path = default_pins_path() if pins_path is None else pins_path
    root = default_mcp_root() if mcp_root is None else mcp_root
    if not os.path.isfile(p_path):
        return {
            "ok": False,
            "skipped": False,
            "checked_tools": 0,
            "servers": {},
            "violations": [f"missing MCP pin policy: {p_path}"],
        }
    try:
        with open(p_path, "r", encoding="utf-8") as f:
            pinned_doc = json.load(f)
    except Exception as exc:
        return {
            "ok": False,
            "skipped": False,
            "checked_tools": 0,
            "servers": {},
            "violations": [f"invalid MCP pin policy JSON: {exc}"],
        }
    if not isinstance(pinned_doc, dict) or not isinstance(pinned_doc.get("servers"), dict):
        return {
            "ok": False,
            "skipped": False,
            "checked_tools": 0,
            "servers": {},
            "violations": ["MCP pin policy missing 'servers' map"],
        }
    pinned_servers: dict[str, Any] = pinned_doc["servers"]
    if not pinned_servers:
        return {"ok": True, "skipped": True, "checked_tools": 0, "servers": {}, "violations": []}
    if not os.path.isdir(root):
        return {
            "ok": False,
            "skipped": False,
            "checked_tools": 0,
            "servers": {},
            "violations": [f"MCP schema root missing while {len(pinned_servers)} server(s) are pinned: {root}"],
        }

    violations: list[str] = []
    servers_diff: dict[str, dict[str, Any]] = {}
    checked_tools = 0
    for srv, expected_map in sorted(pinned_servers.items()):
        if not isinstance(expected_map, dict):
            violations.append(f"mcp/{srv}: invalid pinned entry")
            servers_diff[srv] = {"added": [], "removed": [], "changed": []}
            continue
        live_map_all, missing_dirs = compute_live_mcp_pins(mcp_root=root, servers=(srv,))
        if srv in missing_dirs:
            violations.append(f"mcp/{srv}: directory missing")
            servers_diff[srv] = {"added": [], "removed": sorted(expected_map), "changed": []}
            continue
        live_map = live_map_all.get(srv, {})
        added = sorted(set(live_map) - set(expected_map))
        removed = sorted(set(expected_map) - set(live_map))
        changed: list[dict[str, str]] = []
        for fn in added:
            violations.append(f"mcp/{srv}/{fn}: unpinned tool schema added")
        for fn in removed:
            violations.append(f"mcp/{srv}/{fn}: pinned tool schema removed")
        for fn in sorted(set(expected_map) & set(live_map)):
            checked_tools += 1
            if live_map[fn] != expected_map[fn]:
                violations.append(f"mcp/{srv}/{fn}: SHA-256 mismatch (schema or description mutated)")
                changed.append({
                    "file": fn,
                    "pinned_sha256": str(expected_map[fn])[:16],
                    "live_sha256": str(live_map[fn])[:16],
                })
        servers_diff[srv] = {"added": added, "removed": removed, "changed": changed}
    return {
        "ok": not violations,
        "skipped": False,
        "checked_tools": checked_tools,
        "servers": servers_diff,
        "violations": violations,
    }


def cmd_mcp_pins(args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    p_path = getattr(args, "pins_path", None) or default_pins_path(ws_root)
    mcp_root = getattr(args, "mcp_root", None) or default_mcp_root()
    is_diff = False
    if getattr(args, "refresh", False):
        req_servers = getattr(args, "server", None) or None
        srv_tuple = tuple(req_servers) if req_servers else None
        payload = write_mcp_tool_pins(pins_path=p_path, mcp_root=mcp_root, servers=srv_tuple)
        counts = {srv: len(tools) for srv, tools in payload["servers"].items()}
        total = sum(counts.values())
        sha_after, bytes_after = file_sha256_and_size(p_path)
        append_locked_audit_entry(
            os.path.join(ws_root, "state", "audit_log.jsonl"),
            {
                "ts": payload["updated_at"],
                "conv_id": os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "cli")[:12],
                "step_idx": None,
                "category": "CODE_SYSTEM",
                "tool": "audit_log.py:mcp-pins --refresh",
                "target": p_path,
                "summary": f"refreshed MCP tool pins ({total} tools: {counts})",
                "status": "OK",
                "sha256_before": None,
                "sha256_after": sha_after[:16] if sha_after else None,
                "bytes_after": bytes_after,
                "mutated": True,
                "git_head": git_head_short(ws_root),
            },
        )
        res: dict[str, Any] = {"status": "REFRESHED", "total_tools": total, "counts": counts, "pins_path": p_path}
    elif getattr(args, "diff", False):
        is_diff = True
        res = diff_mcp_tool_pins(pins_path=p_path, mcp_root=mcp_root)
    else:
        res = verify_mcp_tool_pins(pins_path=p_path, mcp_root=mcp_root)

    if getattr(args, "format", "markdown") == "json":
        print(json.dumps(res, indent=2))
    elif "status" in res:
        print(f"MCP PINS REFRESHED: {res['total_tools']} tools pinned ({res['counts']})")
    elif is_diff:
        state_lbl = "SKIPPED" if res.get("skipped") else ("PASS" if res["ok"] else "FAIL")
        print(f"# MCP TOOL PINS DIFF ({state_lbl} | checked={res['checked_tools']} | violations={len(res['violations'])})")
        any_diff = False
        for srv, entry in sorted((res.get("servers") or {}).items()):
            for fn in entry.get("added") or ():
                any_diff = True
                print(f"+ {srv}/{fn} (added)")
            for fn in entry.get("removed") or ():
                any_diff = True
                print(f"- {srv}/{fn} (removed)")
            for ch in entry.get("changed") or ():
                any_diff = True
                print(f"~ {srv}/{ch['file']} ({ch['pinned_sha256']} -> {ch['live_sha256']})")
        if not any_diff:
            for v in res["violations"]:
                print(f"- {v}")
            if not res["violations"]:
                print("- clean (0 schema diffs)")
    else:
        state_lbl = "SKIPPED" if res.get("skipped") else ("PASS" if res["ok"] else "FAIL")
        print(f"# MCP TOOL PINS ({state_lbl} | checked={res['checked_tools']} | violations={len(res['violations'])})")
        for v in res["violations"]:
            print(f"- {v}")
    if getattr(args, "check", False) and not res.get("ok", True):
        return 1
    return 0
