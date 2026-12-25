"""Tamper-evident SHA-256 audit log chain, rotation, healing, and pre-hash cache helpers."""

from __future__ import annotations

from datetime import datetime, timedelta
import glob
import hashlib
import json
import os
import re
from typing import Any, Callable

from .constants import (
    DANGLING_REPLY_TTL_SECONDS,
    GENESIS_HASH,
    MAX_AUDIT_LOG_BYTES,
    MAX_BAK_SEGMENTS,
    exclusive_file_lock,
    facade_attr,
    now_local,
)
from .security_and_locks import file_sha256_and_size


def resolve_manifest_path(workspace_root: str) -> str:
    override = os.environ.get("COARCHITECT_MANIFEST_PATH", "").strip()
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return os.path.join(workspace_root, "state", "epistemic_manifest.json")


def _quarantine_corrupt_manifest(manifest_path: str, raw: str, reason: str) -> None:
    parent = os.path.dirname(manifest_path) or "."
    try:
        with open(manifest_path + ".corrupt", "w", encoding="utf-8") as cf:
            cf.write(raw)
        with open(os.path.join(parent, "hook_errors.log"), "a", encoding="utf-8") as ef:
            ef.write(f"[{now_local().isoformat(timespec='seconds')}] Corrupt manifest {manifest_path}: {reason}\n")
    except OSError:
        pass


def _read_manifest_unlocked(manifest_path: str) -> dict[str, Any]:
    if not os.path.isfile(manifest_path):
        return {}
    raw = ""
    try:
        with open(manifest_path, "r", encoding="utf-8") as mf:
            raw = mf.read()
    except OSError:
        return {}
    if not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        _quarantine_corrupt_manifest(manifest_path, raw, f"JSONDecodeError: {exc}")
        return {}
    if not isinstance(data, dict):
        _quarantine_corrupt_manifest(manifest_path, raw, f"expected JSON object, got {type(data).__name__}")
        return {}
    return data


def _load_epistemic_manifest(manifest_path: str) -> dict[str, Any]:
    if not os.path.isfile(manifest_path):
        return {}
    parent = os.path.dirname(manifest_path) or "."
    lock_path = manifest_path + ".lock"
    if not os.path.isdir(parent):
        return _read_manifest_unlocked(manifest_path)
    try:
        with open(lock_path, "a+", encoding="utf-8") as lf:
            with exclusive_file_lock(lf):
                return _read_manifest_unlocked(manifest_path)
    except OSError:
        return _read_manifest_unlocked(manifest_path)


def update_epistemic_manifest_atomic(
    manifest_path: str,
    mutator: Callable[[dict[str, Any]], Any],
) -> Any:
    """Read-modify-write epistemic_manifest.json under an exclusive lock using fsync + os.replace."""
    parent = os.path.dirname(manifest_path) or "."
    os.makedirs(parent, exist_ok=True)
    lock_path = manifest_path + ".lock"
    tmp_path = f"{manifest_path}.tmp.{os.getpid()}"
    with open(lock_path, "a+", encoding="utf-8") as lf:
        with exclusive_file_lock(lf):
            data = _read_manifest_unlocked(manifest_path)
            result = mutator(data)
            with open(tmp_path, "w", encoding="utf-8") as tf:
                tf.write(json.dumps(data, indent=2) + "\n")
                tf.flush()
                os.fsync(tf.fileno())
            os.replace(tmp_path, manifest_path)
            return result


MAX_CONV_READS = 32


def _parse_iso_local_ts(raw_ts: Any, tz_info: Any = None) -> datetime | None:
    if not raw_ts or not isinstance(raw_ts, str):
        return None
    cleaned = raw_ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    tz = tz_info or now_local().tzinfo
    return dt.replace(tzinfo=tz) if dt.tzinfo is None else dt.astimezone(tz)


def _conv_read_protected_state(data: dict[str, Any], now_val: datetime) -> tuple[bool, set[str]]:
    """Return (frozen, protected_conv_ids), scoping incidents and active STAGED replies to their conv_id."""
    protected_ids: set[str] = set()
    sec_list = data.get("security_incidents")
    if sec_list is not None:
        if not isinstance(sec_list, list):
            return True, set()
        for inc in sec_list:
            if not isinstance(inc, dict):
                return True, set()
            if not inc.get("acknowledged"):
                inc_cid = str(inc.get("conv_id") or "").strip()
                if not inc_cid:
                    return True, protected_ids
                protected_ids.add(inc_cid)
    rpl_map = data.get("staged_replies")
    if rpl_map is not None:
        if not isinstance(rpl_map, dict):
            return True, set()
        for rmeta in rpl_map.values():
            if not isinstance(rmeta, dict):
                return True, protected_ids
            if str(rmeta.get("status") or "").upper() != "STAGED":
                continue
            r_cid = str(rmeta.get("conv_id") or "").strip()
            if r_cid:
                protected_ids.add(r_cid)
            rpl_dt = _parse_iso_local_ts(rmeta.get("ts") or rmeta.get("staged_at"), now_val.tzinfo)
            if rpl_dt is None or (now_val - rpl_dt).total_seconds() < DANGLING_REPLY_TTL_SECONDS:
                if not r_cid:
                    return True, protected_ids
                protected_ids.add(r_cid)
    return False, protected_ids


def prune_inactive_conv_reads(
    data: dict[str, Any],
    *,
    now_dt: datetime | None = None,
    inactive_days: int = 14,
    active_conv_id: str = "",
) -> list[str]:
    """Prune conv_reads entries strictly older than inactive_days unless protected by taint/incident/draft."""
    if not isinstance(data, dict):
        return []
    conv_map = data.get("conv_reads")
    if not isinstance(conv_map, dict) or not conv_map or inactive_days < 0:
        return []
    now_val = now_dt or now_local()
    tz = now_val.tzinfo
    frozen, protected_ids = _conv_read_protected_state(data, now_val)
    if frozen:
        return []
    to_prune: list[str] = []
    for cid, cmeta in list(conv_map.items()):
        if not cid or cid == active_conv_id or cid in protected_ids or not isinstance(cmeta, dict):
            continue
        if cmeta.get("state_reconciled") is False:
            continue
        if "INJECTION_DETECTED_IN_RESPONSE" in (cmeta.get("taint_sources") or ()):
            continue
        times = [
            dt
            for dt in (
                _parse_iso_local_ts(cmeta.get("updated_at"), tz),
                _parse_iso_local_ts(cmeta.get("last_code_mut_ts"), tz),
                _parse_iso_local_ts(cmeta.get("tainted_at"), tz),
            )
            if dt is not None
        ]
        if times and (now_val - max(times)).total_seconds() > inactive_days * 86400:
            to_prune.append(cid)
    for cid in to_prune:
        conv_map.pop(cid, None)
    return to_prune


def prune_staged_replies(rpl_map: dict[str, Any]) -> None:
    """Bound staged_replies above 64 entries while preserving active and unacked mid-flight items."""
    if len(rpl_map) <= 64:
        return
    active_keys = {
        k
        for k, v in rpl_map.items()
        if isinstance(v, dict)
        and (v.get("status") in ("STAGED", "SENDING", "SEND_UNKNOWN") or bool(v.get("dropped_in_flight")))
    }
    hist_keys = [k for k in rpl_map if k not in active_keys][-32:]
    keep_keys = active_keys | set(hist_keys)
    for k in list(rpl_map.keys()):
        if k not in keep_keys:
            del rpl_map[k]


def _record_pre_hash(conv_id: str, step_idx: Any, target_path: str, cache_path: str) -> None:
    if not target_path:
        return
    sha_b, bytes_b = file_sha256_and_size(target_path)
    resolved = os.path.realpath(target_path)
    exact_key = f"{conv_id}:{step_idx}:{resolved}"
    path_key = f"path:{resolved}"
    payload_val = {
        "sha256_before": sha_b[:16] if sha_b else None,
        "bytes_before": bytes_b,
    }
    try:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        with open(cache_path, "a+", encoding="utf-8") as f:
            with exclusive_file_lock(f):
                f.seek(0)
                raw = f.read().strip()
                try:
                    data = json.loads(raw) if raw else {}
                    if not isinstance(data, dict):
                        data = {}
                except json.JSONDecodeError:
                    data = {}
                if len(data) > 64:
                    keys = list(data.keys())[-32:]
                    data = {k: data[k] for k in keys}
                data[exact_key] = payload_val
                data[path_key] = payload_val
                f.seek(0)
                f.truncate()
                f.write(json.dumps(data))
                f.flush()
    except Exception:
        pass


def _pop_pre_hash(conv_id: str, step_idx: Any, target_path: str, cache_path: str) -> tuple[str | None, int | None]:
    if not target_path or not os.path.isfile(cache_path):
        return None, None
    resolved = os.path.realpath(target_path)
    exact_key = f"{conv_id}:{step_idx}:{resolved}"
    path_key = f"path:{resolved}"
    try:
        with open(cache_path, "a+", encoding="utf-8") as f:
            with exclusive_file_lock(f):
                f.seek(0)
                raw = f.read().strip()
                if not raw:
                    return None, None
                try:
                    data = json.loads(raw) if raw else {}
                    if not isinstance(data, dict):
                        data = {}
                except json.JSONDecodeError:
                    f.seek(0)
                    f.truncate()
                    f.write("{}")
                    f.flush()
                    return None, None
                entry = data.pop(exact_key, None)
                fallback = data.pop(path_key, None)
                chosen = entry if entry is not None else fallback
                f.seek(0)
                f.truncate()
                f.write(json.dumps(data))
                f.flush()
                if isinstance(chosen, dict):
                    return chosen.get("sha256_before"), chosen.get("bytes_before")
    except Exception:
        pass
    return None, None


def compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    canonical = json.dumps(entry_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _quarantine_corrupt_tail(log_path: str, bad_line: str, tz_name: str | None = None) -> None:
    try:
        corrupt_path = os.path.join(os.path.dirname(log_path), "audit_corrupt.jsonl")
        ts = now_local(tz_name).isoformat(timespec="seconds")
        with open(corrupt_path, "a", encoding="utf-8") as cf:
            cf.write(json.dumps({"quarantined_at": ts, "raw": bad_line}) + "\n")
    except Exception:
        pass


def _read_tail_hash_from_file(path: str) -> str | None:
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        return None
    try:
        with open(path, "rb") as bf:
            bf.seek(0, os.SEEK_END)
            end_pos = bf.tell()
            read_len = min(end_pos, 16384)
            bf.seek(end_pos - read_len)
            tail_lines = bf.read(read_len).decode("utf-8", errors="replace").splitlines()
        for raw_ln in reversed(tail_lines):
            s_ln = raw_ln.strip()
            if not s_ln:
                continue
            obj = json.loads(s_ln)
            if isinstance(obj, dict):
                h = obj.get("hash") or obj.get("entry_hash")
                if isinstance(h, str) and len(h) == 64:
                    return h
    except Exception:
        return None
    return None


def _read_and_heal_tail_hash(log_path: str, *, tz_name: str | None = None) -> tuple[str, bool]:
    if not os.path.isfile(log_path) or os.path.getsize(log_path) == 0:
        baks = sorted(glob.glob(f"{log_path}.*.bak"))
        if baks:
            bak_h = _read_tail_hash_from_file(baks[-1])
            if bak_h:
                return bak_h, True
        return GENESIS_HASH, False

    with open(log_path, "a+b") as lf:
        lf.seek(0, os.SEEK_END)
        end_pos = lf.tell()
        seek_pos = max(0, end_pos - 16384)
        lf.seek(seek_pos)
        lines = lf.read().splitlines(keepends=True)
        bytes_to_trim = 0
        found_hash: str | None = None
        for raw_line in reversed(lines):
            stripped = raw_line.decode("utf-8", errors="replace").strip()
            if not stripped:
                bytes_to_trim += len(raw_line)
                continue
            try:
                obj = json.loads(stripped)
                h = str(obj.get("hash") or obj.get("entry_hash") or "")
                if len(h) == 64:
                    found_hash = h
                    break
            except json.JSONDecodeError:
                pass
            _quarantine_corrupt_tail(log_path, stripped, tz_name=tz_name)
            bytes_to_trim += len(raw_line)
        if bytes_to_trim > 0:
            lf.seek(max(0, end_pos - bytes_to_trim))
            lf.truncate()
            lf.flush()
    if found_hash:
        return found_hash, False
    baks = sorted(glob.glob(f"{log_path}.*.bak"))
    if baks:
        bak_h = _read_tail_hash_from_file(baks[-1])
        if bak_h:
            return bak_h, True
    return GENESIS_HASH, False


def append_locked_audit_entry(
    log_path: str,
    entry_core: dict[str, Any],
    *,
    tz_name: str | None = None,
) -> dict[str, Any]:
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    lock_file_path = f"{log_path}.lock"
    max_bytes = int(facade_attr("MAX_AUDIT_LOG_BYTES", MAX_AUDIT_LOG_BYTES))
    max_baks = int(facade_attr("MAX_BAK_SEGMENTS", MAX_BAK_SEGMENTS))
    hash_fn = facade_attr("compute_entry_hash", compute_entry_hash)
    with open(lock_file_path, "a+", encoding="utf-8") as lock_fd:
        with exclusive_file_lock(lock_fd):
            prev_hash, from_bak = _read_and_heal_tail_hash(log_path, tz_name=tz_name)
            rotated_now = False
            if os.path.isfile(log_path) and os.path.getsize(log_path) >= max_bytes:
                stamp = now_local(tz_name).strftime("%Y%m%dT%H%M%S_%f")
                bak_path = f"{log_path}.{stamp}.bak"
                try:
                    os.replace(log_path, bak_path)
                    rotated_now = True
                    baks = sorted(glob.glob(f"{log_path}.*.bak"))
                    while len(baks) > max_baks:
                        oldest = baks.pop(0)
                        try:
                            os.remove(oldest)
                        except OSError:
                            pass
                except OSError:
                    pass

            record = dict(entry_core)
            if rotated_now or from_bak:
                record["rotated_checkpoint"] = True
            record["prev_hash"] = prev_hash or GENESIS_HASH
            digest = hash_fn(record)
            record["hash"] = digest
            record["entry_hash"] = digest
            with open(log_path, "a", encoding="utf-8") as lf:
                lf.write(json.dumps(record, ensure_ascii=False) + "\n")
                lf.flush()
            return record


def _atomic_stamp_state_cache_date(path: str, today_iso: str) -> None:
    try:
        with open(path, "r", encoding="utf-8") as f:
            txt = f.read()
        updated = re.sub(
            r"(\*\*Last Updated:\*\*\s*)\d{4}-\d{2}-\d{2}",
            rf"\g<1>{today_iso}",
            txt,
            count=1,
        )
        if updated != txt:
            tmp_p = f"{path}.{os.getpid()}.tmp"
            with open(tmp_p, "w", encoding="utf-8") as tf:
                tf.write(updated)
            os.replace(tmp_p, path)
    except OSError:
        pass


def apply_conv_reads_decay_and_evict(
    data: dict[str, Any],
    *,
    now_ts: datetime,
    conv_id: str,
    ancestor_conv_ids: tuple[str, ...] = (),
) -> None:
    """Decay stale non-sticky taints (>24h) and enforce bounded sticky (128) + clean (32) LRU caps."""
    conv_map = data.setdefault("conv_reads", {})
    prune_inactive_conv_reads(data, now_dt=now_ts, inactive_days=14, active_conv_id=conv_id)
    decay_cutoff = now_ts - timedelta(hours=24)
    for old_cid, old_meta in conv_map.items():
        if old_cid == conv_id or not isinstance(old_meta, dict):
            continue
        old_taints = old_meta.get("taint_sources") or []
        if not old_taints:
            continue
        ref_dt = _parse_iso_local_ts(old_meta.get("tainted_at") or old_meta.get("updated_at"), now_ts.tzinfo)
        if ref_dt is not None and ref_dt < decay_cutoff:
            kept_t = [t for t in old_taints if t == "INJECTION_DETECTED_IN_RESPONSE"]
            old_meta["taint_sources"] = kept_t
            if not kept_t:
                old_meta.pop("tainted_at", None)
                old_meta.pop("taint_user_input_sha256", None)
                old_meta.pop("taint_inherited", None)
    if len(conv_map) <= MAX_CONV_READS:
        return
    _overflow_frozen, base_protected = _conv_read_protected_state(data, now_ts)
    protected_ids = set(base_protected) | set(ancestor_conv_ids)
    sticky_cands: list[tuple[datetime, str]] = []
    evict_cands: list[tuple[datetime, str]] = []
    for k_cid, k_meta in conv_map.items():
        k_dt = (
            max(
                (
                    dt
                    for dt in (
                        _parse_iso_local_ts(k_meta.get("updated_at"), now_ts.tzinfo),
                        _parse_iso_local_ts(k_meta.get("last_code_mut_ts"), now_ts.tzinfo),
                        _parse_iso_local_ts(k_meta.get("tainted_at"), now_ts.tzinfo),
                    )
                    if dt is not None
                ),
                default=datetime.min.replace(tzinfo=now_ts.tzinfo),
            )
            if isinstance(k_meta, dict)
            else datetime.min.replace(tzinfo=now_ts.tzinfo)
        )
        if isinstance(k_meta, dict) and (
            "INJECTION_DETECTED_IN_RESPONSE" in (k_meta.get("taint_sources") or ())
            or (k_meta.get("taint_sources") and k_dt >= decay_cutoff)
        ):
            sticky_cands.append((k_dt, k_cid))
            continue
        if k_cid == conv_id or k_cid in protected_ids:
            continue
        if isinstance(k_meta, dict) and k_meta.get("state_reconciled") is False:
            continue
        evict_cands.append((k_dt, k_cid))
    sticky_cands.sort(key=lambda item: item[0])
    sticky_excess = len(sticky_cands) - 128
    for _, ev_sid in sticky_cands:
        if sticky_excess <= 0:
            break
        if ev_sid == conv_id or ev_sid in protected_ids:
            continue
        if conv_map.pop(ev_sid, None) is not None:
            sticky_excess -= 1
    evict_cands.sort(key=lambda item: item[0])
    non_sticky_budget = MAX_CONV_READS - 1 if conv_id not in conv_map else MAX_CONV_READS
    non_sticky_total = sum(
        1
        for k_meta in conv_map.values()
        if not (isinstance(k_meta, dict) and "INJECTION_DETECTED_IN_RESPONSE" in (k_meta.get("taint_sources") or ()))
    )
    while non_sticky_total > non_sticky_budget and evict_cands:
        _, ev_cid = evict_cands.pop(0)
        if conv_map.pop(ev_cid, None) is not None:
            non_sticky_total -= 1
