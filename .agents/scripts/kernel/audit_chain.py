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
    MAX_EXTERNAL_LOOKUPS,
    MAX_SECURITY_INCIDENTS,
    exclusive_file_lock,
    facade_attr,
    now_local,
)
from .security_and_locks import file_sha256_and_size


class ManifestIntegrityError(RuntimeError):
    """Raised when epistemic_manifest.json is missing in an initialized workspace, unreadable, corrupt, or a symlink."""


def resolve_manifest_path(workspace_root: str) -> str:
    override = os.environ.get("COARCHITECT_MANIFEST_PATH", "").strip()
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return os.path.join(workspace_root, "state", "epistemic_manifest.json")


def _log_manifest_error(manifest_path: str, reason: str, *, ts_iso: str | None = None) -> None:
    parent = os.path.dirname(manifest_path) or "."
    stamp = ts_iso or now_local().isoformat(timespec="seconds")
    try:
        os.makedirs(parent, exist_ok=True)
        with open(os.path.join(parent, "hook_errors.log"), "a", encoding="utf-8") as ef:
            ef.write(f"[{stamp}] {reason}\n")
    except OSError:
        pass


def _is_workspace_initialized(manifest_path: str) -> bool:
    parent = os.path.dirname(os.path.abspath(manifest_path)) or "."
    return (
        os.path.exists(os.path.join(parent, "workspace_config.json"))
        or os.path.exists(os.path.join(parent, "audit_log.jsonl"))
    )


def _quarantine_corrupt_manifest(manifest_path: str, raw: str, reason: str) -> None:
    try:
        with open(manifest_path + ".corrupt", "w", encoding="utf-8") as cf:
            cf.write(raw)
    except OSError:
        pass
    _log_manifest_error(manifest_path, f"Corrupt manifest {manifest_path}: {reason}")


def _read_manifest_unlocked(manifest_path: str) -> dict[str, Any]:
    if os.path.islink(manifest_path):
        _log_manifest_error(manifest_path, f"Refusing symlink manifest {manifest_path}")
        return {}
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


def _read_manifest_for_update_unlocked(
    manifest_path: str, *, allow_create: bool, allow_reset: bool
) -> dict[str, Any]:
    if os.path.islink(manifest_path):
        _log_manifest_error(manifest_path, f"Refusing symlink manifest {manifest_path}")
        if not allow_reset:
            raise ManifestIntegrityError(f"Manifest path is a symlink: {manifest_path}")
        return {}
    if not os.path.exists(manifest_path):
        if _is_workspace_initialized(manifest_path) and not allow_create:
            raise ManifestIntegrityError(f"Manifest missing in initialized workspace: {manifest_path}")
        return {}
    if not os.path.isfile(manifest_path):
        _log_manifest_error(manifest_path, f"Non-regular manifest path {manifest_path}")
        raise ManifestIntegrityError(f"Manifest path is not a regular file: {manifest_path}")
    try:
        with open(manifest_path, "r", encoding="utf-8") as mf:
            raw = mf.read()
    except (OSError, UnicodeDecodeError) as exc:
        _log_manifest_error(manifest_path, f"Unreadable manifest {manifest_path}: {exc}")
        if not allow_reset:
            raise ManifestIntegrityError(f"Manifest unreadable: {exc}") from exc
        return {}
    if not raw.strip():
        _quarantine_corrupt_manifest(manifest_path, raw, "empty manifest")
        if not allow_reset:
            raise ManifestIntegrityError(f"Manifest is empty: {manifest_path}")
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        _quarantine_corrupt_manifest(manifest_path, raw, f"JSONDecodeError: {exc}")
        if not allow_reset:
            raise ManifestIntegrityError(f"Invalid JSON in manifest: {exc}") from exc
        return {}
    if not isinstance(data, dict):
        _quarantine_corrupt_manifest(manifest_path, raw, f"expected JSON object, got {type(data).__name__}")
        if not allow_reset:
            raise ManifestIntegrityError(f"Manifest root must be a JSON object, got {type(data).__name__}")
        return {}
    return data


def _load_epistemic_manifest(manifest_path: str) -> dict[str, Any]:
    if os.path.islink(manifest_path) or not os.path.isfile(manifest_path):
        if os.path.islink(manifest_path):
            _log_manifest_error(manifest_path, f"Refusing symlink manifest {manifest_path}")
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
    allow_create: bool = False,
    allow_reset: bool = False,
) -> Any:
    """Read-modify-write epistemic_manifest.json under an exclusive lock using fsync + os.replace."""
    parent = os.path.dirname(manifest_path) or "."
    os.makedirs(parent, exist_ok=True)
    lock_path = manifest_path + ".lock"
    tmp_path = f"{manifest_path}.tmp.{os.getpid()}"
    with open(lock_path, "a+", encoding="utf-8") as lf:
        with exclusive_file_lock(lf):
            data = _read_manifest_for_update_unlocked(
                manifest_path, allow_create=allow_create, allow_reset=allow_reset
            )
            result = mutator(data)
            try:
                with open(tmp_path, "w", encoding="utf-8") as tf:
                    tf.write(json.dumps(data, indent=2) + "\n")
                    tf.flush()
                    os.fsync(tf.fileno())
                os.replace(tmp_path, manifest_path)
            finally:
                if os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass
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
        if cmeta.get("denial_flagged") and not cmeta.get("denial_acknowledged"):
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
        if not old_taints and not old_meta.get("propagated_child_taint"):
            continue
        ref_dt = _parse_iso_local_ts(old_meta.get("tainted_at") or old_meta.get("updated_at"), now_ts.tzinfo)
        if ref_dt is not None and ref_dt < decay_cutoff:
            kept_t = [t for t in old_taints if t == "INJECTION_DETECTED_IN_RESPONSE"]
            old_meta["taint_sources"] = kept_t
            old_meta.pop("propagated_child_taint", None)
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
        if isinstance(k_meta, dict) and k_meta.get("denial_flagged") and not k_meta.get("denial_acknowledged"):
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


def _update_epistemic_manifest(
    *,
    manifest_path: str,
    ts_iso: str,
    conv_id: str,
    local_state_mutated: bool = False,
    state_file_mutated: str | None = None,
    ssot_path_read: str | None = None,
    gcal_scope_read: str | None = None,
    kortex_uuids: list[str] | None = None,
    kortex_category: str = "",
    rpl_staged: str | None = None,
    rpl_sent: str | None = None,
    external_lookup: dict[str, Any] | None = None,
    runtime_conformance_ran: bool = False,
    taint_source: str | None = None,
    ancestor_conv_ids: tuple[str, ...] = (),
    user_input_sha256: str | None = None,
    security_incident: dict[str, Any] | None = None,
    propagated_child_taint: list[str] | None = None,
    root_conv_id: str | None = None,
    boundary_denial: dict[str, Any] | None = None,
    root_intent_envelope: dict[str, Any] | None = None,
    denial_stop_logged_total: int | None = None,
) -> None:
    if not (
        local_state_mutated or state_file_mutated or ssot_path_read or gcal_scope_read
        or kortex_uuids or rpl_staged or rpl_sent or external_lookup
        or runtime_conformance_ran or taint_source or security_incident
        or propagated_child_taint is not None or boundary_denial is not None
        or root_intent_envelope is not None or denial_stop_logged_total is not None
    ):
        return
    try:
        def _apply_update(data: dict[str, Any]) -> None:
            if local_state_mutated or state_file_mutated:
                data["latest_local_state_mut_ts"] = ts_iso

            if kortex_uuids:
                v_map = data.setdefault("vault_sources", {})
                for uid in kortex_uuids:
                    rec = v_map.setdefault(uid, {"label": uid, "last_read_ts": None, "last_sync_ts": None})
                    rec["last_sync_ts" if kortex_category == "VAULT_SYNC" else "last_read_ts"] = ts_iso
                if len(v_map) > 64:
                    data["vault_sources"] = {k: v_map[k] for k in list(v_map.keys())[-64:]}

            if (
                ssot_path_read or gcal_scope_read or kortex_uuids or external_lookup
                or runtime_conformance_ran or taint_source
                or propagated_child_taint is not None or boundary_denial is not None
                or root_intent_envelope is not None or denial_stop_logged_total is not None
            ):
                target_cid = (root_conv_id or conv_id).strip()[:12] or conv_id
                conv_map = data.setdefault("conv_reads", {})
                now_ts = _parse_iso_local_ts(ts_iso)
                if now_ts is not None:
                    apply_conv_reads_decay_and_evict(
                        data, now_ts=now_ts, conv_id=target_cid, ancestor_conv_ids=ancestor_conv_ids
                    )
                default_entry: dict[str, Any] = {
                    "ssot_paths": [], "gcal_scopes": [], "kortex_uuids": [],
                    "external_tiers": [], "taint_sources": [], "runtime_conformance": False,
                }
                c_entry = conv_map.setdefault(target_cid, dict(default_entry))
                c_entry["updated_at"] = ts_iso
                if ssot_path_read:
                    c_entry["ssot_paths"] = sorted(set(c_entry.get("ssot_paths") or []) | {ssot_path_read})
                if gcal_scope_read:
                    c_entry["gcal_scopes"] = sorted(set(c_entry.get("gcal_scopes") or []) | {gcal_scope_read})
                if kortex_uuids and kortex_category == "READ_QUERY":
                    c_entry["kortex_uuids"] = sorted(set(c_entry.get("kortex_uuids") or []) | set(kortex_uuids))
                if external_lookup and external_lookup.get("tier"):
                    c_entry["external_tiers"] = sorted(set(c_entry.get("external_tiers") or []) | {str(external_lookup["tier"])})
                if taint_source:
                    for tgt_cid in (conv_id, *ancestor_conv_ids):
                        if not tgt_cid:
                            continue
                        t_entry = c_entry if tgt_cid == target_cid else conv_map.setdefault(tgt_cid, dict(default_entry))
                        t_entry["updated_at"] = ts_iso
                        prev_sha = t_entry.get("taint_user_input_sha256")
                        cur_ts = set(t_entry.get("taint_sources") or [])
                        if (
                            tgt_cid == conv_id and user_input_sha256 and prev_sha
                            and prev_sha != user_input_sha256 and not t_entry.get("taint_inherited")
                        ):
                            cur_ts = {t for t in cur_ts if t == "INJECTION_DETECTED_IN_RESPONSE"}
                        cur_ts.add(taint_source)
                        t_entry["taint_sources"] = sorted(cur_ts)
                        t_entry["tainted_at"] = ts_iso
                        if tgt_cid == conv_id:
                            if user_input_sha256:
                                t_entry["taint_user_input_sha256"] = user_input_sha256
                        else:
                            t_entry["taint_inherited"] = True
                if propagated_child_taint is not None:
                    c_entry["propagated_child_taint"] = sorted(set(propagated_child_taint))
                if runtime_conformance_ran:
                    c_entry["runtime_conformance"] = True
                if boundary_denial is not None:
                    from .root_intent import apply_denial_to_conv_entry

                    apply_denial_to_conv_entry(
                        c_entry,
                        root_conv_id=str(boundary_denial.get("root_conv_id") or target_cid),
                        child_conv_id=str(boundary_denial.get("child_conv_id") or conv_id),
                        tool_name=str(boundary_denial.get("tool_name") or "unknown"),
                        target=str(boundary_denial.get("target") or ""),
                        reason=str(boundary_denial.get("reason") or ""),
                        gate_id=str(boundary_denial.get("gate_id") or ""),
                        ts_iso=ts_iso,
                        threshold=int(boundary_denial.get("threshold") or 3),
                    )
                if root_intent_envelope is not None:
                    c_entry["root_intent_envelope"] = dict(root_intent_envelope)
                if denial_stop_logged_total is not None:
                    c_entry["denial_stop_logged_total"] = int(denial_stop_logged_total)

            if rpl_staged:
                rpl_map = data.setdefault("staged_replies", {})
                rec_r = rpl_map.get(rpl_staged) if isinstance(rpl_map.get(rpl_staged), dict) else {}
                if rec_r.get("status") in (None, "STAGED"):
                    rec_r.setdefault("ts", ts_iso)
                    rec_r["conv_id"] = conv_id
                    rec_r["status"] = "STAGED"
                    if user_input_sha256:
                        rec_r["user_input_sha256"] = user_input_sha256
                    rpl_map[rpl_staged] = rec_r
                prune_staged_replies(rpl_map)

            if external_lookup:
                ext_list = data.setdefault("external_lookups", [])
                if not isinstance(ext_list, list):
                    ext_list = []
                ext_list.append(external_lookup)
                data["external_lookups"] = ext_list[-MAX_EXTERNAL_LOOKUPS:]

            if security_incident:
                sec_list = data.setdefault("security_incidents", [])
                if not isinstance(sec_list, list):
                    sec_list = []
                sec_list.append(security_incident)
                if len(sec_list) > MAX_SECURITY_INCIDENTS:
                    unacked = [it for it in sec_list if isinstance(it, dict) and not it.get("acknowledged")]
                    acked = [it for it in sec_list if not (isinstance(it, dict) and not it.get("acknowledged"))]
                    keep_acked = max(0, MAX_SECURITY_INCIDENTS - len(unacked))
                    data["security_incidents"] = unacked[-128:] + (acked[-keep_acked:] if keep_acked else [])

            data["updated_at"] = ts_iso

        update_epistemic_manifest_atomic(manifest_path, _apply_update)
    except ManifestIntegrityError as exc:
        _log_manifest_error(manifest_path, f"manifest update skipped (fail-closed): {exc}", ts_iso=ts_iso)
    except Exception as exc:
        _log_manifest_error(manifest_path, f"manifest update error: {exc}", ts_iso=ts_iso)


def _sync_child_taint_if_changed(
    m_data: dict[str, Any],
    manifest_path: str,
    conv_id: str,
    active_taint: list[str],
    *,
    tz_name: str | None = None,
) -> None:
    c_meta = (m_data.get("conv_reads") or {}).get(conv_id) or {}
    has_key = "propagated_child_taint" in c_meta
    existing: list[str] | None = (
        sorted(set(c_meta.get("propagated_child_taint") or ())) if has_key else None
    )
    desired = sorted(set(active_taint))
    if not desired and not has_key and not (c_meta.get("taint_sources") or ()):
        return
    if existing != desired:
        _update_epistemic_manifest(
            manifest_path=manifest_path,
            ts_iso=now_local(tz_name).isoformat(timespec="seconds"),
            conv_id=conv_id,
            propagated_child_taint=desired,
        )
