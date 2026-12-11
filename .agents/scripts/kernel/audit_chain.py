"""Tamper-evident SHA-256 audit log chain, rotation, healing, and pre-hash cache helpers."""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
from typing import Any

from .constants import (
    GENESIS_HASH,
    MAX_AUDIT_LOG_BYTES,
    MAX_BAK_SEGMENTS,
    exclusive_file_lock,
    facade_attr,
    now_local,
)
from .security_and_locks import file_sha256_and_size


def _load_epistemic_manifest(manifest_path: str) -> dict[str, Any]:
    if not os.path.isfile(manifest_path):
        return {}
    try:
        with open(manifest_path, "r", encoding="utf-8") as mf:
            data = json.load(mf)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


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
            tmp_p = f"{path}.tmp"
            with open(tmp_p, "w", encoding="utf-8") as tf:
                tf.write(updated)
            os.replace(tmp_p, path)
    except OSError:
        pass
