#!/usr/bin/env python3
"""Portable Passive Provenance & Atomic Multi-File Promotion Gate (Python 3.9+ stdlib).

Provides:
1. Cross-platform file locking (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows)
   and symlink-safe atomic file + directory `fsync` writes.
2. Canonical length-prefixed SHA-256 tree attestation and touched-file CAS promotion
   with automatic rollback on mid-apply write failure.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
from typing import Any, Callable, Iterator
import uuid
from zoneinfo import ZoneInfo

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX path
    msvcrt = None  # type: ignore[assignment]

LOCAL_TZ = ZoneInfo(os.environ.get("COARCHITECT_TIMEZONE", "UTC"))
DEFAULT_IGNORE_NAMES = frozenset(
    {
        ".git",
        "__pycache__",
        ".DS_Store",
        ".iterate_stage",
        "iterate_stage",
        ".venv",
        "venv",
        "node_modules",
    }
)
DEFAULT_EXCLUDE_PREFIXES = ("state/", ".git/")


class LockBusyError(BlockingIOError):
    """Raised when a non-blocking lock acquisition fails due to active contention."""


class BaselineCASConflictError(RuntimeError):
    """Raised when one or more promotion target files drifted after staging baseline."""

    def __init__(self, mismatches: list[dict[str, Any]]) -> None:
        self.mismatches = mismatches
        summary = ", ".join(str(m.get("path")) for m in mismatches[:5])
        super().__init__(f"Touched-file destination CAS conflict ({len(mismatches)}): {summary}")


def now_local(now_dt: datetime | None = None) -> datetime:
    if now_dt is not None:
        return now_dt if now_dt.tzinfo is not None else now_dt.replace(tzinfo=LOCAL_TZ)
    return datetime.now(LOCAL_TZ)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str) -> str | None:
    p = Path(path)
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fsync_dir(dir_path: Path | str) -> None:
    """Flush directory entry metadata on POSIX hosts."""
    if os.name != "posix":
        return
    try:
        dir_fd = os.open(str(dir_path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


@contextmanager
def acquire_file_lock(
    lock_path: Path | str, *, non_blocking: bool = False
) -> Iterator[Any]:
    """Acquire an exclusive cross-platform lock on `lock_path`."""
    lp = Path(lock_path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    fh = lp.open("a+b")
    locked = False
    try:
        if fcntl is not None:
            flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if non_blocking else 0)
            try:
                fcntl.flock(fh.fileno(), flags)
                locked = True
            except OSError as exc:
                raise LockBusyError(f"Lock busy: {lp} ({exc})") from exc
        elif msvcrt is not None:
            fh.seek(0)
            mode = msvcrt.LK_NBLCK if non_blocking else msvcrt.LK_LOCK
            try:
                msvcrt.locking(fh.fileno(), mode, 1)
                locked = True
            except OSError as exc:
                raise LockBusyError(f"Lock busy: {lp} ({exc})") from exc
        yield fh
    finally:
        if locked:
            try:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                elif msvcrt is not None:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        fh.close()


def _resolve_safe_destination(dst: Path, allowed_root: Path | None) -> Path:
    """Verify `dst` does not traverse or land outside `allowed_root` via symlinks."""
    dst_abs = Path(os.path.abspath(str(dst)))
    if allowed_root is not None:
        root_real = Path(allowed_root).resolve()
        try:
            dst_abs.relative_to(Path(os.path.abspath(str(allowed_root))))
        except ValueError as exc:
            raise PermissionError(f"Destination escapes allowed root {root_real}: {dst}") from exc
        cur = dst_abs
        while cur != cur.parent:
            if os.path.lexists(str(cur)):
                st = os.lstat(str(cur))
                if stat.S_ISLNK(st.st_mode):
                    resolved_cur = cur.resolve()
                    if not resolved_cur.is_relative_to(root_real):
                        raise PermissionError(
                            f"Symlink escape blocked ({cur} -> {resolved_cur} outside {root_real})"
                        )
            if cur == Path(os.path.abspath(str(allowed_root))):
                break
            cur = cur.parent
        actual = dst.resolve() if dst.is_symlink() else dst_abs
        if not actual.resolve().is_relative_to(root_real):
            raise PermissionError(f"Resolved destination escapes {root_real}: {actual}")
        return actual

    if os.path.lexists(str(dst_abs)):
        st = os.lstat(str(dst_abs))
        if stat.S_ISLNK(st.st_mode):
            resolved_dst = dst_abs.resolve()
            parent_real = dst_abs.parent.resolve()
            if not resolved_dst.is_relative_to(parent_real):
                raise PermissionError(
                    f"Symlink escape blocked ({dst_abs} -> {resolved_dst} outside {parent_real})"
                )
            return resolved_dst
    return dst_abs


def atomic_write_bytes(
    dst: Path | str,
    data: bytes,
    mode: int = 0o644,
    *,
    allowed_root: Path | str | None = None,
) -> None:
    """Atomically write bytes to `dst` with fsync, mode preservation, and dir fsync."""
    root_p = Path(allowed_root) if allowed_root is not None else None
    actual_dst = _resolve_safe_destination(Path(dst), root_p)
    actual_dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = actual_dst.parent / f".tmp.{os.getpid()}.{uuid.uuid4().hex[:10]}"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.replace(str(tmp_path), str(actual_dst))
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    fsync_dir(actual_dst.parent)


def atomic_write_json(
    dst: Path | str,
    payload: Any,
    mode: int = 0o644,
    *,
    allowed_root: Path | str | None = None,
) -> None:
    raw = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_bytes(dst, raw, mode=mode, allowed_root=allowed_root)


def compute_tree_attestation(
    root: Path | str,
    *,
    exclude_prefixes: tuple[str, ...] = DEFAULT_EXCLUDE_PREFIXES,
    ignore_names: frozenset[str] = DEFAULT_IGNORE_NAMES,
) -> dict[str, Any]:
    """Compute canonical length-prefixed SHA-256 attestation over a directory tree."""
    root_p = Path(root).resolve()
    files_meta: dict[str, dict[str, Any]] = {}
    tree_hasher = hashlib.sha256()
    if not root_p.exists():
        return {"tree_sha256": tree_hasher.hexdigest(), "file_count": 0, "files": files_meta}

    norm_excludes = tuple(p.rstrip("/") for p in exclude_prefixes if p)
    records: list[tuple[str, int, int, str]] = []
    for dirpath, dirnames, filenames in os.walk(root_p):
        dirnames[:] = sorted(d for d in dirnames if d not in ignore_names)
        for fn in sorted(filenames):
            if fn in ignore_names:
                continue
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            rel = full.relative_to(root_p).as_posix()
            if any(rel == pref or rel.startswith(pref + "/") for pref in norm_excludes):
                continue
            st = full.stat()
            exec_bit = 1 if (st.st_mode & 0o111) else 0
            digest = sha256_bytes(full.read_bytes())
            files_meta[rel] = {"sha256": digest, "bytes": int(st.st_size), "exec": exec_bit}
            records.append((rel, exec_bit, int(st.st_size), digest))

    for rel, exec_bit, size, digest in sorted(records, key=lambda item: item[0]):
        line = f"{len(rel)}:{rel}\0{exec_bit}\0{size}\0{digest}\n".encode("utf-8")
        tree_hasher.update(line)

    return {
        "tree_sha256": tree_hasher.hexdigest(),
        "file_count": len(files_meta),
        "files": files_meta,
    }


def compute_rendered_text_attestation(rendered_map: dict[str, str]) -> dict[str, Any]:
    """Compute canonical length-prefixed SHA-256 attestation over rendered text outputs."""
    tree_hasher = hashlib.sha256()
    files_meta: dict[str, dict[str, Any]] = {}
    for rel in sorted(rendered_map.keys()):
        raw = str(rendered_map[rel]).encode("utf-8")
        digest = sha256_bytes(raw)
        files_meta[rel] = {"sha256": digest, "bytes": len(raw), "exec": 0}
        line = f"{len(rel)}:{rel}\x000\x00{len(raw)}\x00{digest}\n".encode("utf-8")
        tree_hasher.update(line)
    return {
        "tree_sha256": tree_hasher.hexdigest(),
        "file_count": len(files_meta),
        "files": files_meta,
    }


def _append_locked_jsonl(log_path: Path, record: dict[str, Any]) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    with open(log_path, "a+b") as fh:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        elif msvcrt is not None:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        try:
            fh.seek(0, os.SEEK_END)
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            elif msvcrt is not None:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    fsync_dir(log_path.parent)


def _log_audit_event(
    audit_log_path: Path | str | None,
    *,
    category: str,
    tool: str,
    target: str,
    summary: str,
    status: str = "OK",
    mutated: bool = True,
    extra: dict[str, Any] | None = None,
) -> None:
    if not audit_log_path:
        return
    lp = Path(audit_log_path)
    ts_iso = now_local().isoformat(timespec="seconds")
    entry: dict[str, Any] = {
        "ts": ts_iso,
        "conv_id": "cli",
        "step_idx": None,
        "category": category,
        "tool": tool,
        "target": target,
        "summary": summary[:220],
        "status": status,
        "mutated": mutated,
    }
    if extra:
        entry.update(extra)
    try:
        from core_hooks import append_locked_audit_entry

        append_locked_audit_entry(str(lp), entry)
    except Exception:
        _append_locked_jsonl(lp, entry)


def _is_mutable_state_path(path: Path) -> bool:
    norm = path.as_posix().replace("\\", "/")
    return "/state/" in norm or norm.startswith("state/")


def _replay_promotion_bundle(bundle_dir: Path, *, allowed_root: Path | None = None) -> list[str]:
    manifest_p = bundle_dir / "manifest.json"
    manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    restored: list[str] = []
    for item in manifest.get("targets", []):
        dst = Path(item["path"])
        if item.get("existed"):
            bak_p = bundle_dir / str(item["backup_file"])
            data = bak_p.read_bytes()
            mode = int(item.get("mode", 0o644))
            atomic_write_bytes(dst, data, mode=mode, allowed_root=allowed_root)
            restored.append(f"restored:{dst}")
        else:
            if dst.is_file() or dst.is_symlink():
                dst.unlink()
                fsync_dir(dst.parent)
                restored.append(f"unlinked:{dst}")
    return restored


def transactional_promote_tree(
    files_to_write: list[dict[str, Any]],
    files_to_delete: list[Path | str],
    *,
    expected_baseline_hashes: dict[str, str | None],
    lock_path: Path | str,
    snapshot_root: Path | str,
    force_cas: bool = False,
    audit_log_path: Path | str | None = None,
    allowed_root: Path | str | None = None,
    on_file_applied: Callable[[int, Path], None] | None = None,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Promote staged writes and deletes with touched-file CAS and automatic rollback on failure."""
    s_root = Path(snapshot_root)
    allowed_p = Path(allowed_root) if allowed_root is not None else None
    now_val = now_local(now_dt)
    promo_id = f"PRM-{uuid.uuid4().hex[:8]}"

    normalized_writes: list[dict[str, Any]] = []
    for item in files_to_write:
        dst = Path(item["dst"])
        src = Path(item["src"]) if item.get("src") is not None else None
        raw_data = item.get("data")
        if raw_data is None:
            if src is None or not src.is_file():
                raise FileNotFoundError(f"Missing promotion source file: {src}")
            raw_data = src.read_bytes()
        mode = item.get("mode")
        if mode is None:
            mode = (src.stat().st_mode & 0o777) if (src is not None and src.exists()) else 0o644
        normalized_writes.append({"dst": dst, "data": raw_data, "mode": int(mode)})

    normalized_deletes = [Path(p) for p in files_to_delete]

    with acquire_file_lock(lock_path):
        mismatches: list[dict[str, Any]] = []
        seen_cas: set[str] = set()
        for target_p in [w["dst"] for w in normalized_writes] + normalized_deletes:
            key_abs = os.path.abspath(str(target_p))
            if key_abs in seen_cas or _is_mutable_state_path(target_p):
                continue
            seen_cas.add(key_abs)
            if key_abs in expected_baseline_hashes:
                expected_sha = expected_baseline_hashes[key_abs]
            elif str(target_p) in expected_baseline_hashes:
                expected_sha = expected_baseline_hashes[str(target_p)]
            else:
                continue
            live_sha = sha256_file(target_p)
            if live_sha != expected_sha:
                mismatches.append(
                    {
                        "path": str(target_p),
                        "expected_sha256": expected_sha,
                        "actual_sha256": live_sha,
                    }
                )

        if mismatches:
            if not force_cas:
                raise BaselineCASConflictError(mismatches)
            _log_audit_event(
                audit_log_path,
                category="CODE_SYSTEM",
                tool="provenance_gate:CAS_OVERRIDE",
                target=str(mismatches[0]["path"]),
                summary=f"CAS_OVERRIDE ({len(mismatches)} file(s)): {json.dumps(mismatches)[:160]}",
                status="OK",
                mutated=True,
                extra={"cas_mismatches": mismatches},
            )

        bundle_dir = s_root / f"promote_{promo_id}"
        bundle_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(bundle_dir, 0o700)

        targets_manifest: list[dict[str, Any]] = []
        seen_targets: set[str] = set()
        idx_counter = 0
        for target_p in [w["dst"] for w in normalized_writes] + normalized_deletes:
            t_key = os.path.abspath(str(target_p))
            if t_key in seen_targets:
                continue
            seen_targets.add(t_key)
            existed = target_p.is_file()
            entry: dict[str, Any] = {"path": str(target_p), "existed": existed}
            if existed:
                pre_bytes = target_p.read_bytes()
                bak_name = f"item_{idx_counter:04d}.bak"
                idx_counter += 1
                atomic_write_bytes(bundle_dir / bak_name, pre_bytes, mode=0o600)
                entry["backup_file"] = bak_name
                entry["mode"] = int(target_p.stat().st_mode & 0o777)
                entry["pre_sha256"] = sha256_bytes(pre_bytes)
            targets_manifest.append(entry)

        atomic_write_json(
            bundle_dir / "manifest.json",
            {
                "id": promo_id,
                "ts": now_val.isoformat(timespec="seconds"),
                "targets": targets_manifest,
            },
            mode=0o600,
        )
        fsync_dir(bundle_dir)
        fsync_dir(s_root)

        written_paths: list[str] = []
        removed_paths: list[str] = []
        try:
            for idx, item in enumerate(normalized_writes):
                dst_p = item["dst"]
                atomic_write_bytes(
                    dst_p, item["data"], mode=item["mode"], allowed_root=allowed_p
                )
                written_paths.append(str(dst_p))
                if on_file_applied is not None:
                    on_file_applied(idx, dst_p)
            for del_p in normalized_deletes:
                if del_p.is_file() or del_p.is_symlink():
                    del_p.unlink()
                    fsync_dir(del_p.parent)
                    removed_paths.append(str(del_p))
        except Exception as exc:
            try:
                _replay_promotion_bundle(bundle_dir, allowed_root=allowed_p)
            finally:
                shutil.rmtree(bundle_dir, ignore_errors=True)
                _log_audit_event(
                    audit_log_path,
                    category="CODE_SYSTEM",
                    tool="provenance_gate:PROMOTE_ROLLBACK",
                    target=str(targets_manifest[0]["path"]) if targets_manifest else "",
                    summary=f"PROMOTE_ROLLBACK ({promo_id}): {type(exc).__name__}: {exc}"[:200],
                    status="ERROR",
                    mutated=False,
                )
            raise

        shutil.rmtree(bundle_dir, ignore_errors=True)
        return {
            "promotion_id": promo_id,
            "written": written_paths,
            "removed": removed_paths,
        }
