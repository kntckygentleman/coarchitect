"""Atomic fcntl.flock monotonic sequence and file-claim lease allocator (Python 3.9 stdlib only)."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
import json
import os
import threading
import time
from typing import Any, Iterator


@dataclass(frozen=True)
class FileLeaseResult:
    """Outcome of attempting to acquire or renew an exclusive file lease."""

    acquired: bool
    code: str
    resource: str
    owner_id: str
    lease_id: str | None
    current_owner: str | None
    expires_at: float | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_resource(resource_path: str) -> str:
    cleaned = os.path.normpath(resource_path.strip()).replace("\\", "/")
    if not cleaned or cleaned == ".":
        raise ValueError("resource_path must not be empty")
    return cleaned


class LeaseKeeper:
    """Process-safe monotonic ID and file-claim lease keeper backed by fcntl.flock."""

    def __init__(self, state_dir: str | os.PathLike[str]) -> None:
        self.state_dir = os.fspath(state_dir)
        os.makedirs(self.state_dir, exist_ok=True)
        self._lock_path = os.path.join(self.state_dir, ".lease_keeper.lock")
        self._state_path = os.path.join(self.state_dir, "lease_state.json")

    def _empty_state(self) -> dict[str, Any]:
        return {"sequences": {}, "leases": {}, "lease_seq": 0}

    @contextmanager
    def _locked_state(self, *, write_back: bool = True) -> Iterator[dict[str, Any]]:
        lock_mode = fcntl.LOCK_EX if write_back else fcntl.LOCK_SH
        with open(self._lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), lock_mode)
            try:
                if os.path.isfile(self._state_path):
                    with open(self._state_path, "r", encoding="utf-8") as sf:
                        state = json.load(sf)
                    if not isinstance(state, dict):
                        state = self._empty_state()
                else:
                    state = self._empty_state()
                state.setdefault("sequences", {})
                state.setdefault("leases", {})
                state.setdefault("lease_seq", 0)

                yield state

                if write_back:
                    tid = threading.get_ident()
                    tmp_path = f"{self._state_path}.tmp.{os.getpid()}.{tid}"
                    with open(tmp_path, "w", encoding="utf-8") as tf:
                        json.dump(state, tf, indent=2, sort_keys=True)
                        tf.write("\n")
                        tf.flush()
                        os.fsync(tf.fileno())
                    os.replace(tmp_path, self._state_path)
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def allocate_seq(self, namespace: str = "default") -> int:
        """Atomically allocate the next monotonic 1-based sequence number in namespace."""
        ns = namespace.strip()
        if not ns:
            raise ValueError("namespace must not be empty")
        with self._locked_state(write_back=True) as state:
            seqs = state["sequences"]
            next_val = int(seqs.get(ns, 0)) + 1
            seqs[ns] = next_val
            return next_val

    def allocate_id(self, namespace: str, prefix: str = "", width: int = 4) -> str:
        """Atomically allocate a formatted unique ID (e.g. patch-0001)."""
        seq = self.allocate_seq(namespace)
        return f"{prefix}{seq:0{width}d}"

    def allocate_ledger_row_id(self, ledger_name: str = "edits") -> int:
        """Atomically allocate a monotonic ledger row number."""
        name = ledger_name.strip()
        if not name:
            raise ValueError("ledger_name must not be empty")
        return self.allocate_seq(f"ledger:{name}")

    def acquire_file_lease(
        self,
        resource_path: str,
        owner_id: str,
        ttl_seconds: float = 300.0,
        now: float | None = None,
    ) -> FileLeaseResult:
        """Atomically acquire or renew an exclusive claim lease on resource_path."""
        norm_res = _normalize_resource(resource_path)
        owner = owner_id.strip()
        if not owner:
            raise ValueError("owner_id must not be empty")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")

        ts = time.time() if now is None else float(now)
        with self._locked_state(write_back=True) as state:
            leases = state["leases"]
            existing = leases.get(norm_res)
            if isinstance(existing, dict) and float(existing.get("expires_at", 0.0)) <= ts:
                del leases[norm_res]
                existing = None

            if isinstance(existing, dict):
                cur_owner = str(existing.get("owner_id") or "")
                cur_exp = float(existing.get("expires_at", 0.0))
                if cur_owner != owner:
                    return FileLeaseResult(
                        acquired=False,
                        code="LEASE_CONFLICT",
                        resource=norm_res,
                        owner_id=owner,
                        lease_id=None,
                        current_owner=cur_owner,
                        expires_at=cur_exp,
                    )
                new_exp = ts + ttl_seconds
                existing["expires_at"] = new_exp
                return FileLeaseResult(
                    acquired=True,
                    code="LEASE_RENEWED",
                    resource=norm_res,
                    owner_id=owner,
                    lease_id=str(existing.get("lease_id") or ""),
                    current_owner=owner,
                    expires_at=new_exp,
                )

            lease_seq = int(state.get("lease_seq", 0)) + 1
            state["lease_seq"] = lease_seq
            lease_id = f"lease-{lease_seq:06d}"
            new_exp = ts + ttl_seconds
            leases[norm_res] = {
                "lease_id": lease_id,
                "owner_id": owner,
                "acquired_at": ts,
                "expires_at": new_exp,
            }
            return FileLeaseResult(
                acquired=True,
                code="LEASE_ACQUIRED",
                resource=norm_res,
                owner_id=owner,
                lease_id=lease_id,
                current_owner=owner,
                expires_at=new_exp,
            )

    def release_file_lease(self, resource_path: str, owner_id: str) -> bool:
        """Release an existing lease iff owner_id matches the current holder."""
        norm_res = _normalize_resource(resource_path)
        owner = owner_id.strip()
        if not owner:
            raise ValueError("owner_id must not be empty")
        with self._locked_state(write_back=True) as state:
            leases = state["leases"]
            existing = leases.get(norm_res)
            if isinstance(existing, dict) and str(existing.get("owner_id") or "") == owner:
                del leases[norm_res]
                return True
            return False

    def list_active_leases(self, now: float | None = None) -> dict[str, dict[str, Any]]:
        """Return currently active (non-expired) leases keyed by resource path."""
        ts = time.time() if now is None else float(now)
        with self._locked_state(write_back=False) as state:
            active: dict[str, dict[str, Any]] = {}
            for res, info in (state.get("leases") or {}).items():
                if isinstance(info, dict) and float(info.get("expires_at", 0.0)) > ts:
                    active[str(res)] = dict(info)
            return active
