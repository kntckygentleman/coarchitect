"""Portable SQLite FTS5 episodic indexing and BM25 search (stdlib-only, cross-platform)."""

from __future__ import annotations

import argparse
import glob
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
from typing import Any

from core_hooks import exclusive_file_lock, file_sha256_and_size, now_local

from .common import _memory_index_db, _ordered_segments, _ws_root

_ADR_LINE_RE = re.compile(r"^- `(ADR-\d{4})`\s*\((\d{4}-\d{2}-\d{2})\)\s*(?:\[([^\]]+)\]\s*)?\*\*([^*]+)\*\*\s*(.*)$")


def _fts_source_specs(workspace_root: str) -> list[tuple[str, str, str, str]]:
    """Collect (abs_path, workspace, doc_type, rel_label) across local workspace documents."""
    ws_name = os.path.basename(workspace_root.rstrip("/")) or "coarchitect"
    specs: list[tuple[str, str, str, str]] = []
    base_log = os.path.join(workspace_root, "state", "audit_log.jsonl")
    for seg_p in _ordered_segments(base_log):
        if os.path.isfile(seg_p):
            specs.append((seg_p, ws_name, "audit_event", os.path.relpath(seg_p, workspace_root).replace("\\", "/")))

    for md_p in sorted(glob.glob(os.path.join(workspace_root, "state", "*.md"))):
        base = os.path.basename(md_p)
        doc_t = "adr" if base == "archive_decisions.md" else "state_md"
        specs.append((md_p, ws_name, doc_t, os.path.relpath(md_p, workspace_root).replace("\\", "/")))

    for md_p in sorted(glob.glob(os.path.join(workspace_root, "state", "archive", "*.md"))):
        base = os.path.basename(md_p)
        doc_t = "adr" if base == "decisions_overflow.md" else "archive_md"
        specs.append((md_p, ws_name, doc_t, os.path.relpath(md_p, workspace_root).replace("\\", "/")))

    for folder, doc_t in (("ssot", "state_md"), ("blueprints", "doctrine_md"), ("docs", "doctrine_md")):
        for md_p in sorted(glob.glob(os.path.join(workspace_root, folder, "*.md"))):
            specs.append((md_p, ws_name, doc_t, os.path.relpath(md_p, workspace_root).replace("\\", "/")))
    return specs


def _chunk_markdown_for_fts(
    abs_path: str,
    ws: str,
    doc_type: str,
    rel_label: str,
) -> list[tuple[str, str, str, str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str, str, str, str]] = []
    with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.read().splitlines()
    if not lines:
        return rows

    date_m = re.search(r"\*\*Last Updated:\*\*\s*(\d{4}-\d{2}-\d{2})", "\n".join(lines[:5]))
    doc_ts = date_m.group(1) if date_m else ""
    cur_title = os.path.basename(abs_path)
    cur_start = 1
    cur_buf: list[str] = []

    def _flush(end_title: str, start_ln: int, buf: list[str]) -> None:
        text = "\n".join(buf).strip()
        if not text:
            return
        rows.append((f"{rel_label}#L{start_ln}", ws, doc_type, rel_label, f"L{start_ln}", doc_ts, end_title, text))

    for idx, ln in enumerate(lines, start=1):
        if ln.startswith("## "):
            _flush(cur_title, cur_start, cur_buf)
            cur_title = ln.lstrip("# ").strip() or os.path.basename(abs_path)
            cur_start = idx
            cur_buf = [ln]
        else:
            cur_buf.append(ln)
    _flush(cur_title, cur_start, cur_buf)
    return rows


def _extract_rows_for_fts(
    abs_path: str,
    ws: str,
    doc_type: str,
    rel_label: str,
) -> list[tuple[str, str, str, str, str, str, str, str]]:
    if doc_type == "audit_event":
        rows: list[tuple[str, str, str, str, str, str, str, str]] = []
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, raw in enumerate(f, start=1):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                seq = rec.get("seq", idx)
                ts_s = str(rec.get("ts") or "")
                cat = str(rec.get("category") or "")
                tool = str(rec.get("tool") or "")
                target = str(rec.get("target") or "")
                summary = str(rec.get("summary") or "")
                status = str(rec.get("status") or "")
                rows.append((
                    f"{rel_label}:{seq}",
                    ws,
                    "audit_event",
                    rel_label,
                    f"seq:{seq}",
                    ts_s,
                    f"{cat} {tool} {os.path.basename(target)}".strip(),
                    f"{summary} | target={target} | status={status}",
                ))
        return rows

    if doc_type == "adr":
        rows = []
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
        cur_id = ""
        cur_date = ""
        cur_title = ""
        cur_parts: list[str] = []

        def _flush_adr() -> None:
            if not cur_id:
                return
            rows.append((
                cur_id,
                ws,
                "adr",
                rel_label,
                cur_id,
                cur_date,
                f"{cur_id}: {cur_title}",
                " ".join(cur_parts).strip(),
            ))

        for ln in lines:
            m = _ADR_LINE_RE.match(ln)
            if m:
                _flush_adr()
                cur_id = m.group(1)
                cur_date = m.group(2)
                cur_title = m.group(4).strip().rstrip(".")
                cur_parts = [m.group(5).strip()] if m.group(5).strip() else []
            elif cur_id and ln.strip() and not ln.startswith("<!--"):
                cur_parts.append(ln.strip())
            elif cur_id and not ln.strip():
                _flush_adr()
                cur_id = ""
        _flush_adr()
        return rows

    return _chunk_markdown_for_fts(abs_path, ws, doc_type, rel_label)


def build_or_update_fts_index(
    db_path: str | None = None,
    *,
    workspace_root: str | None = None,
    rebuild: bool = False,
) -> dict[str, Any]:
    """Incrementally index audit logs, ADRs, SSOT, blueprints, and docs into SQLite FTS5."""
    ws_root = workspace_root or _ws_root()
    resolved_db = db_path or _memory_index_db(ws_root)
    t0 = time.perf_counter()
    os.makedirs(os.path.dirname(resolved_db), exist_ok=True)
    lock_p = f"{resolved_db}.lock"
    with open(lock_p, "a+", encoding="utf-8") as lf:
        with exclusive_file_lock(lf):
            if rebuild:
                for cand in (resolved_db, f"{resolved_db}-wal", f"{resolved_db}-shm"):
                    if os.path.isfile(cand):
                        os.remove(cand)
            conn = sqlite3.connect(resolved_db, timeout=15.0)
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS memory_sources ("
                    "source_key TEXT PRIMARY KEY, "
                    "sha256 TEXT NOT NULL, "
                    "mtime_ns INTEGER NOT NULL, "
                    "row_count INTEGER NOT NULL, "
                    "indexed_at TEXT NOT NULL)"
                )
                conn.execute(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5("
                    "doc_id UNINDEXED, "
                    "workspace, "
                    "doc_type, "
                    "source_path UNINDEXED, "
                    "seq_or_line UNINDEXED, "
                    "timestamp UNINDEXED, "
                    "title, "
                    "content, "
                    "tokenize='porter unicode61')"
                )

                specs = _fts_source_specs(ws_root)
                active_keys = {rel for _, _, _, rel in specs}
                existing_meta = {
                    row[0]: (row[1], int(row[2]), int(row[3]))
                    for row in conn.execute("SELECT source_key, sha256, mtime_ns, row_count FROM memory_sources")
                }

                removed_files = 0
                for old_key in set(existing_meta) - active_keys:
                    conn.execute("DELETE FROM memory_fts WHERE source_path = ?", (old_key,))
                    conn.execute("DELETE FROM memory_sources WHERE source_key = ?", (old_key,))
                    removed_files += 1

                now_iso = now_local().isoformat(timespec="seconds")
                files_reindexed = 0
                files_skipped = 0
                rows_written = 0

                for abs_p, ws, doc_type, rel_label in specs:
                    try:
                        st = os.stat(abs_p)
                    except OSError:
                        continue
                    prev = existing_meta.get(rel_label)
                    if prev and prev[1] == st.st_mtime_ns:
                        files_skipped += 1
                        continue
                    sha_f, _ = file_sha256_and_size(abs_p)
                    sha_val = sha_f or ""
                    if prev and prev[0] == sha_val:
                        conn.execute(
                            "UPDATE memory_sources SET mtime_ns = ?, indexed_at = ? WHERE source_key = ?",
                            (st.st_mtime_ns, now_iso, rel_label),
                        )
                        files_skipped += 1
                        continue

                    rows = _extract_rows_for_fts(abs_p, ws, doc_type, rel_label)
                    conn.execute("DELETE FROM memory_fts WHERE source_path = ?", (rel_label,))
                    if rows:
                        conn.executemany(
                            "INSERT INTO memory_fts (doc_id, workspace, doc_type, source_path, seq_or_line, timestamp, title, content) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            rows,
                        )
                    conn.execute(
                        "INSERT OR REPLACE INTO memory_sources (source_key, sha256, mtime_ns, row_count, indexed_at) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (rel_label, sha_val, st.st_mtime_ns, len(rows), now_iso),
                    )
                    files_reindexed += 1
                    rows_written += len(rows)

                conn.commit()
                total_docs = int(conn.execute("SELECT COUNT(*) FROM memory_fts").fetchone()[0])
                total_sources = int(conn.execute("SELECT COUNT(*) FROM memory_sources").fetchone()[0])
            finally:
                conn.close()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "status": "OK",
        "db_path": resolved_db,
        "rebuild": rebuild,
        "total_docs": total_docs,
        "total_sources": total_sources,
        "files_reindexed": files_reindexed,
        "files_skipped": files_skipped,
        "files_removed": removed_files,
        "rows_written": rows_written,
        "elapsed_ms": elapsed_ms,
    }


def _sanitize_fts_query(raw_query: str, *, use_or: bool = False) -> str:
    tokens = re.findall(r"[A-Za-z0-9_]+", raw_query or "")
    if not tokens:
        return ""
    joiner = " OR " if use_or else " "
    return joiner.join(f'"{t}"' for t in tokens)


def cmd_index(args: argparse.Namespace) -> int:
    res = build_or_update_fts_index(rebuild=bool(getattr(args, "rebuild", False)))
    if getattr(args, "format", "json") == "json":
        print(json.dumps(res, indent=2))
    else:
        print(
            f"FTS5 Index {res['status']}: {res['total_docs']} docs across {res['total_sources']} sources "
            f"(reindexed={res['files_reindexed']}, skipped={res['files_skipped']}, {res['elapsed_ms']} ms)."
        )
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    ws_root = _ws_root()
    db_path = _memory_index_db(ws_root)
    if not os.path.isfile(db_path):
        build_or_update_fts_index(db_path, workspace_root=ws_root)
    fts_expr = _sanitize_fts_query(args.query, use_or=bool(getattr(args, "use_or", False)))
    if not fts_expr:
        sys.stderr.write("Error: query must contain at least one searchable word or token.\n")
        return 1

    where_clauses = ["memory_fts MATCH ?"]
    params: list[Any] = [fts_expr]
    if getattr(args, "doc_type", None):
        where_clauses.append("doc_type = ?")
        params.append(args.doc_type)
    params.append(max(1, min(100, int(getattr(args, "limit", 10)))))

    sql = (
        "SELECT doc_id, workspace, doc_type, source_path, seq_or_line, timestamp, title, "
        "snippet(memory_fts, 7, '>>', '<<', '...', 24) AS excerpt, "
        "round(bm25(memory_fts, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 4.0, 1.0), 4) AS score "
        f"FROM memory_fts WHERE {' AND '.join(where_clauses)} "
        "ORDER BY score ASC LIMIT ?"
    )
    uri_path = Path(db_path).resolve().as_uri() + "?mode=ro"
    t0 = time.perf_counter()
    conn = sqlite3.connect(uri_path, uri=True, timeout=5.0)
    try:
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()
    query_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    hits = [
        {
            "doc_id": r[0],
            "workspace": r[1],
            "doc_type": r[2],
            "source_path": r[3],
            "seq_or_line": r[4],
            "timestamp": r[5],
            "title": r[6],
            "excerpt": r[7],
            "bm25": r[8],
        }
        for r in rows
    ]
    if getattr(args, "format", "markdown") == "json":
        print(
            json.dumps(
                {
                    "query": args.query,
                    "fts_expr": fts_expr,
                    "hit_count": len(hits),
                    "query_elapsed_ms": query_ms,
                    "hits": hits,
                },
                indent=2,
            )
        )
        return 0

    print(f"# FTS5 MEMORY SEARCH: `{args.query}` ({len(hits)} hit(s) in {query_ms} ms)")
    if not hits:
        print("- Zero matching records found.")
        return 0
    for idx, h in enumerate(hits, start=1):
        ts_tag = f" `{h['timestamp'][:10]}`" if h["timestamp"] else ""
        print(
            f"{idx}. [{h['doc_type']}] `{h['source_path']}` "
            f"(`{h['seq_or_line']}`{ts_tag}, bm25=`{h['bm25']}`): {h['title']}\n   {h['excerpt']}"
        )
    return 0
