#!/usr/bin/env python3
"""Cross-Platform SHA-256 Provenance, FTS5 Search, Friction, Cockpit, MCP Pins, & Harness CLI.

Thin CLI entrypoint and backward-compatible facade re-exporting `.agents/scripts/audit/`.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from core_hooks import resolve_workspace_root  # noqa: E402

WORKSPACE_ROOT = resolve_workspace_root(__file__)

from audit.chain_and_adr import (  # noqa: E402, F401
    _verify_single_log,
    cmd_changelog,
    cmd_query,
    cmd_record_adr,
    cmd_summary,
    cmd_verify,
)
from audit.cockpit_html import (  # noqa: E402, F401
    cmd_cockpit,
    collect_cockpit_data,
    render_cockpit_html,
)
from audit.common import read_all_entries  # noqa: E402, F401
from audit.epistemic_and_tokens import (  # noqa: E402, F401
    cmd_clear_taint,
    cmd_epistemic,
    cmd_tokens,
)
from audit.friction_miner import (  # noqa: E402, F401
    cmd_friction,
    collect_friction_report,
    render_anomaly_markdown,
    render_friction_markdown,
    scan_transcript_anomalies,
)
from audit.fts_index import (  # noqa: E402, F401
    build_or_update_fts_index,
    cmd_index,
    cmd_search,
)
from audit.harness_audit import (  # noqa: E402, F401
    cmd_anti_wirehead,
    cmd_harness_audit,
)
from audit.mcp_pins import (  # noqa: E402, F401
    cmd_mcp_pins,
    verify_mcp_tool_pins,
    write_mcp_tool_pins,
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Co-Architect Provenance, ADR, Epistemic, & Harness Audit CLI",
        allow_abbrev=False,
    )
    sub = p.add_subparsers(dest="subcmd", required=True)

    sub.add_parser("verify", help="Verify SHA-256 hash chain in state/audit_log.jsonl", allow_abbrev=False)

    s_sum = sub.add_parser("summary", help="Summarize recent audit activity", allow_abbrev=False)
    s_sum.add_argument("--days", type=int, default=14)

    s_qry = sub.add_parser("query", help="Query signal entries from audit_log.jsonl", allow_abbrev=False)
    s_qry.add_argument("--limit", type=int, default=25)
    s_qry.add_argument("--category", default="")
    s_qry.add_argument("--include-reads", action="store_true")

    s_chg = sub.add_parser("changelog", help="Render Keep-a-Changelog view from provenance events", allow_abbrev=False)
    s_chg.add_argument("--days", type=int, default=14)

    s_adr = sub.add_parser("record-adr", help="Record an Architectural Decision Record", allow_abbrev=False)
    s_adr.add_argument("--title", required=True)
    s_adr.add_argument("--context", default="")
    s_adr.add_argument("--decision", required=True)
    s_adr.add_argument("--consequences", required=True)
    s_adr.add_argument("--status", default="ACCEPTED")

    s_adr2 = sub.add_parser("adr", help="Alias for record-adr", allow_abbrev=False)
    s_adr2.add_argument("--title", required=True)
    s_adr2.add_argument("--context", default="")
    s_adr2.add_argument("--summary", required=True)
    s_adr2.add_argument("--consequence", default="")
    s_adr2.add_argument("--status", default="COMPLETED")

    s_epi = sub.add_parser("epistemic", help="Check state caps, persona congruence, and security manifest", allow_abbrev=False)
    s_epi.add_argument("--check", action="store_true")
    s_epi.add_argument("--clear-taint", action="store_true")
    s_epi.add_argument("--ack-incidents", action="store_true")
    s_epi.add_argument("--drop-reply", default="")
    s_epi.add_argument("--ack-builds", action="store_true")

    sub.add_parser("tokens", help="Measure Turn-0 token budget and 7-day subagent slot telemetry", allow_abbrev=False)

    s_ct = sub.add_parser("clear-taint", help="Prune stale non-injection taint_sources and inactive conv_reads", allow_abbrev=False)
    s_ct.add_argument("--before-days", type=int, default=7)
    s_ct.add_argument("--prune-conv-reads", action="store_true")

    s_idx = sub.add_parser("index", help="Build or update local SQLite FTS5 episodic search index", allow_abbrev=False)
    s_idx.add_argument("--rebuild", action="store_true")
    s_idx.add_argument("--format", choices=("json", "text"), default="json")

    s_srch = sub.add_parser("search", help="Search indexed audit logs, ADRs, SSOT, and docs via BM25 FTS5", allow_abbrev=False)
    s_srch.add_argument("query")
    s_srch.add_argument("--type", dest="doc_type", choices=("audit_event", "adr", "archive_md", "state_md", "doctrine_md"))
    s_srch.add_argument("--or", dest="use_or", action="store_true")
    s_srch.add_argument("--limit", type=int, default=10)
    s_srch.add_argument("--format", choices=("markdown", "json"), default="markdown")

    s_fr = sub.add_parser("friction", help="Mine top PreToolUse blocks, errors, Stop vetoes, voice lint, or Stage 0 anomalies", allow_abbrev=False)
    s_fr.add_argument("--days", type=int, default=7)
    s_fr.add_argument("--anomalies", action="store_true", help="Run Stage 0 pure-Python anomaly precheck and emit Doorbell incident cards")
    s_fr.add_argument("--denial-threshold", type=int, default=3, help="Root-tree boundary denial threshold for --anomalies")
    s_fr.add_argument("--hook-threshold", type=int, default=3, help="Recurring hook friction threshold for --anomalies")
    s_fr.add_argument("--format", choices=("markdown", "json"), default="markdown")

    s_ck = sub.add_parser("cockpit", help="Render standalone XSS-escaped HTML workspace cockpit", allow_abbrev=False)
    s_ck.add_argument("--days", type=int, default=7)
    s_ck.add_argument("--format", choices=("html", "json", "markdown"), default="html")
    s_ck.add_argument("--out", default=None)

    s_mp = sub.add_parser("mcp-pins", help="Verify or refresh SHA-256 pins for local MCP tool JSON schemas", allow_abbrev=False)
    s_mp.add_argument("--refresh", action="store_true")
    s_mp.add_argument("--diff", action="store_true")
    s_mp.add_argument("--server", action="append", default=[])
    s_mp.add_argument("--mcp-root", default=None)
    s_mp.add_argument("--pins-path", default=None)
    s_mp.add_argument("--check", action="store_true")
    s_mp.add_argument("--format", choices=("markdown", "json"), default="markdown")

    s_ha = sub.add_parser("harness-audit", help="Verify git, hook, script, static checks, and anti-slop health", allow_abbrev=False)
    s_ha.add_argument("--check", action="store_true")
    s_ha.add_argument("--format", choices=("markdown", "json"), default="markdown")

    s_aw = sub.add_parser("anti-wirehead", help="Audit test integrity, HEAD ratchets, and AST mutants", allow_abbrev=False)
    s_aw.add_argument("--mutate", action="store_true")
    s_aw.add_argument("--max-mutants", type=int, default=24)
    s_aw.add_argument("--days", type=int, default=7)
    s_aw.add_argument("--write-status", action="store_true")
    s_aw.add_argument("--format", choices=("markdown", "json"), default="markdown")
    s_aw.add_argument("--check", action="store_true")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    dispatch = {
        "verify": cmd_verify,
        "summary": cmd_summary,
        "query": cmd_query,
        "changelog": cmd_changelog,
        "record-adr": cmd_record_adr,
        "adr": cmd_record_adr,
        "epistemic": cmd_epistemic,
        "tokens": cmd_tokens,
        "clear-taint": cmd_clear_taint,
        "index": cmd_index,
        "search": cmd_search,
        "friction": cmd_friction,
        "cockpit": cmd_cockpit,
        "mcp-pins": cmd_mcp_pins,
        "harness-audit": cmd_harness_audit,
        "anti-wirehead": cmd_anti_wirehead,
    }
    return dispatch[args.subcmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
