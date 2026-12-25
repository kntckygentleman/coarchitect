"""Zero-daemon stdlib XSS-escaped HTML Workspace Cockpit renderer."""

from __future__ import annotations

import argparse
import html
import json
import os
from pathlib import Path
import time
from typing import Any

from core_hooks import now_local, resolve_manifest_path
from kernel.security_and_locks import _is_staged_reply_active

from .chain_and_adr import _verify_single_log
from .common import _atomic_write_text, _read_json_safe, _ws_root
from .friction_miner import collect_friction_report


def _esc(val: Any) -> str:
    return html.escape(str("" if val is None else val), quote=True)


def _safe_json_attr(obj: Any) -> str:
    return _esc(json.dumps(obj, ensure_ascii=False))


def _badge(label: str, tone: str) -> str:
    color_var = {
        "ok": "var(--success)",
        "warn": "var(--warning)",
        "err": "var(--error)",
    }.get(tone, "var(--muted-foreground)")
    return (
        f'<span class="badge" style="border-color: {color_var}; color: {color_var};">{_esc(label)}</span>'
    )


def _copy_btn(cmd_text: str, label: str) -> str:
    esc_cmd = _esc(cmd_text)
    return f'<button type="button" data-copy="{esc_cmd}" class="copy-btn">{_esc(label)}</button>'


def collect_cockpit_data(workspace_root: str | None = None, *, days: int = 7) -> dict[str, Any]:
    t0 = time.perf_counter()
    ws_root = workspace_root or _ws_root()
    ws_name = os.path.basename(ws_root.rstrip("/")) or "coarchitect"
    log_p = os.path.join(ws_root, "state", "audit_log.jsonl")
    chain_rep = _verify_single_log(log_p, ws_name)

    turn0_files = (
        "SYSTEM_PROMPT.md",
        ".agents/rules/human-voice.md",
        ".agents/rules/state-hydration.md",
        "state/operator_profile.md",
        "state/routing_matrix.md",
        "state/active_sprint.md",
    )
    total_chars = 0
    file_tokens: list[dict[str, Any]] = []
    for rel in turn0_files:
        fp = Path(ws_root) / rel
        if fp.is_file():
            chars = len(fp.read_text(encoding="utf-8", errors="replace"))
            total_chars += chars
            file_tokens.append({"file": rel, "chars": chars, "est_tokens": max(1, round(chars / 4))})

    sprint_items: list[str] = []
    sprint_p = Path(ws_root) / "state" / "active_sprint.md"
    if sprint_p.is_file():
        for ln in sprint_p.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if s.startswith(("- ", "1. ", "2. ", "3. ")):
                sprint_items.append(s)

    manifest = _read_json_safe(resolve_manifest_path(ws_root), {})
    staged_replies = manifest.get("staged_replies") if isinstance(manifest.get("staged_replies"), dict) else {}
    friction = collect_friction_report(days=days, workspace_root=ws_root)

    return {
        "generated_at": now_local().isoformat(timespec="seconds"),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "workspace": ws_name,
        "chain": chain_rep,
        "turn0_tokens": round(total_chars / 4),
        "turn0_files": file_tokens,
        "active_sprint": sprint_items,
        "staged_replies": staged_replies,
        "friction": friction,
    }


def render_cockpit_html(data: dict[str, Any]) -> str:
    """Render standalone self-contained XSS-escaped HTML Cockpit using semantic CSS variables."""
    chain = data.get("chain") or {}
    chain_ok = chain.get("status") == "OK"
    friction = data.get("friction") or {}
    raw_sr = data.get("staged_replies")
    staged_replies: dict[str, Any] = raw_sr if isinstance(raw_sr, dict) else {}

    sprint_html = "".join(
        f'<li class="row-item text-xs">{_esc(it)}</li>'
        for it in (data.get("active_sprint") or [])
    ) or '<li class="text-xs muted">Active sprint queue is clear.</li>'

    tok_rows = "".join(
        f'<tr class="row-border text-xs">'
        f'<td class="py-2 pr-3 font-mono">{_esc(r.get("file"))}</td>'
        f'<td class="py-2 pr-3 tabular-nums">{_esc(r.get("chars", 0))}</td>'
        f'<td class="py-2 tabular-nums">~{_esc(r.get("est_tokens", 0))}</td></tr>'
        for r in (data.get("turn0_files") or [])
    ) or '<tr><td colspan="3" class="py-2 text-xs muted">No Turn-0 files detected.</td></tr>'

    now_dt = now_local()
    active_rpls = [
        (rid, meta)
        for rid, meta in sorted(staged_replies.items())
        if isinstance(meta, dict) and _is_staged_reply_active(meta, now_dt)
    ]
    rpl_html = "".join(
        f'<div class="flex flex-wrap items-center justify-between gap-2 row-item text-xs">'
        f'<div><span class="font-mono font-semibold">{_esc(rid)}</span> '
        f'<span class="muted">{_esc(str(meta.get("ts") or "")[:16])}</span></div>'
        f'<div class="flex gap-2">{_copy_btn(f"send {rid}", "Copy ID")}'
        f'{_copy_btn(f"python3 .agents/scripts/audit_log.py epistemic --drop-reply {rid}", "Copy Drop")}</div></div>'
        for rid, meta in active_rpls
    ) or '<div class="text-xs muted">No active staged replies.</div>'

    incs = friction.get("unacked_security_incidents") or []
    inc_html = "".join(
        f'<li class="row-item text-xs font-mono">{_esc(src)}</li>'
        for src in incs
    ) or '<li class="text-xs muted">Zero unacknowledged security incidents.</li>'

    fric_rows = "".join(
        f'<tr class="row-border text-xs">'
        f'<td class="py-2 pr-3 font-mono">{_esc(b.get("gate_id"))}</td>'
        f'<td class="py-2 pr-3 tabular-nums">{_esc(b.get("count"))}</td>'
        f'<td class="py-2 muted">{_esc(b.get("remediation"))}</td></tr>'
        for b in (friction.get("top_pre_tool_blocks") or [])
    ) or '<tr><td colspan="3" class="py-2 text-xs muted">Zero PreToolUse blocks in window.</td></tr>'

    err_rows = "".join(
        f'<li class="row-item text-xs flex justify-between gap-2">'
        f'<span class="font-mono">{_esc(e.get("signature"))}</span>'
        f'<span class="tabular-nums muted">{_esc(e.get("count"))}x</span></li>'
        for e in (friction.get("top_tool_errors") or [])
    ) or '<li class="text-xs muted">Zero tool errors in window.</li>'

    payload_meta = _safe_json_attr(
        {"generated_at": data.get("generated_at"), "tainted": friction.get("tainted_sessions_count", 0)}
    )
    gen_ts = _esc(data.get("generated_at"))
    win_days = _esc(friction.get("window_days", 7))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Workspace Cockpit</title>
  <style>
    :root {{ --background: #ffffff; --foreground: #111827; --card: #f9fafb; --border: #e5e7eb; --primary: #1f2937; --primary-foreground: #ffffff; --muted-foreground: #6b7280; --success: #15803d; --warning: #b45309; --error: #b91c1c; }}
    @media (prefers-color-scheme: dark) {{ :root {{ --background: #0f172a; --foreground: #f1f5f9; --card: #1e293b; --border: #334155; --primary: #e2e8f0; --primary-foreground: #0f172a; --muted-foreground: #94a3b8; --success: #4ade80; --warning: #fbbf24; --error: #f87171; }} }}
    body {{ background: var(--background); color: var(--foreground); font-family: ui-sans-serif, system-ui, sans-serif; margin: 0; padding: 16px; }}
    .max-w-5xl {{ max-width: 64rem; margin: 0 auto; }} .space-y-4 > * + * {{ margin-top: 1rem; }} .space-y-2 > * + * {{ margin-top: 0.5rem; }}
    .hidden {{ display: none !important; }} .flex {{ display: flex; }} .flex-wrap {{ flex-wrap: wrap; }} .items-center {{ align-items: center; }} .justify-between {{ justify-content: space-between; }}
    .gap-1 {{ gap: 0.25rem; }} .gap-2 {{ gap: 0.5rem; }} .gap-3 {{ gap: 0.75rem; }} .grid {{ display: grid; gap: 0.75rem; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); }}
    .p-3 {{ padding: 0.75rem; }} .p-4 {{ padding: 1rem; }} .px-2 {{ padding-left: 0.5rem; padding-right: 0.5rem; }} .px-3 {{ padding-left: 0.75rem; padding-right: 0.75rem; }} .py-1 {{ padding-top: 0.25rem; padding-bottom: 0.25rem; }} .py-1\\.5 {{ padding-top: 0.375rem; padding-bottom: 0.375rem; }} .py-2 {{ padding-top: 0.5rem; padding-bottom: 0.5rem; }} .py-0\\.5 {{ padding-top: 0.125rem; padding-bottom: 0.125rem; }} .pr-3 {{ padding-right: 0.75rem; }} .pb-2 {{ padding-bottom: 0.5rem; }} .pb-3 {{ padding-bottom: 0.75rem; }} .mb-2 {{ margin-bottom: 0.5rem; }}
    .rounded {{ border-radius: 0.375rem; }} .border {{ border: 1px solid var(--border); }} .border-b {{ border-bottom: 1px solid var(--border); }}
    .bg-card {{ background: var(--card); }} .text-xs {{ font-size: 0.75rem; }} .text-sm {{ font-size: 0.875rem; }} .text-base {{ font-size: 1rem; }} .font-semibold {{ font-weight: 600; }} .font-medium {{ font-weight: 500; }} .font-mono {{ font-family: ui-monospace, SFMono-Regular, monospace; }} .tabular-nums {{ font-variant-numeric: tabular-nums; }}
    .overflow-x-auto {{ overflow-x: auto; }} .w-full {{ width: 100%; }} .text-left {{ text-align: left; }} .border-collapse {{ border-collapse: collapse; }}
    button {{ cursor: pointer; background: var(--card); color: var(--foreground); border: 1px solid var(--border); }} button.active-tab {{ background: var(--primary); color: var(--primary-foreground); }}
    .badge {{ display: inline-flex; align-items: center; padding: 0.125rem 0.5rem; border-radius: 0.375rem; border: 1px solid var(--border); font-size: 0.75rem; font-weight: 500; }}
    .copy-btn {{ padding: 0.25rem 0.5rem; border-radius: 0.375rem; font-size: 0.75rem; background: var(--background); color: var(--foreground); border: 1px solid var(--border); }}
    .copy-btn:hover {{ opacity: 0.8; }}
    .row-item {{ padding: 0.375rem 0; border-bottom: 1px solid var(--border); }} .row-item:last-child {{ border-bottom: 0; }}
    .row-border {{ border-bottom: 1px solid var(--border); }}
    .tab-bar {{ display: flex; gap: 0.25rem; overflow-x: auto; white-space: nowrap; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }}
    .page-head {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 0.5rem; padding-bottom: 0.75rem; border-bottom: 1px solid var(--border); }}
    ul {{ list-style: none; padding: 0; margin: 0; }} .muted {{ color: var(--muted-foreground); }}
  </style>
</head>
<body data-meta="{payload_meta}">
  <div class="max-w-5xl space-y-4">
    <header class="page-head">
      <div>
        <h1 class="text-base font-semibold">Co-Architect Cockpit: {_esc(data.get("workspace"))}</h1>
        <p class="text-xs muted">Generated {gen_ts} | {_esc(data.get("elapsed_ms", 0))} ms</p>
      </div>
      <div class="flex flex-wrap gap-2">
        {_badge("Chain OK" if chain_ok else "Chain ALERT", "ok" if chain_ok else "err")}
        {_badge(f"Incidents: {len(incs)}", "ok" if not incs else "warn")}
      </div>
    </header>

    <nav class="tab-bar" role="tablist">
      <button type="button" data-tab="overview" class="tab-btn active-tab px-3 py-1.5 rounded text-xs font-medium">Overview</button>
      <button type="button" data-tab="chain" class="tab-btn px-3 py-1.5 rounded text-xs font-medium">Chain &amp; Budget</button>
      <button type="button" data-tab="epistemic" class="tab-btn px-3 py-1.5 rounded text-xs font-medium">Epistemic &amp; Replies</button>
      <button type="button" data-tab="friction" class="tab-btn px-3 py-1.5 rounded text-xs font-medium">{win_days}-Day Friction</button>
    </nav>

    <section id="tab-overview" class="tab-panel space-y-4">
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div class="p-3 rounded border bg-card"><div class="text-xs muted">Turn-0 Budget</div><div class="text-sm font-semibold tabular-nums">~{_esc(data.get("turn0_tokens", 0))}</div></div>
        <div class="p-3 rounded border bg-card"><div class="text-xs muted">Verified Entries</div><div class="text-sm font-semibold tabular-nums">{_esc(chain.get("verified_entries", 0))}</div></div>
        <div class="p-3 rounded border bg-card"><div class="text-xs muted">Tainted Sessions</div><div class="text-sm font-semibold tabular-nums">{_esc(friction.get("tainted_sessions_count", 0))}</div></div>
        <div class="p-3 rounded border bg-card"><div class="text-xs muted">Staged Replies</div><div class="text-sm font-semibold tabular-nums">{_esc(len(active_rpls))}</div></div>
      </div>
      <div class="p-4 rounded border bg-card space-y-2"><h2 class="text-sm font-semibold">Active Sprint</h2><ul>{sprint_html}</ul></div>
    </section>

    <section id="tab-chain" class="tab-panel hidden">
      <div class="p-4 rounded border bg-card overflow-x-auto">
        <table class="w-full text-left border-collapse">
          <thead><tr class="border-b text-xs muted"><th class="py-2 pr-3">File</th><th class="py-2 pr-3">Chars</th><th class="py-2">Est Tokens</th></tr></thead>
          <tbody>{tok_rows}</tbody>
        </table>
      </div>
    </section>

    <section id="tab-epistemic" class="tab-panel hidden space-y-4">
      <div class="p-4 rounded border bg-card space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2 class="text-sm font-semibold">Security Incidents</h2>
          <div class="flex gap-2">
            {_copy_btn("python3 .agents/scripts/audit_log.py epistemic --ack-incidents", "Copy ack-incidents")}
            {_copy_btn("python3 .agents/scripts/audit_log.py clear-taint --before-days 7 --prune-conv-reads", "Copy prune-stale")}
          </div>
        </div>
        <ul>{inc_html}</ul>
      </div>
      <div class="p-4 rounded border bg-card space-y-2">
        <h2 class="text-sm font-semibold">Staged Outbound Replies</h2>
        {rpl_html}
      </div>
    </section>

    <section id="tab-friction" class="tab-panel hidden space-y-4">
      <div class="p-4 rounded border bg-card overflow-x-auto">
        <h2 class="text-sm font-semibold mb-2">Top PreToolUse Blocks ({win_days}d)</h2>
        <table class="w-full text-left border-collapse"><thead><tr class="border-b text-xs muted"><th class="py-2 pr-3">Gate</th><th class="py-2 pr-3">Count</th><th class="py-2">Remediation</th></tr></thead><tbody>{fric_rows}</tbody></table>
      </div>
      <div class="p-4 rounded border bg-card space-y-2">
        <h2 class="text-sm font-semibold">Top Tool Errors ({win_days}d)</h2>
        <ul>{err_rows}</ul>
      </div>
    </section>
  </div>
  <script>
    (function() {{
      const tabs = document.querySelectorAll('.tab-btn');
      const panels = document.querySelectorAll('.tab-panel');
      tabs.forEach(btn => btn.addEventListener('click', () => {{
        const target = 'tab-' + btn.getAttribute('data-tab');
        panels.forEach(p => p.classList.toggle('hidden', p.id !== target));
        tabs.forEach(b => b.classList.toggle('active-tab', b === btn));
      }}));
      function fallbackCopy(text) {{
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        let ok = false;
        try {{ ok = document.execCommand('copy'); }} catch (_e) {{ ok = false; }}
        document.body.removeChild(ta);
        return ok;
      }}
      document.querySelectorAll('.copy-btn').forEach(btn => btn.addEventListener('click', () => {{
        const text = btn.getAttribute('data-copy') || '';
        const orig = btn.textContent;
        const flash = (msg) => {{ btn.textContent = msg; setTimeout(() => {{ btn.textContent = orig; }}, 1200); }};
        if (navigator.clipboard && navigator.clipboard.writeText) {{
          navigator.clipboard.writeText(text).then(() => flash('Copied')).catch(() => flash(fallbackCopy(text) ? 'Copied' : 'Copy failed'));
        }} else {{
          flash(fallbackCopy(text) ? 'Copied' : 'Copy failed');
        }}
      }}));
    }})();
  </script>
</body>
</html>
"""


def cmd_cockpit(args: argparse.Namespace) -> int:
    data = collect_cockpit_data(days=int(getattr(args, "days", 7)))
    fmt = getattr(args, "format", "html")
    if fmt == "json":
        out = json.dumps(data, indent=2)
    elif fmt == "markdown":
        out = (
            f"# WORKSPACE COCKPIT ({data['workspace']})\n"
            f"- Chain: `{data['chain'].get('status')}` ({data['chain'].get('verified_entries', 0)} entries)\n"
            f"- Turn-0 Est Tokens: `~{data['turn0_tokens']}`\n"
            f"- Tainted Sessions: `{data['friction'].get('tainted_sessions_count', 0)}`\n"
        )
    else:
        out = render_cockpit_html(data)
    out_path = getattr(args, "out", None)
    if out_path:
        _atomic_write_text(out_path, out)
    else:
        print(out, end="" if out.endswith("\n") else "\n")
    return 0
