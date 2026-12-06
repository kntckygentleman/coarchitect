#!/usr/bin/env python3
"""Portable slot-tiered skill, worker, and critic scaffolder for Co-Architect."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

_SCRIPTS_DIR = Path(__file__).resolve().parents[3] / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from core_hooks import (  # noqa: E402
    bold_colon_bullet_violation,
    lint_markdown_slop,
    resolve_workspace_root,
)

WORKSPACE_ROOT = Path(resolve_workspace_root(__file__))
REGISTRY_PATH = WORKSPACE_ROOT / "state" / "model_registry.json"
DEFAULT_SLOTS = (
    "slot_0_mechanical",
    "slot_1_workhorse",
    "slot_2_engineer",
    "slot_3_architect",
    "slot_qc_independent",
)
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}$")


def load_valid_slots() -> set[str]:
    if REGISTRY_PATH.exists():
        try:
            reg = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
            slots = reg.get("slots")
            if isinstance(slots, dict) and slots:
                return set(slots.keys())
        except Exception:
            pass
    return set(DEFAULT_SLOTS)


def render_skill_markdown(
    *,
    name: str,
    kind: str,
    slot: str,
    purpose: str,
    notebook_id: str = "",
) -> str:
    description = " ".join(purpose.split()).strip()
    if len(description) < 12:
        raise ValueError("Purpose description must be at least 12 characters.")
    title = name.replace("-", " ").title()

    ssot_line = (
        f"Verify state against bound vault or SSOT target `{notebook_id}` before proposing structural edits."
        if notebook_id
        else "Read active `ssot/` or local workspace config in the current session before editing shared state."
    )

    if kind == "worker":
        execution_steps = (
            f"1. Dispatch noisy raw parsing or repetitive CLI execution to a disposable `{slot}` worker.\n"
            "2. Strip formatting bloat and return a structured summary under 200 words or valid JSON.\n"
            f"3. {ssot_line}\n"
            "4. Close or terminate finished worker contexts immediately so scratch payloads never accumulate.\n"
        )
    elif kind == "critic":
        execution_steps = (
            f"1. Run cleanly inside an anonymized sandbox or `slot_1_workhorse` / `{slot}` blind review context.\n"
            "2. Strip author identifiers, prior chat history, and local filesystem paths from the prompt.\n"
            "3. Inspect only the assigned 1-to-2 failure lenses and cap replies at 125 words in plain prose.\n"
            "4. Return `NO_CHANGES_REQUIRED` cleanly when no material vulnerability or defect is triggered.\n"
        )
    else:
        execution_steps = (
            f"1. Execute routine logic at the `{slot}` tier (`Model: \"inherit\"` inside matching parent tiers).\n"
            f"2. {ssot_line}\n"
            "3. Guard external mutations and irreversible actions through `.agents/scripts/workspace_hooks.py` checks.\n"
            "4. Keep command outputs bounded and log key architectural decisions via `audit_log.py`.\n"
        )

    return (
        "---\n"
        f"name: {name}\n"
        f"description: {description}\n"
        "---\n\n"
        f"# {title}\n\n"
        f"{description}\n\n"
        "## Operational Contract\n\n"
        f"{execution_steps}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Scaffold a validated portable Co-Architect skill")
    parser.add_argument("--name", required=True, help="Kebab-case skill slug (e.g. inbox-digest)")
    parser.add_argument("--kind", choices=("skill", "worker", "critic"), default="skill")
    parser.add_argument("--slot", default="slot_1_workhorse", help="Target tier from state/model_registry.json")
    parser.add_argument("--purpose", required=True, help="Plain-English one-sentence purpose")
    parser.add_argument("--notebook-id", default="", help="Optional SSOT / Vault identifier")
    parser.add_argument("--dry-run", action="store_true", help="Validate and print rendered SKILL.md without writing")
    parser.add_argument("--force", action="store_true", help="Overwrite an existing SKILL.md")
    args = parser.parse_args()

    if not SLUG_RE.fullmatch(args.name):
        sys.stderr.write("Error: --name must be kebab-case ASCII (2-49 chars, [a-z0-9-]).\n")
        sys.exit(1)

    valid_slots = load_valid_slots()
    if args.slot not in valid_slots:
        sys.stderr.write(f"Error: invalid --slot '{args.slot}'. Valid: {sorted(valid_slots)}\n")
        sys.exit(1)

    rendered = render_skill_markdown(
        name=args.name,
        kind=args.kind,
        slot=args.slot,
        purpose=args.purpose,
        notebook_id=args.notebook_id.strip(),
    )

    target_path = WORKSPACE_ROOT / ".agents" / "skills" / args.name / "SKILL.md"
    slop_err = lint_markdown_slop(str(target_path), rendered)
    if slop_err:
        sys.stderr.write(f"Error (Markdown anti-slop gate): {slop_err}\n")
        sys.exit(1)
    density_err = bold_colon_bullet_violation(rendered)
    if density_err:
        sys.stderr.write(f"Error (Bold-colon bullet gate): {density_err}\n")
        sys.exit(1)

    if args.dry_run:
        print(rendered)
        return

    if target_path.exists() and not args.force:
        sys.stderr.write(f"Error: {target_path} already exists (pass --force to overwrite).\n")
        sys.exit(1)

    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(rendered, encoding="utf-8")
    print(json.dumps({"ok": True, "path": str(target_path), "slot": args.slot, "kind": args.kind}))


if __name__ == "__main__":
    main()
