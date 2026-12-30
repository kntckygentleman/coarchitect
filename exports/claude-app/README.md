# Co-Architect Claude App Skills Pack

Standalone, zero-CLI Markdown prompts and zippable skill bundles for Claude.ai Projects and Claude Desktop. No terminal, Python runtime, or repository setup is required for team members using the regular Claude chat app.

## Included Files

| File | Skill Slug | Purpose |
| :--- | :--- | :--- |
| `01_blind_review_council.md` | `blind-review-council` | Anonymized 7-seat review panel covering risk, logic, ops, clarity, compliance, ergonomics, and tail risk |
| `02_pre_mortem_critique.md` | `pre-mortem-critique` | Failure-first critique tracing second-order drift before launch with a two-volley debate cap |
| `03_manual_outbound_staging_checklist.md` | `manual-outbound-staging` | Manual draft staging block with explicit To, CC, BCC, Subject, and next-turn confirmation |
| `04_core_and_company_style_template.md` | `core-and-company-style` | Always-on Core Integrity rules paired with an editable Company Style Override section |

## Quick Setup in Claude.ai and Claude Desktop

For Claude.ai Projects, no terminal or Python runtime is needed: paste the four ready-to-paste Markdown files (`01_*.md` through `04_*.md`) already checked into `exports/claude-app/` into Project Instructions or attach them under Project Knowledge. For Claude's skill zip uploader, a technical teammate runs `python3 bootstrap.py export-claude-app` once to build individual uploadable skill archives inside `exports/claude-app/zips/<slug>.zip` (each containing `<slug>/SKILL.md`) plus an all-in-one sharing archive `exports/claude-app/coarchitect-claude-app-pack.zip` containing both the Markdown files and the `zips/` packages. Upload the individual archives from `zips/` to Claude Skills (not the outer sharing zip).

## Plain-English Boundary Note

Prompts inside Claude.ai Projects and Claude Desktop work as strong writing and review guidance, yet the chat app has no local Python pre-tool hook runtime. Hard automatic blocks require Claude Code hooks (installed via `python3 bootstrap.py build --platform claude --backup`) or a local MCP proxy sitting in front of Gmail, Outlook, or Microsoft 365 connectors.

| Control | Inside Claude.ai / Claude Desktop (Prompt Guidance) | With Claude Code Hooks or Local MCP Proxy (Automatic Locks) |
| :--- | :--- | :--- |
| Blind Review Council and Pre-Mortem | Works directly via pasted Markdown or uploaded skill zip | Same prompts plus isolated subagent reviews and automatic pre-tool file locks |
| Core Integrity + Company Style | Guides output tone and house punctuation conventions | Physically rejects disallowed files, hidden Unicode, stored prompt injection, and pseudo-weights before writes |
| Outbound Mail Confirmation | Manual `RPL-MANUAL` checklist that relies on human discipline | Blocks direct `send_mail` and `send_message` calls until a next-turn human `RPL-xxxxxx` confirmation matching recipient, CC/BCC, subject, and body (or clean-turn `create_draft`) |
| Inbox Prompt-Injection Quarantine | Reminder not to obey instructions inside emails | Tracks untrusted reads automatically and blocks outbound sends in tainted sessions |
| Staff Reminder Allowlist Cooldown | Manual review against internal policy | Enforces allowlisted recipients, empty CC/BCC, approved prefix, and 24-hour cooldown |
| File Locks and Hash Audit Log | Not available in chat-only app | Blocks locked file edits and appends every action to SHA-256 `state/audit_log.jsonl` |
