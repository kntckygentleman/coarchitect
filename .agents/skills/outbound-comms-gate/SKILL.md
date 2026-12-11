---
name: outbound-comms-gate
description: Isolate untrusted inbox messages inside cheap background workers and stage outbound chat or email drafts behind two-step RPL-xxxxxx approval locks.
---

# Unified Inbox Triage & Two-Step Outbound Gate

Scan unread SMS, chat, or email threads inside disposable workers and prevent same-turn accidental sending.

## Plain-English Mechanism

Reading raw incoming texts or emails exposes an AI session to prompt injection hidden inside messages (`CaMeL` taint). Whenever this workflow inspects an inbox, the Python hook kernel locks external network shells and package installers for the remainder of the turn. Furthermore, the AI can draft an answer (`stage-reply` or `stage-email`), which creates an approval receipt (`RPL-xxxxxx`), but is physically prevented from firing `send-staged` until you explicitly confirm that exact code in the next turn.

## Operating Steps

1. Run raw inbox scans (`python3 .agents/skills/outbound-comms-gate/scripts/outbound_comms_gate.py triage --input <messages.json>`) inside a disposable `slot_0_mechanical` worker so long threads collapse into a brief action digest under 200 words while preserving sender tone and conversational register cues from `voice-sample`.
2. Sample recent outgoing messages (`voice-sample --chat-id <id> --input <messages.json>`) before drafting so tone matches the operator's normal cadence.
3. Stage drafts cleanly (`stage-reply --chat-id <id> --text "..."` or `stage-email --to <addr> --subject "..." --body "..."`), presenting the generated `RPL-xxxxxx` ID verbatim to the operator.
4. Transmit only in a subsequent turn after explicit human confirmation (`send-staged --approval-id <ID>`), where stale-thread timestamp checks abort transmission automatically if the recipient sent a newer message while waiting.
5. Enforce security and anti-slop linting on every draft before staging; never emit direct send commands from a fresh triage worker.
