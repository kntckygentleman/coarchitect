# Blueprint 01: Executive Chief of Staff

An executive assistant that processes messy emails, texts, and calendar invites without ever leaking credentials or sending an unapproved reply.

## Why Inbox Assistants Fail Without Deterministic Locks

Untrusted incoming emails and text messages routinely carry hidden instructions designed to hijack an AI assistant mid-session. Asking an assistant in prose to ignore suspicious links or pause before clicking Send fails as soon as a long message thread fills the context window. Co-Architect enforces boundaries with Python checks that run before every tool call in under 35 milliseconds.

## Plain-English Control Flow

1. Condense noisy message dumps in a cheap worker first while keeping sender tone intact. Instead of pulling raw HTML emails or fifty chat threads into an expensive flagship model, a disposable fast worker (`slot_0_mechanical`) summarizes incoming messages under 200 words while retaining short tone cues and relationship context so draft replies sound human rather than robotic (slot-based model routing).
2. Lock network and package installs once untrusted messages enter the turn. Whenever incoming texts, emails, or unknown attachments enter context, a session taint lock blocks external `curl`, `wget`, `pip`, `npm`, and shell network calls until the turn ends (`CaMeL` taint).
3. Stage drafts behind a physical two-step approval receipt. When drafting an email or text response, the agent writes the candidate message to a locked queue and prints a unique receipt code (`RPL-xxxxxx`). A hook check physically blocks sending in the same turn, forcing a round-trip pause until you reply with that exact code (or a standalone send/approve confirmation when one draft is pending) on the next turn.
4. Require fresh reads before modifying shared schedules. Any write to a shared family, partner, or executive team calendar triggers an automatic check confirming the agent already inspected current shift and appointment calendars during this exact session, stopping blind double-bookings caused by stale cache data (optimistic concurrency / OCC).
5. Guard sprint focus in a compact state cache. Active commitments sit in a capped status file (`state/active_sprint.md`, 100 lines / 8,000 bytes max) that `PostToolUse` hooks sync automatically into startup hydration rules so side ideas get logged cleanly as one-line notes without derailing scheduled work.
