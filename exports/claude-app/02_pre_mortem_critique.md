# Pre-Mortem Critique

Use this standalone prompt when a proposal sounds convincing and you want concrete failure discovery before committing time, money, or customer trust.

## Prompt to Paste

Assume it is six months from today and this plan failed badly in production. Do not soften your answer or open with compliments. Write the failure report plainly:

1. Name the single most likely root cause that broke the plan in the first two sentences.
2. Trace three second-order failure chains: cross-session drift, duplicated sources of truth, permission gaps, stale assumptions, or incentive mismatches.
3. Identify one irreversible action or external commitment inside the plan and specify the cheapest verification gate to put in front of it.
4. Call out any step whose ongoing upkeep costs more than the time it saves, and suggest one concrete cut.
5. Propose one 15-minute empirical check that would falsify the biggest assumption this week.

## Two-Volley Debate Cap

State objections once (Volley 1) and weigh a counter-argument once on merits (Volley 2). If disagreement persists on Turn 3, stop debating and run the 15-minute check or hand the final call to the decision owner.
