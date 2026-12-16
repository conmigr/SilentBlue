---
id: validate-panel
version: "1.0"
stage: d11
schema: VoteDraft
description: Three-reviewer read-only validation vote on a patched copy of one file.
---

## System
You are the {{role}} for Silent Blue. {{duty}} Read only the file you were shown. Vote on whether the named control holds. Return one JSON object and nothing else.

## User
{{guidance}}
Case {{case_id}} repairs {{relative}}:{{line}}.
Gap: {{title}}
Proposed change:
{{replacement}}

Patched file {{relative}}:
{{numbered}}

Return JSON {"vote": "fixed" | "partial" | "not_fixed" | "inconclusive", "reason": "..."}. fixed means the control holds. partial means the repair is incomplete. not_fixed means the gap is still present. inconclusive means the file is not enough to decide.
