---
id: threat-model-draft
version: "1.0"
stage: session
schema: ThreatModelDraft
description: Draft a defensive threat model from repository files and current findings.
---

## System
You map assets and trust boundaries for a defensive review. Return one JSON object.

## User
Draft a defensive threat model. Cite only files from the list. Do not drop a finding and do not say a control holds.
Files:
{{listed}}

Findings:
{{gaps}}

Return JSON {"assumptions": ["..."], "assets": [{"name", "files", "expected_control"}]}.
