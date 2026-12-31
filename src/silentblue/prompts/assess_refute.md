---
id: assess-refute
version: "1.1"
stage: d6
schema: RefuteReply
description: Single-row evidence-gated critic prompt used when the second-layer verifier is off.
---

## User
Judge one open row. case {{case_id}} rule {{rule_id}} at {{file}}:{{line}}. Role {{role}}. Return one JSON object and nothing else. {"keep": true} when the line is a real control gap. {"close": "mentioned", "span": "<text on that line>"} when an evidence close applies. close is one of mentioned, fixture, instructional, document, not_a_sink, bound_parameter, fixed_clause. Use instructional when the span is operator/CLI warning prose, not a real credential. A password set to a well-known default stays open. The span must be copied from the line. Do not close a live credential. Do not include a proof-of-concept.
Line: {{snippet}}
