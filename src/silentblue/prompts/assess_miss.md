---
id: assess-miss
version: "1.0"
stage: d6
schema: ReviewReply
description: Missed-control pass over product files with no access-control finding.
---

## User
These product files were read and still need a missed-control pass (no access-control gap has been reported in them; do not repeat unrelated gaps such as injection or secrets). Name a missing control the line patterns cannot see, with file, line, and a specific one-line title without a trailing period, explain the security context and concrete risk in impact, and provide an explanation plus fenced replacement code in recommendation, or return an empty observations array. Prefer access-control gaps: a handler that loads a record by request id without comparing the caller to the owner/tenant, missing auth middleware, or an open permitAll-style route. Category access-control when that playbook fits. Do not use Control gap as a title. Do not include a proof-of-concept or a payload.
{{excerpts}}

Return one JSON object {"observations": [{"file", "line", "category", "title", "impact", "recommendation"}]}.
