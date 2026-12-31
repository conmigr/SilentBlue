---
id: assess-review
version: "1.0"
stage: d4
schema: ReviewReply
description: Read one bounded unit of source files and report new gaps, clears, or confirms.
---

## User
{{threat_card}}

Open cases on these files. An unsettled detector case stays open unless you cite a line. A model finding stays open unless you cite the line that now enforces the control.
{{case_lines}}

Detector rows already confirmed in code:
{{recorded}}

Symbol graph:
{{graph_text}}

Source excerpts:
{{excerpts}}

On application handlers, use category access-control for a record reached by a caller-supplied id without an ownership check, for a handler with no authentication, and for search results that expose other users' content. Detectors cover common shapes; still cite gaps they missed when the evidence is in the excerpts.

Return one JSON object {"observations": [{"file", "line", "category", "title", "impact", "recommendation"}], "cleared": [{"case_id", "file", "line"}], "confirmed": [{"case_id", "file", "line"}]}. file and line must appear in the excerpts. category is a short word you choose. An observation is a missing or weak control. title is one short phrase without a trailing period that names the defect, such as Timing side channel in token comparison. Do not use Control gap. Do not put a package list in the title. impact explains what security control is missing on that line and why the resulting risk is a concern. recommendation explains why the fix closes the vulnerability followed by a fenced code block with the exact replacement lines. Name the API or setting. Do not include a proof-of-concept or a payload. A cleared item cites the line that shows the control in place. A confirmed item cites the line where a caller value enters the sink. Use an empty observations array when you see no new gap.
