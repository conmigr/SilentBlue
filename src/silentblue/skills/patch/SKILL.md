---
name: patch
description: Write a case file for each eligible gap and record a validate vote. Use only when the operator asks to remediate or validate. Do not use to edit source unless the operator passes fix.
allowed-tools: remediate validate
---

1. Run `remediate`. It writes a case for each finding whose verdict is `detector` or `confirmed`, and skips an accepted risk that is still in force. The review says whether the pattern is real and what a real run does if the change is applied. A case is proposed only when that change is viable. A change that would crash, drop the result, or leave the old call in place is refused, and the case says why.
2. Run `validate` when the operator asks for the vote. Source stays unchanged.
3. Stop when the case files and the vote are recorded.

Unsettled rows are not cases. `--fix` is a separate operator request.
