---
name: assess
description: Read every path on the review list, or leave the report titled Partial. Use when the operator asks for an assess scan. Do not use to accept a risk or drop a finding.
allowed-tools: estimate scan
---

1. Run `estimate` for the assess profile and wait for yes. The allowance is sized from the review list with D6-shaped follow-ups.
2. Run `scan` on the assess profile. The review list is written before the first model call (source plus Docker/workflows/Terraform/selected config; changed submodule gitlinks expand).
3. Stop when every list path was read, or when the report says the model review is incomplete, is titled Partial, and names the unread paths. The next step is resume.

Before the list is read, an access-control review spends a reserved share of the budget on entry points the static checks left open. After the list is read, a miss pass reads clean product files, files holding only secrets or hygiene rows, and files on a request path that have no access-control finding. A second-layer verification pass (`verify`) then runs after reachability and clustering using bounded `±40`-line evidence packets, cluster sampling, and a host evidence gate. A bad reply is retried once. A budget stop is not retried.

On C and C++ excerpts, prefer the `memory-safety` playbook for uninitialized locals, format strings, stack buffers shorter than a literal I2C/SPI/HAL/memcpy length, and unbounded libc sinks. On application handlers, prefer `access-control` for object-id-without-owner and missing auth middleware. Detectors already cover common shapes; the model should still cite gaps the regex window missed when the evidence is on the shown lines.

A clear during the read needs a cited line. Silence leaves an unsettled row unsettled. This skill does not accept a risk and does not confirm a test secret.
