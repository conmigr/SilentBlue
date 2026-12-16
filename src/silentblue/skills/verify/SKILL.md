---
name: verify
description: Run second-layer evidence-first verification against reported findings and latent rows before emitting the final report.
allowed-tools: estimate verify
---

1. Run `estimate --verify` (or `estimate --profile assess`) and confirm spend before calling the model.
2. Run `verify --repo <dir>` on an existing report, or `scan --repo <dir> --verify` (detect plus verification without full D4). On `assess`, verification runs automatically when `verify: auto` (the default).
3. Inspect the Verification section: prioritized P1/P2/P3 action queue grouped by cluster, wrongly downgraded `latent` escalations, rule signal vs noise, and recurring scanner defect hints.
4. Inspect verified dismissals in the Appendix. Every dismissal or escalation is gated by the host to require an exact `file:line` cited from the supplied evidence packet.

Verification is read-only. It never closes a live credential, never writes exploit payloads, and never records risk acceptance. Set `SILENTBLUE_VERIFY_PROVIDER` and `SILENTBLUE_VERIFY_MODEL` to use a stronger reasoning model for this pass while keeping D4 on a cheaper reader.
