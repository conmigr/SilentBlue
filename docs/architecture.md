# Architecture

Silent Blue 0.9.5 turns a source repository into a control-gap report while leaving the target repository untouched. Generated reports, threat-model drafts, remediation cases, and run manifests live in an external per-repository workspace (`./scans/<repo>/` by default, or `--output-dir` / `SILENTBLUE_OUTPUT_DIR`). The detect profile is deterministic. The assess profile adds a model review of a file list written before the first model call. Markdown, SARIF 2.1.0, HTML, PDF, and `findings.json` are rendered from one typed `FinalReport`. YAML is the same object and is written only when requested. `remediate` and `validate` run after that report.

## Stages

```text
D0 scope → D1 context → D2 control model → D3 units → D4 assessment
        → D5 bind → D6 review → D7 dedup → D8 prioritize → D9 report
remediate (D10) → validate (D11)
deploy, after a source report exists
```

D0 walks the repository once, including initialized git submodule working trees under the root (nested `.git` metadata directories stay excluded). Paths declared in `.gitmodules` that are missing or empty are recorded as `submodule_uninitialized` / `submodule_empty` gaps and shown by `/exclusions`; Silent Blue does not clone or leave the scanned root. D1 summarizes that inventory. On the assess profile, D2 writes the model file list and loads still-valid model findings from the last report. It does not call the model. Active requirement manifests are resolved first (`manifests.py`): canonical manifests (`requirements.txt`, `pyproject.toml`, `package.json`, lockfiles) and custom requirement files explicitly referenced in `Dockerfile`, `Containerfile`, `Makefile`, CI workflows, `tox.ini`, shell scripts, or `-r`/`-c` includes stay active, while backup, archive, dated, or unreferenced snapshots (`requirements_backup.txt`, `requirements.old`, `requirements_2024.txt`, etc.) are excluded as `inactive_manifest`. The model review list (`is_review_path`) is, in order: files named by the accepted threat model, changed and untracked review paths since the git `HEAD` commit recorded when that threat model was accepted (expanding changed submodule gitlinks), then in-repo imports of those source files, one step only. Review paths include source languages plus Dockerfiles, `.github/workflows/*`, Terraform (`.tf`), and selected application config (`application.yml` / `appsettings.json` / Compose files). A name that resolves outside the repository, including the standard library and third-party packages, stays off the list. OSV already covers declared dependencies. If no acceptance commit is recorded, or git cannot be read, the list is the in-scope review tree and the report says which. `.claude`, `.cursor`, `.agents`, `scans`, and any `backups` directory are left out of the scan. On assess, files that still hold an unsettled detector finding are added to the list. D3 cuts that list into units. D4 reads each unit. A reply that does not parse is retried once. A reply that names a file and a line in the excerpt becomes a finding on that call. Category is the model's word. A playbook is attached when the word matches one, and the finding keeps the model's impact and recommendation. D5 keeps a model finding whose line is still in the file and adds deterministic detector rows. D6 refutes each open row that is not a live secret and not a specimen, then asks once about product files that still need a miss pass (files with only secrets or hygiene do not skip miss; latent product rows still do). Both of those passes wait until every review path was read. A close is kept only when the evidence bar names the same reason. A live secret and a specimen are not sent to the critic. Non-live `hardcoded-secret` rows can be evidence-gated closed (`fixture` / `instructional`). A later review clears a carried case id when the reply cites a real in-repo line showing the control in place, and carried findings also evict automatically whenever the file leaves scope, the cited line changes on disk, the tool version changes, or the analysis `ruleset_digest` changes (`--fresh` / `/scan fresh` skips carrying altogether). D7 merges nearby detector hits of the same rule and leaves model findings intact. D8 orders the gaps and keeps a model case id that was already minted. D9 writes the artifacts into `scans/<repo>/security-scan/` (rotating earlier timestamped reports into `history/` and writing canonical `latest.md`, `latest.html`, `latest.pdf`, `latest.sarif`, and `latest.yaml` copies for selected formats).

The detect profile skips D2, D3, D4, and D6. Those stages show `skipped`. It makes no model calls.

D4 uses a fixed worker pool, four by default and never more than 32. Workers return observations. One writer merges them into the same `findings.json`. The model review is complete only when every path on the list was read. `max_calls` and an optional dollar ceiling can stop new units before that. The report then says `Model review incomplete`, `Partial assessment`, and names the unread paths. Resume with `/scan resume` is the next step. A reply that is not a JSON object is retried once. A second failure records a skip reason and does not delete a carried finding. A budget stop is not retried. The detector ledger can be saturated while the model ledger is not. A path role is `product`, `test`, `specimen`, or `docs`. Runnable operational scripts under `scripts/`, `tools/`, and `bin/` remain `product` paths; test files and local fixture/probe paths receive verdict `hygiene` (`Severity: info`, `CVSS: none`). The product-gap count is the release gate. Test secrets and specimens stay on the record and are not in that count. `/triage confirm` records that a test secret cannot authenticate. The confirm is a hash of the line, stored outside the repository, and a changed line opens the row again. A JSON object with no observations means those paths were read. Each reply is saved, redacted, under the state directory in `reviews/`, outside the repository. Resume continues the same saved list. The summary states the detector count, the OSV count, and how many list paths were read. The pre-scan estimate prices the built review list (`review_files`) with D6-shaped miss/refute follow-ups and a small retry contingency, and still stops at `max_calls`. A scan exits 1 when the model review is incomplete or any finding has role `product` and is not `latent`. Test secrets, specimens, docs, and `latent` rows do not fail that gate. `SILENTBLUE_WORKERS`, `SILENTBLUE_MAX_CALLS`, and `SILENTBLUE_MAX_COST_USD` raise those ceilings. While an assess scan is running, `/status` prints the stage, units finished, and model calls. `/quit` stops after the units already started.

`--stop-after` selects the last analysis stage. D9 still runs when the scope is non-empty, which is why a scope-only run can write an empty report. Stages after the stop point are `not_run`. D9 is `completed` when the files are written. `scan` stops at D9 and leaves the scanned repository completely untouched.

D10 and D11 are the `remediate` and `validate` commands. `deploy` reviews the running edge after a report exists. They are not scan stages, so `--stop-after` and `--resume` do not include them.

## Contracts

Stage handoffs and checkpoints use pydantic models. A checkpoint that fails validation, or whose repository path, tool version, or `ruleset_digest` does not match the current run, is discarded and the stage runs again. `--resume` reuses a valid checkpoint and skips that stage. `--fresh` clears cached checkpoints for the repository and ignores prior `findings.json` rows; `--fresh` and `--resume` cannot be used together. A rerun of an earlier stage reruns the stages after it.

Case ids are `sb1_` plus the first 32 hexadecimal characters of a SHA-256 over the repo-relative path, a 10-line bucket, and the rule id. Two gaps that land in the same bucket receive a second id salted with the exact line. A third collision stops the scan before any artifact is written. A model finding keeps the case id it was given. The next assess scan carries that id only while the file stays in scope, the line on disk still matches, and `ruleset_digest` matches, until a reply cites a line that clears it.

## Scope & External Output Workspace

The target is untrusted input, and Silent Blue never writes scan artifacts inside the repository under review.

- The walk does not follow directory links. On Windows that includes junctions, which are not reported as symlinks by the operating system.
- A link whose target resolves outside the repository is recorded as a symlink escape and is never opened.
- With `follow_symlinks: false` (the default), file links are excluded even when the target is inside.
- Generated outputs live outside the repository under `./scans/<repo>/` (or `<output-dir>/<repo>/` via `--output-dir` or `SILENTBLUE_OUTPUT_DIR`). When two distinct repository paths share the same folder name, the second receives `./scans/<repo>-<hash8>/` via `.silentblue_repo` path tracking. If `./scans` would resolve inside the repository being scanned (for example `scan --repo .` from inside a target checkout), Silent Blue redirects automatically to the Silent Blue harness checkout's `scans/` directory or `~/.silentblue/scans/`.
- Any `--output-dir`, `--state-dir`, `--manifest-dir`, `--config`, or `--findings` path that resolves inside the repository, or traverses a symlink/junction, is refused before the walk.
- An empty inventory exits 2 and does not create a report.

Excluded directory names include `.git`, virtual environments, `node_modules`, build outputs, `scans`, `security-scan`, `security-remediation`, `.claude`, `.cursor`, `.agents`, and `backups`. The report names `.claude`, `.cursor`, `.agents`, and `backups` when they were present, because they are copies of the tree or agent instructions rather than the tree under review. Two in-scope files with the same bytes are scanned once. The finding keeps the shortest path and lists the others. Files over `scope.max_file_kb` (512 by default) are skipped.

## Detectors

D5 reports control gaps. The repair text describes the control to put in place.

| Rule | Family | What it records |
| --- | --- | --- |
| `hardcoded-secret` | secrets | A credential a real service would accept. Live key shapes stay, including in tests and docs. Fixture and instructional values (`changeme`, `Default_Password`, CLI warning prose, quoted examples) close at detect time; non-live assignments can also be evidence-gated closed by the assess critic. A variable named `password` with no secret literal is not a finding. |
| `sql-unparameterized` | injection | A database execute or query builds the statement from caller-controlled text. A bound parameter, a fixed clause, a non-database `query`, and a repeated clause are one closed row or one finding. When the line does not show the source of the value, the verdict is `inconclusive`. |
| `shell-command` | injection | A shell is given an assembled command, or `os.system` is called with one. |
| `shell-enabled` | injection | A process call sets `shell=True` on a command that is not assembled on that line. |
| `dynamic-eval` | injection | `eval` or `exec` appears on a line that also references external input. |
| `tls-verify-disabled` | transport | Certificate verification is turned off. |
| `debug-enabled` | configuration | Debug mode is enabled in a configuration filename. |
| `cors-wildcard` | access-control | A cross-origin setting allows every origin. |
| `token-in-web-storage` | access-control | A session token is written to `localStorage` or `sessionStorage`. |
| `credential-logged` | secrets | A log call receives a credential value. A message that only mentions the word is skipped. |
| `html-parsed-from-string` | injection | `innerHTML`, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `v-html`, or a trust-bypass call parses markup. A fixed string literal is skipped for the first three. |
| `nosql-unparameterized` | injection | `$where` is assembled or taken from the request. |
| `ldap-filter-assembled` | injection | A directory filter is assembled. |
| `template-from-string` | injection | A template is compiled from a string that is not a fixed literal. |
| `header-from-request` | injection | A response header is assigned from request data. |
| `path-from-request` | request-routing | A file path is joined or sent from request data. |
| `request-url-from-input` | request-routing | An HTTP client receives a URL from request data. |
| `redirect-from-request` | request-routing | A redirect target comes from request data. |
| `weak-password-hash` | cryptography | A password or secret is passed to MD5 or SHA-1. |
| `weak-token-random` | cryptography | A token or session value uses a non-cryptographic generator. |
| `weak-cipher` | cryptography | A call selects ECB, DES, RC4, or Blowfish. |
| `unsafe-deserialization` | deserialization | A loader can construct objects from a stream. `yaml.safe_load` and `SafeLoader` are skipped. |
| `jwt-verify-disabled` | authentication | Verification is disabled, or the `none` algorithm is allowed. |
| `cookie-flag-disabled` | authentication | A cookie call sets HttpOnly or Secure to false. |
| `csrf-disabled` | access-control | CSRF protection is turned off. |
| `request-body-expanded` | access-control | A create or update takes the request body. |
| `rate-limit-disabled` | resource-limits | A limiter is exempted or its maximum is zero. |
| `default-credential` | secrets | A password is a well-known default. |
| `security-header-disabled` | configuration | A host allow-list is `*`, or a security header or secure-cookie flag is turned off. |
| `logging-disabled` | logging | A call disables the logger. |
| `dependency-unpinned` | supply-chain | An active manifest declaration has no version, `*`, `latest`, or a lower bound and no ceiling. Backup or unreferenced requirement files close as `inactive_manifest`. A range with an upper bound, including `^`, `~`, and `~=`, is closed. A lockfile in the same directory that names the package suppresses the finding. |
| `dependency-cleartext` | supply-chain | An active requirements line uses cleartext HTTP or `--trusted-host`. |
| `dependency-vulnerable` | supply-chain | OSV names a resolved version from an active lockfile, or an exact manifest pin when that directory has no lockfile, and runtime code imports the package (resolved through PyPI-to-import aliases such as `PyYAML` → `yaml`, `Pillow` → `PIL`, `python-dotenv` → `dotenv`, scoped `@scope/pkg`, or runtime runners like `gunicorn`/`uvicorn`/`celery`). Unimported packages close as `already_clear`. |
| `install-verification-disabled` | supply-chain | An install file turns certificate verification off. |
| `ca-bundle-missing` | supply-chain | An install config sets a relative CA bundle path, and that file is not in the repository. |
| `piped-download` | supply-chain | A download is piped into a shell. |
| `workflow-permissions-wide` | supply-chain | A workflow under `.github/workflows` uses `pull_request_target` or `write-all`. |
| `unsafe-libc` | memory-safety | C/C++ `gets`, `strcpy`, `strcat`, `sprintf`, or `scanf`/`sscanf` with `%s` without a field width. |
| `buffer-overflow-risk` | memory-safety | A fixed stack buffer is paired with a larger literal write/read length, including `memcpy`/`read` and common I2C/SPI/HAL block-read APIs (and names such as `fake_i2c_block_read`). |
| `uninitialized-local` | memory-safety | A scalar local is declared without an initializer and is read before any assignment in the shown file window (often `inconclusive` until paths are proven). |
| `request-url-from-input` / `path-from-request` / `redirect-from-request` | request-routing | Same-line request→sink hits remain, and a short file window (`request_routing.py`) catches assign-then-call splits. |
| `prototype-pollution` | access-control | `__proto__` / `constructor.prototype` writes or deep-merge of `req.body` into an object graph. |
| `xxe-parser-unsafe` | injection | XML parsers with external entities / DTDs enabled (or without a hardened stack such as defusedxml). |
| `cookie-samesite-missing` | authentication | Session cookie set without SameSite, or SameSite=None without Secure. |
| `container-runs-as-root` / `container-privileged` | configuration | Dockerfile `USER root` or Compose `privileged: true`. |
| `workflow-action-unpinned` / `workflow-run-trigger` | supply-chain | Actions pinned to main/master/HEAD, or `workflow_run` triggers. |
| `object-id-without-owner` | access-control | Record loaded by request id without a nearby owner/tenant comparison (often `inconclusive`). |
| `framework-authz-disabled` | access-control | Empty permission classes, `permitAll`, `skip_before_action :authenticate`, `$fillable=['*']`, `AllowAnonymous`, and similar. |
| `non-constant-time-compare` / `static-crypto-iv` / `jwt-alg-key-mismatch` | cryptography / authentication | `==` on secrets, fixed zero IVs, or HS* JWT algorithms with public-key material. |
| `format-string` | memory-safety | printf-family call with a non-literal format argument. |

A full-line comment is not scanned. A hit that sits only inside a quote or a trailing comment is closed as `mentioned`. A string that is the argument of a real call still counts, and a pattern passed to a regular-expression compiler does not. Markdown and the other document files close execution hits as `document`. A live secret in a document still reports. Lines longer than 4000 characters are checked for secret-shaped tokens only.

Assess uses the same families. On a source excerpt it may also record a login, signup, password, or upload handler with no limiter in the shown lines, an object id from the request with no owner comparison, a password login with no expiry and no second factor in the shown lines, and an authentication failure discarded by an empty handler. Those gaps stay candidates. Detect and assess do not prove that a deployed limit holds, and they do not review process evidence. They send no traffic unless the scan sets `--osv`, `advisories: osv`, or the session command `/scan osv`. That query is one HTTPS POST to `SILENTBLUE_OSV_URL`, or to `https://api.osv.dev/v1/querybatch` when the variable is unset, for resolved versions in active lockfiles and exact pins in active manifests when no lockfile is present. Certificate verification stays on, with no redirect to another host. A set larger than 1000 is split into further requests to the same host. Each ecosystem, name, and version is sent once. If the CA bundle cannot be loaded, or OSV cannot be reached, `advisories` is `degraded` and the process exits 1. Deploy sends one request to a URL the operator names.

Language packs add the same families for JavaScript, TypeScript, Ruby, C, C++, Rust, Go, Java, PHP, C#, and shell. A pack runs only on files the inventory labeled with that language. The assess walk reads those languages, including Rust and C. C/C++ also run a file-window memory-safety pass (`c_memory.py`) for unbounded libc sinks, format-string calls, stack buffer vs literal transfer length, and uninitialized scalar use. Request-routing uses a multi-line window (`request_routing.py`). Hardening checks (`hardening.py`) cover prototype pollution, XXE, SameSite cookies, Docker/Compose, and GitHub Actions pinning. Framework checks (`frameworks.py`) cover IDOR seeds, controls-off flags, and crypto compare/IV/JWT heuristics. Vue files use the JavaScript language pack. Assess review lists include Dockerfiles, GitHub workflows, Terraform, and selected application config files via `is_review_path`. Reachability latent demotion for expanded rules is Python-aware (non-Python rows stay unless clearly config-only). The miss pass still reviews files that only hold secrets or hygiene rows, and prefers access-control gaps. Known bug shapes live under `tests/fixtures/<family>/` with `expectations.json` (see `tests/test_phase1_corpus.py`). `ruleset_digest` hashes the detector modules including `c_memory`, `hardening`, `frameworks`, `request_routing`, `reviewlist`, `scope`, `playbooks`, and `deploy`.

## Reachability & Report

`reach.py` classifies each finding using AST call-argument/comparison identifiers, web/CLI route decorators (`@app.get`, `@router.post`, `@click.command`, etc.), and in-repo caller chains. Findings on test or local fixture/probe paths receive verdict `hygiene` (`Severity: info`, `CVSS: none`). Findings where no caller-controlled value reaches the sink receive verdict `latent` (`Severity: low` or `info`, `CVSS: none`). Active source findings take the CVSS v3.1 vector defined for their rule in `supply._BY_RULE`, aligned with their severity band so `critical`, `high`, and `medium` findings never pair with `CVSS: none`. OSV advisories retain their upstream CVSS vector or numeric score (`7.5 (CVSS 3.1)`), and advisories with no upstream score use `Severity: low` and `CVSS: unrated by upstream advisory`.

`findings.json` is `schema_version` `1.1` (including `ruleset_digest`), serialized with `findings` before `dropped` and `coverage`, alongside a standalone `coverage.json` file. A `1.0` file still loads. Markdown, SARIF, HTML, and PDF are projections of that object governed by `profiles/report.yaml`. `write_report()` archives prior `*_report.*` files into `scans/<repo>/security-scan/history/` and writes both timestamped reports and canonical `latest.md`, `latest.html`, `latest.pdf`, `latest.sarif`, and `latest.yaml` files.

The reading copy is titled `SilentBlue <repository> Assessment` (or `SilentBlue <repository> Partial` when model review is incomplete). The opening omits the version and date; the footer retains `SilentBlue version <version> Assessment <date>` on each page. Markdown, HTML, PDF, and `/finding` lead directly with Summary, Categories, Scope (counts only), Index (`Finding #`, `Severity`, `CVSS`, `Rule`, `Title` with `Finding #` kept on one line and no trailing period on `Title`), and Findings, placing Stage outcomes, Other open rows, Closed candidates, Coverage directory rollups, and Record in the Appendix at the back. Each finding uses labeled fields (`Title`, `Severity`, `Reference`, `Case`, `Verdict`, `CVSS`, `Description`, `Why it matters`, `Impact`, `Evidence`, `Threat model`, and `Remediation`), pairing security rationale with concrete replacement code blocks in `#e8f0f7` and `#4f7db0` accents. HTML loads nothing from the network. `/finding 1` and `/finding sam-1` print the same block.

Metrics include `estimated_cost_usd` and `actual_cost_usd`. The assess estimate prices the built model review list (not the raw inventory alone): one call per read unit, then D6-shaped miss/refute follow-ups, a small parse-retry contingency, and prompt overhead for the threat card and symbol graph, at the short-context list rate dated in `price_date`. The actual cost multiplies provider-reported token counts by that rate; Gemini thinking tokens are added to billable input when reported separately. A missing usage field or an unlisted model leaves the actual cost unknown. `SILENTBLUE_PRICE_INPUT_PER_MILLION` and `SILENTBLUE_PRICE_OUTPUT_PER_MILLION` replace the table when both are set. Detect stays at zero.

`run` opens a session after a detect scan. Slash commands include `/scan`, `/scan fresh`, `/scan osv`, `/scan osv fresh`, `/scan assess`, `/scan assess fresh`, `/scan assess osv`, `/scan assess osv fresh`, `/scan resume`, `/clean`, `/deploy`, `/findings`, `/findings osv`, `/findings counts`, `/findings category <name>`, `/finding <id>`, `/report`, `/exclusions`, `/model`, `/model draft`, `/model draft assess`, `/model assume <text>`, `/model accept`, `/cost`, `/skills`, `/skill <name>`, `/triage`, and `/quit`. The threat-model file in `scans/<repo>/security-scan/threat-model.json` is always a draft. Acceptance is a hash (plus current git `HEAD` commit) under the state directory, outside the repository. The detect scan that opens `run` keeps `dependency-vulnerable` rows when the previous report matches the current version, `ruleset_digest`, and resolved-package fingerprint.

The run manifest (`run_manifest_*.json`) is written inside `scans/<repo>/` unless `--manifest-dir` overrides it, recording the exit code, stage outcomes, finding count, and model call count with secret redaction.

## State & Reset

```text
$SILENTBLUE_STATE_DIR/runs/<run_id>/checkpoints/d0.json
```

The run id is derived from the resolved repository path, the profile, the model provider, the model name, and the scope configuration. `silentblue gc` deletes run directories older than `--max-age-days` (default 5) or outside the newest `--keep-runs` (default 100) and leaves reports in place. `silentblue clean --repo <dir>` (or `/clean` in the session) removes generated reports (`findings.json`, `latest.*`, `*_report.*`, `history/`), remediation cases (`security-remediation/*.json`), run manifests, and cached checkpoints for that repository while keeping `threat-model.*` unless `--all` is passed. Triage dispositions live in `triage/<repo-hash>.json` and test-secret confirms live in `confirm/<repo-hash>.json` under the state directory.

## Profiles

`profiles/detect.yaml` selects the detect profile. `profiles/assess.yaml` selects the assess profile. `profiles/report.yaml` configures reading-copy layout and styling. `SILENTBLUE_OSV_URL`, when set, must be an https URL. `SILENTBLUE_CA_BUNDLE`, when set, must be a file outside the repository. `SILENTBLUE_PROVIDER` chooses `openai`, `anthropic`, `grok`, or `gemini`. `.env.example` lists all operator environment variables (`SILENTBLUE_OUTPUT_DIR`, `SILENTBLUE_STATE_DIR`, provider/model settings, and ceilings). The harness reads `~/.silentblue/.env` and then `./.env`, ignoring any `.env` inside the repository being scanned.

## Symbol graph

For an assess scan, Python files are parsed with the standard library into an in-memory map of definitions and direct calls. D4 and D6 receive a short slice for the files in the unit. The graph is not written to disk and is discarded when the process exits.

## Remediation

A finding's remediation names the file and line and the control to write there without a proof of concept. For unordered upstream dependency versions, `repair.py` names the parsed fixed version alongside a verification caution rather than claiming no fixed version exists.

`remediate` reads `scans/<repo>/security-scan/findings.json` and keeps findings whose verdict is `detector` or `confirmed` (excluding active accepted risks). Each one becomes `scans/<repo>/security-remediation/<case_id>.json`. Before proposing a patch, the developer-harness prompt evaluates runtime viability (`valid`, `viable`, `impact`) and refuses changes that would break execution, leave an unparameterized call in place, drop a return value, or require an unset variable (`not_viable`). The policy gate also refuses patches that touch another file, leave the repository, delete a test, or disable a security control. Report-only mode leaves repository source untouched; `--mode fix` and `--fix` apply accepted patches to the target repository.

`validate` copies the patched file to a temporary directory outside the repository. Three reviewers (security architect, control owner, regression reviewer) vote `fixed`, `partial`, `not_fixed`, or `inconclusive`. When the original detector still matches the patched copy, `fixed` downgrades to `partial`. The verdict is saved onto the case file in `scans/<repo>/security-remediation/` and repository source stays unchanged.

## Deployment & Operate

`deploy` runs after `scans/<repo>/security-scan/findings.json` exists, reading edge configuration files and optionally requesting `--url` (`SILENTBLUE_DEPLOY_URL`) once and reading `--snapshot` (`SILENTBLUE_DEPLOY_SNAPSHOT`) outside the repository. Declared and observed rows are merged into `scans/<repo>/security-scan/findings.json`.

`ingest` imports up to 200 SARIF 2.1.0 results (up to 2 MB) whose paths stay inside the repository into `scans/<repo>/security-scan/`. `batch` runs the detect profile across a list of up to 100 repositories, writing each repository's report under `scans/<repo>/` and the batch summary manifest under `scans/`. `silentblue.sdk` exposes `scan`, `estimate`, `clean`, `ingest`, `batch`, `remediate`, `validate`, and `deploy`.
