# Troubleshooting

Use this page when a command prints a line you did not expect. The run book stays in the [README](../README.md).

Start with the checks that send no network traffic. The command is the same in PowerShell, Terminal, and a Linux shell:

```text
python -m silentblue doctor
```

`doctor` prints the Python version, whether an env file loaded, the assess key state, `ca bundle:`, and `osv url:`. Inside `run`, ask `why is the CA bundle missing?` or `why did OSV fail?`. The answer uses the Python that is running the session.

`python` and `python3` can be different programs. Certificates, `certifi`, and `SILENTBLUE_API_KEY` apply only to the program that printed the path. Quit the session after you change `.env` or install certificates, then start it again. A value already set in the terminal is kept. A `.env` inside the repository being scanned is ignored. Put the file in the Silent Blue directory, or in `~/.silentblue/.env`. That path is the home directory on Windows, macOS, and Linux. On Windows it is the user profile, and Python accepts the `~` spelling.

## Where reports and manifests are stored

Silent Blue never writes reports, threat models, remediation cases, or run manifests inside the repository being scanned. By default, outputs for `--repo C:\path\to\MyApp` are written under `./scans/MyApp/`:

- `scans/MyApp/security-scan/findings.json` — typed JSON record
- `scans/MyApp/security-scan/latest.html` and `latest.md` — canonical copies of the latest run
- `scans/MyApp/security-scan/<repo>_<timestamp>_report.*` — timestamped reports (prior runs automatically rotate into `scans/MyApp/security-scan/history/`)
- `scans/MyApp/security-scan/threat-model.json` and `threat-model.html` — threat model draft
- `scans/MyApp/security-remediation/sb1_<case>.json` — remediation case files
- `scans/MyApp/run_manifest_*.json` — run manifests

Override the base `./scans` directory with `--output-dir <dir>` on the command line or `SILENTBLUE_OUTPUT_DIR=<dir>` in `.env`. If two different repositories share the same folder name, Silent Blue automatically separates the second workspace as `scans/<name>-<hash>/`.

## Opening `run` and when to rescan

`run` loads an existing `scans/<repo>/security-scan/findings.json` when present and skips the opening detect. That is intentional so you can apply budget and run `/verify` or `/scan assess osv` without waiting on another full tree walk. Opening also prints a short **How to run this session** guide and budget recommendations.

Ask `what does a rescan do?` or type `/help scan` for the full explanation. In short:

- Opening reuse is not a rescan; it only loads the last report.
- `/scan` runs detect again (may keep prior advisories when packages still match).
- `/scan fresh` discards detect checkpoints and rebuilds from the tree.
- Prefer `/verify` or `/scan assess osv` when the code did not change and you only need a deeper pass.

Force an opening detect from the CLI with `python -m silentblue run --repo C:\path\to\repo --fresh`.

## Old findings remain or you want a clean rescan

When you fix a line, delete a file, or update Silent Blue, follow-up scans automatically evict stale carried findings and invalidate outdated checkpoints (via live source-line matching and `ruleset_digest`). Earlier timestamped `*_report.*` files are moved into `scans/<repo>/security-scan/history/` so `latest.html` and `latest.md` always reflect the newest run.

When you want to force a clean slate explicitly:

- **Rescan from scratch without keeping prior findings or checkpoints:**
  - Command line: `python -m silentblue scan --repo C:\path\to\repo --fresh` (add `--profile assess` or `--osv` as needed; `--fresh` cannot be combined with `--resume`).
  - Session: `/scan fresh`, `/scan assess fresh`, `/scan osv fresh`, or `/scan assess osv fresh`.
- **Delete all generated reports, history, remediation cases, manifests, and checkpoints for a repository:**
  - Command line: `python -m silentblue clean --repo C:\path\to\repo` (keeps `threat-model.json` unless `--all` is passed).
  - Session: `/clean`.

## Budget warnings and call ceilings

`SILENTBLUE_MAX_CALLS` caps model round-trips for assess and for verify (they share the ceiling). `SILENTBLUE_WORKERS` is parallel review units. Defaults (often 4 workers / 40 calls) are a safety ceiling, not a promise to cover every finding.

After open or `estimate`, Silent Blue prints `recommended_workers`, `recommended_max_calls_assess`, and `recommended_max_calls_verify`. A `budget_warning` means the current ceilings are too small for a full assess+verify on that repository. These counts reuse the findings in an existing report. Without one, `estimate` runs the detectors locally, so it takes about as long as a detect scan.

Inside `run`:

- `/scan assess`, `/scan resume`, and `/verify` measure that run first and ask before raising `max_calls` or changing `workers`. Rows marked `~` are assumptions; earlier runs refine them through `budget-history.json` in the state directory.
- Answer `yes` when asked to apply recommendations, or type `/budget apply`. Applying never lowers `max_calls`.
- If a run still runs out of calls, the session reports where it stopped, measures what is left, and asks how many more calls to allow.
- Or set one value: `/budget max_calls 2500`, `/budget workers 8`. `max_calls` has no upper limit; workers range from 1 to 32. `SILENTBLUE_MAX_CALLS` and `model.max_calls` in a config file follow the same rule.
- `max_calls` applies to each invocation. Every `/scan resume` and `/verify` starts again from zero and skips finished work. `/scan resume 500` or `--max-calls 500` sets the allowance for that one invocation.
- `nothing to resume` means there is no saved assess run for this repository and model, or it was saved by another version of Silent Blue. No calls are made. Start a new assess scan.
- `SILENTBLUE_MAX_COST_USD` (or `budgets.max_cost_usd`) is an optional dollar ceiling for each invocation. It needs a model with known prices.
- Recommended workers stop at 12. Most provider accounts time out or rate limit above about a dozen parallel calls; when they do, the live line shows `failed N (last: timeout)` and the Outcome block says to lower workers. The next budget offer also lowers them. A value set with `/budget workers` is kept for the session.
- On a repository with 1,000 or more review files, the advice also warns that a full assess can add thousands of unchecked model findings. Accepting a threat model first narrows assess to changed and cited files.
- `/budget save` writes the current process values to `~/.silentblue/.env` for later sessions.
- Editing `.env` alone does not change an already-open session; apply in-session, or quit and start `run` again after save.

Ask `how does budget work?` or type `/help budget` for the same explanation. For thousands of findings, apply budget then prefer `/verify` so calls go to findings instead of another detect.

## Backup or extra requirements files were skipped

Backup, archive, dated, and unreferenced manifest snapshots—such as `requirements_backup.txt`, `requirements.old`, `requirements_2024.txt`, or an unreferenced `requirements_extra.txt` sitting beside `requirements.txt`—are closed automatically as `inactive_manifest` so stale files do not produce dependency or unpinned findings. If a custom requirements file is genuinely used in production, reference it in `Dockerfile`, `Containerfile`, `Makefile`, `pyproject.toml`, `tox.ini`, CI workflows, shell scripts, or via `-r` from `requirements.txt`.

## CA bundle missing

`CA bundle: missing` means this Python cannot verify HTTPS. The OSV request is not sent. Detect findings are still written, and `Advisories` stays `degraded` if a scan continued.

On a Mac, open Applications, open the Python folder for the same Python the session printed, and double-click `Install Certificates.command`. On Windows, install Python from python.org and install the Windows root certificate updates. On Linux, install the operating system's CA certificates for that Python. Quit Silent Blue and start it again with that same command.

If `certifi` is installed for that Python and its file sits outside the repository, Silent Blue uses that file.

`SILENTBLUE_CA_BUNDLE` replaces the system store. Leave it unset when `ca bundle: ok`. Set it only when the system store still fails, and point it at a CA file outside the repository. A missing file, a file that will not load, or a file inside the repository is reported as missing even when the system store is fine.

## Second-layer verification (`verify`) and custom prompts

- **Verification skipped or budget stopped:** `detect` skips verification unless `--verify` or `SILENTBLUE_VERIFY=on` is set (keeping `detect` at 0 model calls). `assess` runs verification automatically (`verify: auto`). Use `--no-verify` to opt out for a run, or set `SILENTBLUE_VERIFY_PROVIDER` and `SILENTBLUE_VERIFY_MODEL` to route verification to a stronger model than D4.
- **Verify looks idle:** Progress used to appear only after the whole worker pool finished; it now streams as each finding completes, shows `building packet` / `calling model` / in-flight counts, and refreshes elapsed time every few seconds. Type `/status` for the same counters. If an old session has been silent for a long time, stop it (`/stop`, `/quit`, or Ctrl+C) and start a new `run` with this build before `/verify` again.
- **Custom prompt override rejected:** `SILENTBLUE_PROMPTS_DIR` must point to a real directory outside the repository being scanned (symlinks and in-repo paths are refused). Editing an override updates `ruleset_digest` so stale checkpoints are not reused.

## OSV could not be reached

The scan message says the advisory check did not complete. `/status` shows `advisories  degraded`, and the process exits 1. The note names the URL.

The query is one HTTPS POST to `SILENTBLUE_OSV_URL`. When that variable is unset, the URL is `https://api.osv.dev/v1/querybatch`. The request waits 20 seconds. Certificate verification stays on. A redirect to another host is refused. An `http` URL is refused. Confirm that this machine can open the printed URL.

## OSV finished with no advisory rows

`Advisories: queried` and `No OSV findings` means the query finished. Either none of the queried versions had an advisory, or the affected package is not imported by runtime code (recorded under Dropped as `already_clear`).

A version range is sent only when an active lockfile resolves it. `node_modules` is not walked. An exact pin is sent only when that directory has no lockfile. `Packages: 0` on the preview means nothing was declared in an active manifest or lockfile in a form OSV can query.

## OSV rows are gone

`show osv findings` reads the latest `scans/<repo>/security-scan/findings.json`. Restarting `run` reuses that file when present (no opening detect). When an opening detect does run, it keeps advisory rows when the tool version, `ruleset_digest`, and resolved packages still match the last query, and the scan message says they were kept.

`/scan` or `/scan assess` without `osv` replaces `findings.json` and drops the rows. `/scan resume` does not query OSV and does not keep the rows. Earlier timestamped Markdown, HTML, SARIF, and PDF files are archived in `scans/<repo>/security-scan/history/`.

Type `/scan osv` and then `yes` to query again.

## Help topics and how-it-works questions

`/help` is short. Topic help adds a **How it works** section: `/help scan`, `/help budget`, `/help model`, `/help verify`, `/help findings`, and `/help results` (the Outcome block; also `what happened`). Plain-language questions map to the same text: `how does the model work?`, `how is the model used?`, `how does budget work?`, `what does a rescan do?`, `explain verify`. `what model am I using?` is separate and only names the configured route.

## Which model is configured

Inside `run`, ask `what model am I using?`. `/status` and `python -m silentblue doctor` print the same route. None of these call the model. Ask `how does the model work?` when you want detect vs assess vs verify, not the provider name.

`Provider` and `Model` are the values the next assess call will send. An unset `SILENTBLUE_MODEL` shows that provider's default. `Endpoint` is the full URL. For Gemini that URL ends in `/openai/chat/completions`. Flash uses the same URL. Set `SILENTBLUE_MODEL` to the Flash id and leave `SILENTBLUE_BASE_URL` unset. The Google SDK root is a different request, and this client does not send it.

`Assess key: absent` means the call cannot start. `Price: unknown` means the model is not in the price table. Set both `SILENTBLUE_PRICE_INPUT_PER_MILLION` and `SILENTBLUE_PRICE_OUTPUT_PER_MILLION`, then quit and start the session again. `This session has not called the model` means the route is only configured. A later assess finish line is what says the call ran.

## Assess did not run

`python -m silentblue setup` prints `assess key: absent` until `SILENTBLUE_API_KEY` is set in an env file outside the repository. `SILENTBLUE_PROVIDER` is `openai`, `anthropic`, `grok`, or `gemini`.

See [Budget warnings and call ceilings](#budget-warnings-and-call-ceilings) when the estimate or open print looks under-provisioned.

Exit 2 means the run was refused before a report. Exit 1 with `assessment degraded` means the report was written and a model call failed. The finish line names each failure with a count, for example `312 calls failed: timeout 300, rate limited 12`:

| Label | Meaning | What to do |
| --- | --- | --- |
| `timeout` | No reply within `timeout_s` (60 s by default). Usually too many parallel calls. | `/budget workers 8` (or lower), then `/scan resume` |
| `rate limited` | HTTP 429 from the provider. | Same as timeout |
| `server error` | HTTP 5xx from the provider. | Wait, then `/scan resume` |
| `unreachable` | Network or DNS failure. | Check the network and `SILENTBLUE_BASE_URL` |
| `credential` | HTTP 401/403. | Fix `SILENTBLUE_API_KEY` |
| `endpoint error` | Another HTTP error, often a bad model name. | Check `SILENTBLUE_MODEL` |
| `empty reply` | The provider answered with no text. | `/scan resume` |

`The model was not called` means this scan made no request. `The model ran and returned no token counts` means the replies arrived without usage. `N calls returned tokens` means the model answered. `assessment gaps added: 0` with `Model review complete` means the model read the list and named no new gap. `model review incomplete` means at least one list path was not read. The process exits 1, the title says Partial, and the next step is `/scan resume`. An open non-latent product gap also exits 1 with `release gate`. A test secret, a specimen, a docs, vendor, or generated row, a `latent` row, and a verified-dismissed row do not.

## Reading the Outcome block

Every scan and verify ends with an `Outcome` block: what happened, where the findings came from, whether the release gate passed, why the run stopped short, and one next step. `/help results` explains each line, and `/status` repeats the release gate and next step later. For example, a large assess that overran its provider prints:

```text
Outcome
  Model review   partial: 2,173 of 21,805 listed files read (9%)
    read              543 units
    reply unusable    2,410 units (the model answered, but not in the shape the review needs)
    call failed       1,960 units (timeout 1,900, rate limited 60)
    not started       539 units
  Findings       10,573 product gaps
    detectors         6,043 (rule matches in the code)
    model, unchecked  4,530 (leads from the model review; not yet verified)
  Release gate   failed: model review incomplete; 10,573 product gaps open
  Why            Most failed calls timed out. 24 parallel workers is likely more than the provider accepts at once.
  Next step      /budget workers 12, then /scan resume (retries 4,909 units).
```

- **A unit** is a few files (`max_files_per_unit`, 4 by default) sent in one call. A unit that fails twice is skipped, not retried in the same run.
- **`/scan resume` retries skipped units.** Units whose call failed or whose reply was unusable are queued again, along with units not started. Files with no readable text are not retried.
- **Model, unchecked** findings are leads the model named while reading. They count toward the release gate until `/verify` confirms or dismisses them. A larger budget reads more files, so on a large repository it can add thousands of them. The HTML and PDF summary states the same count.
- **The live line** shows `failed N (last: timeout)` as soon as calls start failing. If that count climbs quickly, type `/stop`, lower workers, then `/scan resume`. `/stop` keeps finished work; `/quit` also stops the run, then leaves the session.

`/model draft` makes no model call. `/model draft assess` and `/scan assess` ask for `yes` before they spend.

## Cost is unknown

`actual_cost_usd: unknown` means the provider did not return token counts, or the model is not in the price table. `/cost` names the model when the tokens arrived and the price is missing, and it names both `SILENTBLUE_PRICE_INPUT_PER_MILLION` and `SILENTBLUE_PRICE_OUTPUT_PER_MILLION`.

`/cost` totals the model spend since this session started. It splits scan, assess, threat-model, and NLP. A detect scan stays at zero. Thinking tokens are shown separately and are not priced again. `Thinking is unknown` means that reply sent no reasoning count. Spend from a scan before this session is not included.

## The threat model did not change the report

A draft lives in `scans/<repo>/security-scan/threat-model.json` outside the repository and does not reorder findings until accepted. `/model accept` records the hash (and current git `HEAD` commit) under the state directory. `/status` then shows `threat model  accepted`.

`stale` means the draft changed, or a cited file is no longer in scope. Severity order returns. Draft again, then accept again.

## Directories were left out

`show exclusions` lists every directory name the scan leaves out, then the ones that exist in this repository. `.claude`, `.cursor`, `.agents`, `scans`, and `backups` are on that list, along with `.git`, `node_modules`, `bower_components`, `site-packages`, `target`, `out`, `.next`, `.nuxt`, `coverage`, virtualenv directories, and legacy `security-scan` / `security-remediation` folders. A file inside one of those directories is not a finding and is not sent to the model. `/exclusions` is the same command.

Initialized git submodules under the repository root are walked with the tree. Paths declared in `.gitmodules` that are missing or empty show as `submodule_uninitialized` / `submodule_empty` under `/exclusions`. Silent Blue does not clone those checkouts or leave the scanned root.

`/skills` lists the procedures shipped with the harness. `/skill detect` prints one procedure. `/prompts` lists the versioned prompt templates and `/prompt verify-finding` prints one. `/verify` runs the second-layer verification pass after showing the cost estimate and asking `yes`/`no` (ask `explain verify` or `/help verify` for how it spends the shared call budget). The session does not run the steps by itself. `/triage` lists decisions you have already recorded. `/triage assign` names an owner. `/triage accept` stores an accepted risk outside the repository until the date you give. `/triage confirm` is only for a `hardcoded-secret` on a test path.

A detect report includes a coverage ledger. Saturated means every in-scope file was checked or has a skip reason. An assess review has a second ledger. Unread paths leave model coverage unsaturated and the title Partial.

## The report was refused or empty

An empty scope exits 2 and writes no report. `hollow` means no source was sent for review. Any `--output-dir`, `--state-dir`, `--manifest-dir`, `--config`, or `--findings` path inside the repository, or behind a symlink/junction, exits 2 and is not followed. `~/.silentblue` is the home directory on Windows, macOS, and Linux.

## Deploy made no request

`url  not set` means no request was made. Set `SILENTBLUE_DEPLOY_URL` before `/deploy`, then type `yes`. The URL is `http` or `https`, with a host and no password. Certificate checks stay on. A redirect to another host is recorded and not followed. `SILENTBLUE_DEPLOY_SNAPSHOT` must sit outside the repository. `account  not observed` means the snapshot was not set. The declared review is still written.
