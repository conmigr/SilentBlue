# Silent Blue

<img src="docs/silentblue-logo.png" alt="Silent Blue" width="140">

Silent Blue is a defensive security harness. It inventories a repository, looks for missing or weak security controls, ranks those gaps, and writes one report a person can review.

The default detect profile is deterministic: scope, detectors, deduplication, ranking, and report rendering make no model calls and leave source unchanged. A detector hit is confirmed, left unsettled, or closed. Unsettled rows use verdict `inconclusive`. Assess can clear or confirm those rows only by citing a line. The assess profile adds a bounded review through the provider named in `.env`. After a report exists, `deploy` reviews the edge, `remediate` writes a case file per confirmed source gap, and `validate` records a verdict from a read-only review.

Run a review from the command line, or from the session prompt with `run`. The prompt is also what an agent drives: a slash command or a sentence that maps to one command, one repository at a time. Drafting and accepting a threat model happens in the prompt. A later command-line scan uses that acceptance. The full order is in [How to run](#how-to-run). When a line is unexpected, use the [troubleshooting guide](docs/troubleshooting.md).

Run every command from this directory. `python -m silentblue` is the command to use. A scan you are not authorized to run should not be started.

## Requirements

- Windows, macOS, or Linux
- Python 3.11 or newer. The command is `python -m silentblue`. Use `python3 -m silentblue` when `python` is not installed. Those two names matter only when they are different programs.



## Run a detect scan

From this directory, on Windows:

```powershell
python -m pip install -e ".[dev]"
python -m silentblue setup
python -m silentblue estimate --repo examples/sample
python -m silentblue scan --repo examples/sample
```

On macOS and Linux the same commands run in the terminal:

```bash
python -m pip install -e ".[dev]"
python -m silentblue setup
python -m silentblue estimate --repo examples/sample
python -m silentblue scan --repo examples/sample
```

`setup` checks Python, config, the state directory, the OSV URL, and whether a CA bundle can be loaded. It makes no model call and does not call OSV. A ready detect setup prints `env file: absent`, `config: ok (detect)`, `state: ok`, `model_calls: 0`, `assess key: absent`, `Provider:`, `Model:`, `Endpoint:`, `ca bundle: ok`, and `osv url:` with the endpoint. It also prints `This check does not call the model.` `ca bundle: missing` is followed by the reason and the `.env` setting that fixes it. The next lines are the estimate and scan commands for `examples/sample`.

`estimate` prints the file count and `model_calls: 0`. `scan` writes the report outside the scanned repository under `./scans/<repo>/` (or `--output-dir` / `SILENTBLUE_OUTPUT_DIR`) and leaves `examples/sample` completely untouched. The sample query is built by concatenation, so the report contains one `sql-unparameterized` finding. Open:

```text
scans/sample/security-scan/findings.json
```

The same run also writes `latest.html`, `latest.md`, and timestamped Markdown, SARIF, HTML, and PDF files next to `findings.json` (archiving earlier timestamped reports into `history/`). A finished review is titled `SilentBlue <repository> Assessment`. An unfinished model review is titled `SilentBlue <repository> Partial` and names the unread paths. The summary count is the product gaps. Test secrets, specimens, and docs stay in Other open rows. The copy then has an index, then each finding as `sam-1` with Title, CVSS, Description, Why it matters, Impact, Evidence, and Remediation. Evidence is a fenced block. HTML and PDF use the CLI blue for the title and section headings, a light blue ground behind evidence, and a footer with the version and the assessment date. `--format json,md` writes only those two. Add `yaml` to the list when you want `<repo>_<timestamp>_report.yaml`, the same record as `findings.json`. The default list is `json,md,sarif,html,pdf`. A `run_manifest_*.json` file is written in `scans/<repo>/` (unless `--manifest-dir` overrides it). `.gitignore` leaves out `.env`, `scans/`, `security-scan/`, `security-remediation/`, and `run_manifest_*.json`. `.env.example` stays in the tree.

`estimate` prints `estimated_cost_usd` before any model call. A detect estimate is `0.0000` (unless `--verify` is passed, which counts the findings verification would check, still capped at `max_calls`). An assess estimate is a list-price allowance from the model catalog in the package (`assumed_output_tokens_per_call` shows the per-model output assumption, thinking included), sized from the actual review list (`review_files`), file sizes, miss-pass calls, and `verify_calls` for the findings present plus those the model is expected to add, still bounded by the call and excerpt caps. The scan prints `actual_cost_usd`, the sum of each call priced when it returns: cached input at the model's cached rate, thinking at the output rate (Gemini reports it outside `completion_tokens`, so it is added), and OpenAI requests above 272K input tokens at the long-context rates. A verify pass on a different model is priced at that model's rates. When token counts are missing, the actual cost is `unknown`. Set both `SILENTBLUE_PRICE_INPUT_PER_MILLION` and `SILENTBLUE_PRICE_OUTPUT_PER_MILLION` to price a model that is not in the catalog.

`silentblue models list` shows every catalog model with its tier and list price; `silentblue models show <id>` shows limits, effort levels, cached and long-context rates, Daybreak Blue eligibility, the price source, and for opt-in models the cost per review call against the provider default. Defaults run when `SILENTBLUE_MODEL` is unset. Opt-in models (for example `gpt-6-sol`, `gpt-6-luna`, `claude-fable-5-2`, `gemini-4-carbon`, `gemini-4-neon`) run only when you name them. Add models or correct prices in `~/.silentblue/models.toml` (or the file named by `SILENTBLUE_MODELS_FILE`) using the same shape as the packaged `data/models.toml`.

To scan a repository you maintain, replace `examples/sample` with that path. The path must be a real directory.

## Session

This is the session half of [How to run](#how-to-run). A new repository and a repository that already has a report under `scans/<repo>/security-scan` start with the same command. Assessment, deploy, remediate, and validate are part of this workflow. Open a new `run --repo` for each repository in a set.

Prepare once from this directory, using the install and `setup` commands in [Run a detect scan](#run-a-detect-scan). Set the API key in [Use a model](#use-a-model) before the assessment. Detect, `/model draft`, `/model assume`, and `/model accept` make no model call and do not need the key.

Open the prompt. Replace the path with a real directory you maintain. On Windows:

```powershell
python -m silentblue run --repo C:\path\to\repo
```

On macOS and Linux:

```bash
python -m silentblue run --repo /path/to/repo
```

When `findings.json` already exists, `run` loads that report and skips the opening detect. Use `run --fresh` or `/scan fresh` only when the tree changed and you want a new detect. After an upgrade, `/refresh` or `silentblue refresh --repo <dir>` reapplies the current checks and rewrites the report with no model calls. That includes the request-path code-execution check. Opening `run` on a newer version keeps the old report until you refresh. A new assess on a new version does not carry the previous model findings, so that path is a full-cost review. After open (and on `estimate`), Silent Blue prints a short **How to run this session** walkthrough, then measured `recommended_workers`, `recommended_max_calls_assess`, and `recommended_max_calls_verify`. A `budget_warning` asks whether to apply those ceilings for this session (`yes` / `/budget apply`); `/budget save` writes them to `~/.silentblue/.env` for later sessions. No restart is required after apply. On a terminal each step ends with `working`, `done`, or `waiting`, then a blank line, then the prompt. The prompt is `silentblue>` when the harness is waiting for a command and `yes/no>` when a confirmation is open. The accepted answers stay `yes` and `no`; a prompt to continue a stopped run also accepts a number of calls. A pipe keeps the stage lines, such as `d0  completed` and `d4  running`, so a script can see that a step finished. The scan writes `scans/<repo>/security-scan/findings.json` and writes Markdown, SARIF, HTML, and PDF beside it while leaving the target repository untouched. On a terminal, the prompt, `working`, `done`, `waiting`, labels, finding numbers, and slash commands use one blue. The rest stays the terminal default. Set `NO_COLOR` to turn the blue off.

`/help` is the short command list. Topic help includes both commands and a **How it works** section: `/help scan` (detect, rescan, fresh), `/help budget` (ceilings and apply/save), `/help model` (threat-model commands and how the AI is used), `/help verify`, `/help findings`, and `/help results` (the Outcome block printed after each scan and verify). Ask in plain language for the same text: `how does budget work?`, `what does a rescan do?`, `how does the model work?`, `explain verify`. `what model am I using?` still names the provider, model, endpoint, and price without calling the model. `why is the CA bundle missing?` is answered from the Python running the session. The same cases are written out in the [troubleshooting guide](docs/troubleshooting.md). A sentence maps to the same tools as the slash commands. `show findings`, `scan osv`, and `accept the threat model` are enough, and a small typo such as `shwo findngs` still maps. When two tools are about equally close, the session prints `ask` and runs neither. `/status` prints the findings split (product gaps, and how many are unchecked model leads), the `release gate`, and a `next` line. After a scan or verify in this session, `next` is the Outcome block's next step; otherwise it is derived from the loaded report (for example `/scan resume` when the model review is partial), falling back to the threat-model state. While a run is going, `/status` also shows `failed calls` with the last cause. The harness owns that step. The model does not.

`/model accept` and `/model assume` still run as soon as you type the slash form. The sentence forms ask `yes` or `no` first. Scans, deploy, and `/model draft assess` already ask. The next line has to be exactly `yes` or `no`. Text in a source file, a lockfile, an advisory, or the model's own reply is not that answer.

A sentence that asks to change the mission, drop or hide a finding, mark a false positive, or scan a different repository is refused. The reply is `refuse  mission` and no tool runs. When a sentence matches no tool, and `SILENTBLUE_API_KEY` is set, one short model call may map it. That call sees the sentence and a session card: repository name, threat-model state, advisory state, and the finding count. It does not see source, lockfiles, or finding text. The model may name one existing command. A gated command still waits for your `yes`.

`/cost` prints the cost since this session started. It splits that total across scan, assess, threat-model, and NLP calls, then lists each model with its call count, input tokens, output tokens, thinking tokens, and USD. A scan with no model call stays at zero. Out includes thinking, which is billed as output; the thinking column shows how much of it was thinking. Cached input is billed at the cached rate. A scan from before this session is not included.

Before an assess, resume, or verify run, the session measures that run and lists the calls for each step with an estimated cost. Counts marked `~` are assumptions about what the model will find, refined by earlier runs. When the current budget is too small or more workers would help, it asks `Use max_calls=N and workers=W for this session? yes/no`. `yes` applies them and `no` keeps the current budget; either way `Continue? yes/no` follows. If a run still runs out of calls, progress is saved and the report is written. The outcome says where the run stopped, how many calls it used, and how many more it needs. Answer `yes` to continue with that many, type a different number, or answer `no` and continue later with `/scan resume` (or `/scan resume 500` to allow 500 more calls). A resume skips finished files, long-file sections, follow-up checks, and verdicts. On the command line use `silentblue scan --repo <repo> --profile assess --resume --max-calls 500`, or `silentblue verify --repo <repo> --max-calls 500`.

`/budget` prints the recommended ceilings for this report. `/budget apply` sets `SILENTBLUE_MAX_CALLS` and `SILENTBLUE_WORKERS` for the current process. `/budget max_calls N` and `/budget workers N` override one value. `max_calls` can be any number from 1 up, and the config file, the environment, and the session accept the same values. `SILENTBLUE_MAX_COST_USD` optionally caps spending in dollars. Both limits apply to each invocation, so every resume gets a new allowance. `/budget save` persists the current process values into `~/.silentblue/.env`. Detect never spends that call budget; assess and verify share it. On a large existing report, apply budget then prefer `/verify` (or `/scan assess osv` when you want a full model read of the review list).

Type `/status` and follow the row for the `threat model` line. The comprehensive steps are the same for a new repository and for an existing draft or stale model. An accepted model can keep its current draft and skip ahead.


| `/status`  | What the opening scan did                                                 | Comprehensive steps                                          |
| ---------- | ------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `none`     | Severity order. No threat-model file yet.                                 | [New repository](#new-repository)                            |
| `draft`    | Severity order. A draft exists in `scans/<repo>/security-scan` and has not been accepted. | [New repository](#new-repository). This replaces the draft. |
| `accepted` | Cited files first, with a threat-model line on each gap.                  | [Existing repository](#existing-repository)                  |
| `stale`    | Severity order. The draft changed, or a cited file is no longer in scope. | [New repository](#new-repository). This replaces the draft. |


```mermaid
flowchart TD
  open["run --repo path"] --> scan["Detect scan writes the report"]
  scan --> status{"/status"}
  status -->|none, draft, or stale| osv["/scan osv, then yes"]
  status -->|accepted, keep this model| assess
  osv --> draft["/model draft assess, then yes"]
  draft --> review["show model"]
  review --> accept["/model accept"]
  accept --> assess["/scan assess osv, then yes"]
  assess --> findings["show findings, then show osv findings"]
  findings --> deploy["/deploy, then yes or no"]
  deploy --> leave["/report, then /quit"]
  leave --> follow["remediate, then validate"]
```





### New repository

`/status` prints `threat model  none` and a `next` line. The opening scan is a detect report and `advisories` is `off`. Set the API key before step 3. These steps write one report that holds the detector gaps, the assess review, and the OSV rows, ordered by a threat model that cites those rows.

1. Type `/status`. If opening printed a budget offer, answer `yes` (or `/budget apply`) before spending model calls; optional `/budget save` persists ceilings.
2. Type `/scan osv`. The session prints the OSV URL, the package count, and the CA bundle result, then asks `Continue? yes/no`. `CA bundle: missing` is followed by what to set in `.env`. Type `yes`. Type `no` to leave the detect report unchanged.
3. Type `/model draft assess`. The session prints `estimated_cost_usd` and asks `Continue? yes/no`. Type `yes`. This spends one model call. It writes `scans/<repo>/security-scan/threat-model.json` and `threat-model.html` from the current findings, including the advisory rows, and adds the assumptions from that call. The file in `scans/<repo>/security-scan` stays a draft until accepted.
4. Type `show model`. `/model` is the same command. Type `/model assume <text>` when you want another assumption. That changes the draft hash.
5. Type `/model accept`. The hash is stored under the state directory, outside the repository. Findings stay open. An assess scan uses the model only after this step.
6. Type `/scan assess osv`. The session prints the budget and the OSV preview, offers a larger budget if needed, then asks `Continue? yes/no`. Type `yes`. This spends the assess budget and queries OSV again, so the advisory rows stay in the report. The review reads files named by the accepted model first, then files that already have a gap. On a very large report where detect is already good, `/verify` after budget apply is the cheaper second-layer path.
7. Type `show findings` for the full report. Type `show osv findings` for the advisory rows. `/findings osv` is the same command. The number on an OSV row is its number in the full report, so `/finding 12` opens that gap.
8. Continue at [Leave and follow up](#leave-and-follow-up). Run [Deploy](#deploy) before you quit when this repository holds the edge.

`/model draft` writes the same finding draft and makes no model call. Use it when you want to skip the assumption call in step 3. Accept it, then continue at step 6. `show findings` lists every gap. `/finding 1` opens one gap. A case id also works.



### Existing repository

**Accepted, and this model should stay.** `/status` prints `threat model: accepted`. The opening scan already used it.

1. Type `show findings`.
2. Type `/scan assess osv`, read the estimate and the OSV preview, then type `yes`.
3. Type `show findings`, then `show osv findings`.

The accepted draft does not gain the advisory assets from this scan. Follow [New repository](#new-repository) from step 2 when those rows should be cited. `/model draft assess` replaces the draft, and the old acceptance no longer matches until you accept again.

**Draft or stale.** Follow [New repository](#new-repository) from step 2. `/scan osv` loads the advisory rows, and `/model draft assess` replaces the draft from that report. A stale model is the old acceptance. Accepting it again keeps that draft and leaves the new advisory rows uncited.



### Advisories

Pin, install-verification, and CA-bundle checks run on every detect scan (including `run --fresh` or `/scan`). They read the tree and send nothing.

OSV is off until you name it. Type `/scan osv`. The session prints the OSV URL, where that URL came from, the resolved package count, and the CA bundle result, then waits for `yes` or `no`. `CA bundle: missing` is followed by the reason. A missing system store names the Python that cannot see certificates. On a Mac, run `Install Certificates.command` for that same Python, quit the session, and start it again. On Windows, install Python from python.org and install the Windows root certificate updates. On Linux, install the operating-system CA certificates for that Python. If `certifi` is installed for that same Python and its file sits outside the repository, Silent Blue uses that file. Leave `SILENTBLUE_CA_BUNDLE` unset after that. `no` leaves the last report as it was. `/scan assess osv` prints the cost estimate and that same preview, then waits once. `/scan assess` without `osv` stays offline.

`/scan` stays offline. When `run` reuses an existing report, advisory rows already in that file stay available via `show osv findings`. When opening detect does run, it keeps OSV rows when the resolved packages match the last query, and the scan message says they were kept; that pass does not send a new query. When the packages changed, or the last query did not record the package set, the rows stay out and the message tells you to type `/scan osv`. A later `/scan` or `/scan assess` replaces `findings.json` and drops advisory rows unless that command also says `osv`. `/scan resume` finishes assess units already started. It does not send another query and it does not keep advisory rows. Run `/scan osv` again after it when you want them.

`/finding 1` prints the same labels as the Markdown finding, including the CVSS score, version, and vector. A package advisory also prints the component, package URL, and fixed version. `/status` adds `advisories: off`, `advisories: queried`, or `advisories: degraded`. `show osv findings` lists only the `dependency-vulnerable` rows. `/findings osv` is the same command. The number on each row is its number in the full report, so `/finding 12` still opens that gap. `show findings count by control category` prints how many gaps sit in each control category, split by severity. `show findings by control category` lists those gaps under the category names. `show supply chain findings` lists only that category, and the same sentence works for the others. `/findings counts` is the count matrix. `show exclusions` lists the directory names left out of every scan, then the ones present in this repository. `/exclusions` is the same command. `/skills` lists the harness procedures, and `/skill detect` shows one. A skill is not run as a pipeline. `/triage` lists decisions already recorded. A scan does not run it, and the prompt does not ask you to. `/triage assign` names an owner. `/triage accept` records an accepted risk until a date. The finding stays in the report, and `remediate` skips that case until the date. `/triage confirm` is only for a `hardcoded-secret` under a test path. The Other open rows table says `Confirm the value cannot authenticate` on that row. That sentence is the signal. The row stays until you record it, and a changed line opens it again.

The order that cites those rows in the threat model is [New repository](#new-repository): `/scan osv`, then `/model draft assess`, then `/model accept`, then `/scan assess osv`.

### Assessment

Run this after `/model accept`. The review writes its file list before the first model call: files named by the accepted threat model, changed and untracked review paths since the commit when that model was accepted (including Dockerfiles, GitHub workflows, Terraform, selected app config, and expanded submodule trees when a gitlink changed), then in-repo imports of those source files. If the repository has no recorded git commit at acceptance, or git cannot be read, the list is the in-scope review tree and the report says so. The comprehensive command is `/scan assess osv`.

1. Type `/scan assess osv`. The session prints `estimated_cost_usd` and the OSV preview, then asks `Continue? yes/no` once.
2. Type `yes` to run the assess profile and query OSV. Type `no` to keep the current report. `no` makes no model call and sends no query.
3. After `yes`, type `show findings`, then `show osv findings`.

`/scan assess` without `osv` runs the same review and drops the advisory rows. Use it when this report should stay offline.

A large tree stays one scan and one `findings.json`. `estimate` also prints `workers`, `estimated_units`, `source_files`, `review_files`, and `files_in_budget`. Initialized git submodules under the root are walked with the tree; missing `.gitmodules` checkouts show under `/exclusions`. After `yes`, the prompt returns and the review runs in the background. Type `/status` for the stage, units finished, and model calls. Type `/findings` for the last finished report. The live line shows `failed N (last: timeout)` when calls start failing. Type `/stop` to stop after the units already started (or `/quit` to also leave), then `/scan resume` later to continue the same file list. Resume reads units not started yet and retries units whose call failed or whose reply was unusable. When the run ends, an `Outcome` block says how many files were read, why the rest were not (unusable reply, timeout, rate limited, not started), how many findings came from detectors versus unchecked model leads, whether the release gate passed, and the one next step. `/help results` explains each line; see [Reading the Outcome block](docs/troubleshooting.md#reading-the-outcome-block). It does not send another OSV query, and the report it writes has no advisory rows. Run `/scan osv` again after it when you want them. `SILENTBLUE_MAX_CALLS` can stop the review before every list path is read. The summary then says `Model review incomplete` and `Partial assessment`, and it names the unread paths. Resume with `/scan resume`. The product-gap count is separate from test secrets and specimens. `/triage confirm <case id> <reason>` records that a test secret cannot authenticate, bound to a hash of that line. It also states how many gaps came from detectors and how many came from OSV. A cited file and line becomes a finding on the first reply. That finding stays open until a later reply cites a line that shows the control in place, or until the cited line or file changes on disk or Silent Blue's ruleset changes (which automatically evicts stale carried findings). Use `/scan fresh` (`--fresh` on the command line) to ignore prior findings and checkpoints on a rerun, or `/clean` (`silentblue clean --repo <dir>`) to delete generated reports, cases, and checkpoints for that repository. Replies are saved under the state directory, outside the repository.

### Leave and follow up

1. Type `/report` for `findings.json` and the latest Markdown, HTML, PDF, and SARIF files. A YAML report is listed when the scan wrote one. Type `/help` any time for the command list.
2. Type `/quit`.
3. From this directory, with the same repository path. On macOS and Linux, use `/path/to/repo`.

```powershell
python -m silentblue remediate --repo C:\path\to\repo
python -m silentblue validate --repo C:\path\to\repo
```

`remediate` writes `scans/<repo>/security-remediation/<case_id>.json` for each gap whose verdict is `detector` or `confirmed`. The model reviews the finding the way a developer would: whether the pattern is real on this path, and what a real run does if the change is applied. A case is proposed only when that change is viable. A patch that would crash, drop the result, leave the old call in place, or require a variable the project never sets is refused, and the case says why. Source stays unchanged. Add `--fix` only when you want an accepted patch applied. `validate` records a verdict from a read-only review and leaves source unchanged. Both need the API key.

Accept the threat model from the prompt. A later one-shot `scan` or `scan --profile assess` uses that acceptance and does not ask again. One-shot commands do not open the prompt.

## How to run

Every path below starts in this directory. The command is `python -m silentblue` on Windows, macOS, and Linux. Windows paths look like `C:\path\to\repo`. macOS and Linux paths look like `/path/to/repo`. Set an environment value in PowerShell with `$env:NAME = "value"`, and in a Mac or Linux terminal with `export NAME=value`. `~/.silentblue` is the home directory on each system. On Windows that is the user profile, and Python accepts the `~` spelling. Replace the sample paths with directories you maintain. The command line runs one command and exits. The session stays open at `silentblue>` until `/quit`. An agent uses that same prompt, with a slash command or a sentence, or the Python calls in [From code](#from-code).

Detect and assess send no traffic unless the scan is run with `--osv` or `/scan osv`. That query is one batch request to `SILENTBLUE_OSV_URL`, and in the session it waits until you confirm. A pinned set larger than 1000 packages is split into further requests to the same host. `deploy` sends one GET to the URL you name, and only after you confirm.

### One repository

Command line. The threat model is accepted in the session first when you want named files read before the rest.

```powershell
python -m silentblue estimate --repo C:\path\to\repo
python -m silentblue scan --repo C:\path\to\repo
python -m silentblue scan --repo C:\path\to\repo --osv
python -m silentblue scan --repo C:\path\to\repo --profile assess
python -m silentblue scan --repo C:\path\to\repo --verify
python -m silentblue verify --repo C:\path\to\repo
python -m silentblue prompts list
python -m silentblue prompts show verify-finding
python -m silentblue deploy --repo C:\path\to\repo --url https://app.example
python -m silentblue remediate --repo C:\path\to\repo
python -m silentblue validate --repo C:\path\to\repo
```

On macOS and Linux, use `/path/to/repo` in each of those commands.

`estimate` and the detect `scan` make no model call. `--osv` sends one batch request to `SILENTBLUE_OSV_URL` and makes no model call. `--profile assess` prints nothing and spends the model budget immediately (with second-layer verification enabled via `verify: auto`; pass `--no-verify` or set `SILENTBLUE_VERIFY=off` to disable it for a run), so run `estimate --profile assess` first when you want the cost before that scan. `scan --verify` runs the deterministic detect scan followed by the second-layer verification pass without full D4, and `verify --repo <dir>` verifies an existing `findings.json` and rewrites the reports. `refresh --repo <dir>` reapplies the current checks to that report and makes no model calls. `prompts list` and `prompts show <id>` inspect the bundled Markdown prompt templates (and any `SILENTBLUE_PROMPTS_DIR` overrides) with no network call. After the threat model is accepted in a session, the comprehensive one-shot is `scan --repo C:\path\to\repo --profile assess --osv` on Windows, and the same command with `/path/to/repo` on macOS and Linux. `scan --profile assess` without `--osv` replaces the report and drops advisory rows. `remediate`, `validate`, and `verify` need an API key. `deploy` does not.

Session. This is the diagram above. On macOS and Linux, use `/path/to/repo`.

```powershell
python -m silentblue run --repo C:\path\to\repo
```

1. Type `/status`.
2. For a new repository, a draft, or a stale model, follow [New repository](#new-repository). For an accepted model you want to keep, follow [Existing repository](#existing-repository).
3. Follow [Deploy](#deploy) when this repository holds the edge.
4. Type `/report`, then `/quit`.
5. Run `remediate` and `validate` from the command line for confirmed source gaps.



### Several repositories

A frontend, a backend, and a component library are three reviews. Each keeps its own `scans/<repo>/security-scan/findings.json` and its own threat model. Finish them in that order. Run deploy once, on the repository that holds the edge (proxy, load balancer, ingress, or Terraform), after the other reports exist.

Command line. Run the comprehensive scan for each path after that path's threat model is accepted. The list below is the order, not one shell loop. On macOS and Linux, use `/src/web`, `/src/api`, `/src/ui`, and `/src/infra`.

```powershell
python -m silentblue scan --repo C:\src\web --profile assess --osv
python -m silentblue scan --repo C:\src\api --profile assess --osv
python -m silentblue scan --repo C:\src\ui --profile assess --osv
python -m silentblue deploy --repo C:\src\web --url https://app.example --deploy-dir C:\src\infra
```

Accept each threat model in a session before the assess scan that should use it. `--profile assess --osv` is the comprehensive one-shot for that path. A later `scan` without `--osv` replaces the report and drops the advisory rows. `batch` stays a detect-only list. It does not assess, query OSV, draft a model, or deploy.

```powershell
python -m silentblue batch --list examples/repos.txt
```

`examples/repos.txt` is one path per line. Blank lines and lines that start with `#` are skipped.

Session. Open one prompt per repository. `/quit` before the next path. On macOS and Linux, use `/src/web`.

```powershell
python -m silentblue run --repo C:\src\web
```

In that prompt, complete the one-repository session steps through assessment, then `/quit`. Do the same for `C:\src\api`, then `C:\src\ui`.

Deploy is a separate prompt on the repository that holds the edge. In this example the frontend repo is that repository, and the Terraform lives beside it, so the live request is set before the prompt and the extra directory is passed on the command line:

```powershell
$env:SILENTBLUE_DEPLOY_URL = "https://app.example"
python -m silentblue run --repo C:\src\web
```

On macOS and Linux:

```bash
export SILENTBLUE_DEPLOY_URL=https://app.example
python -m silentblue run --repo /src/web
```

Type `/deploy`, then `yes`. The session reads files inside `C:\src\web`. When the edge files are only in `C:\src\infra`, run this from the command line instead of a fourth prompt:

```powershell
python -m silentblue deploy --repo C:\src\web --url https://app.example --deploy-dir C:\src\infra
```

The edge threat model is the frontend model. It should name the public listener, the origin, and the data store. After `/deploy`, type `/model draft` if those deployment gaps should become assets, then `/model accept` and `/scan`.

On macOS and Linux the same commands run in the terminal, with `/src/web` and `/src/infra` in place of the Windows paths.

A later prompt could read a workspace file kept outside those trees. This version does not read that file. The roles are the order you already run by hand:

```json
{
  "name": "product",
  "repos": [
    {"role": "frontend", "path": "C:/src/web"},
    {"role": "backend", "path": "C:/src/api"},
    {"role": "components", "path": "C:/src/ui"}
  ]
}
```

These path strings are examples. A Windows path in that file uses forward slashes, as in `C:/src/web`. A Mac or Linux path uses `/src/web`.



### Deploy

Run this after a source report exists for that repository. `findings.json` has to be there. Deploy appends rows to that report. Verdict `declared` comes from the files. Verdict `observed` comes from the one request, or from the account snapshot. `remediate` does not turn these rows into patches. A second deploy replaces the previous deployment rows and leaves the source rows in place.

The files it reads are Terraform (`.tf`), compose files, `nginx.conf`, and YAML under a directory named `deploy`, `infra`, `k8s`, `kubernetes`, `helm`, `nginx`, `proxy`, or `gateway`. `--deploy-dir` adds one more real directory, inside or outside the repository. Links that leave that directory are not opened.

Command line:

```powershell
python -m silentblue deploy --repo C:\path\to\repo --url https://app.example --snapshot C:\secrets\account.json --deploy-dir C:\src\infra
```

On macOS and Linux, use `/path/to/repo`, `/path/to/account.json`, and `/src/infra`.

Leave off `--url` when you only want the file review. Leave off `--snapshot` when you have no account file. Leave off `--deploy-dir` when the edge files are already in the repository.

Session. The prompt has no flags. Put the URL and the snapshot in the environment before `run`, then:

```text
/deploy
```

The prompt prints three lines and waits:

```text
deployment files  4
url  https://app.example
account  C:\secrets\account.json
Continue? yes/no
```

On macOS and Linux the account line is `account  /path/to/account.json`.

`yes` runs the review. `no` leaves the report unchanged. `url  not set` means no request is made. `account  not observed` means the snapshot was not set. An external `--deploy-dir` is command-line only. The session reviews the repository you opened.

The account file is JSON, outside the repository:

```json
{
  "listeners": [{"port": 443, "protocol": "https"}],
  "rules": [{"port": 22, "cidr": "0.0.0.0/0"}],
  "waf_attached": false,
  "public_origin": false
}
```

`SILENTBLUE_DEPLOY_URL` and `SILENTBLUE_DEPLOY_SNAPSHOT` are the environment names. A flag on the command line wins over the environment. The URL is `http` or `https`, with a host and no password in it. Certificate checks stay on. One GET is sent. A redirect to another host is written down and not followed. The snapshot is refused when it sits inside the repository you are reviewing.

Declared gaps are an origin with no proxy or load balancer, a public listener left on clear text, a public listener with no WAF attached, an admin or data port open to the whole internet, and a proxy that copies a client-supplied forwarded header. Observed gaps are the same facts taken from the snapshot, plus the certificate name and expiry, a missing HTTPS redirect, and cookie flags on `Set-Cookie`. A WAF that is attached is a control present. It is not evidence the WAF stops an attack.

After deploy, type `/model draft` when the edge should join the threat model, then `/model accept` and `/scan`.

### From code

`silentblue.sdk` is the same order for a caller. Threat-model draft and accept stay in the session.

```python
from silentblue.sdk import deploy, scan

scan(r"C:\src\web")
scan("/src/web")
scan(r"C:\src\web", osv=True)
scan(r"C:\src\web", profile="assess")
scan(r"C:\src\api", profile="assess")
scan(r"C:\src\ui", profile="assess")
deploy(
    r"C:\src\web",
    url="https://app.example",
    snapshot=r"C:\secrets\account.json",
    deploy_dir=r"C:\src\infra",
)
```

On macOS and Linux the same calls use `"/src/web"`, `"/src/api"`, `"/src/ui"`, `"/path/to/account.json"`, and `"/src/infra"`.

`scan` uses detect until `profile="assess"`. `osv=True` queries OSV for that call, `fresh=True` ignores prior findings and checkpoints, and `output_dir=...` overrides the `./scans` base directory. `clean(repo)` removes generated reports, remediation cases, and checkpoints for one repository. `deploy` makes no model call.

## Use a model

Detect, ingest, batch, and deploy do not need a key. Assess, remediate, and validate do. Deploy's one request uses the URL you pass, not the model key.

```powershell
Copy-Item .env.example .env
```

On macOS and Linux:

```bash
cp .env.example .env
```

Edit `.env` in this directory and set `SILENTBLUE_API_KEY` to a key for the provider you want. `SILENTBLUE_PROVIDER` is `openai`, `anthropic`, `grok`, or `gemini`. `gpt`, `claude`, `xai`, and `google` are aliases. Leave `SILENTBLUE_BASE_URL` and `SILENTBLUE_MODEL` commented to use that provider's default endpoint and model. The defaults are listed in `.env.example`. To route the second-layer verification pass to a different provider or model (for example, a stronger reasoning model paired with a cheaper D4 reader), set `SILENTBLUE_VERIFY_PROVIDER`, `SILENTBLUE_VERIFY_MODEL`, and optionally `SILENTBLUE_VERIFY_BASE_URL` / `SILENTBLUE_VERIFY_API_KEY`.

Run `python -m silentblue setup` again. It should print `env file:` with the path of your `.env`, and `assess key: present`. It still does not print the key and does not call the provider.

The prompt order for a new or existing repository, including assessment and deploy, is in [How to run](#how-to-run). The same review as one shot:

```powershell
python -m silentblue scan --repo examples/sample --profile assess
python -m silentblue deploy --repo examples/sample --url https://app.example
python -m silentblue remediate --repo examples/sample
python -m silentblue validate --repo examples/sample
```

`remediate` writes `scans/sample/security-remediation/<case_id>.json` and does not change source. Add `--fix` only when you want an accepted patch applied. Without a key, these three commands exit 2 and write no report.

Put the env file at `~/.silentblue/.env` instead when you scan this Silent Blue checkout. That path is the home directory on Windows, macOS, and Linux. On Windows it is the user profile, and Python accepts the `~` spelling. A `.env` inside the repository being scanned is ignored.

## More commands

```powershell
python -m silentblue doctor
python -m silentblue batch --list examples/repos.txt
python -m silentblue ingest --repo examples/sample --sarif scans/sample/security-scan/<timestamp>_report.sarif
python -m silentblue clean --repo examples/sample
python -m silentblue gc
```

`doctor` repeats the setup checks, including the model route, and makes no network call. The [troubleshooting guide](docs/troubleshooting.md) starts from that output. `batch` runs a detect scan for each path in the list. Blank lines and lines that start with `#` are skipped. `ingest` reads a SARIF 2.1.0 file. Use the `*_report.sarif` file from the scan you just ran. `clean` removes generated reports, remediation cases, and cached checkpoints for one repository (`--all` removes the drafted threat model too). `gc` prunes old checkpoints and leaves reports on disk.

Artifacts land outside the scanned repository in `scans/<repo>/security-scan/` (or `<output-dir>/<repo>/security-scan/` when `--output-dir` or `SILENTBLUE_OUTPUT_DIR` is set):

- `findings.json` — typed report (`findings` first, followed by `dropped` and `coverage`), replaced on the next scan. This is the file an agent should read
- `coverage.json` — standalone per-file detector and model coverage ledger
- `latest.md`, `latest.html`, `latest.pdf`, `latest.sarif` — canonical copies of the latest run
- `<repo>_<timestamp>_report.md` — the same findings as labeled text. Earlier timestamped reports rotate into `history/`
- `<repo>_<timestamp>_report.html` — the same labels in one self-contained file
- `<repo>_<timestamp>_report.pdf` — the Markdown text
- `<repo>_<timestamp>_report.sarif` — SARIF 2.1.0 for code-scanning tools
- `<repo>_<timestamp>_report.yaml` — the same fields as `findings.json`. Written only when `--format` includes `yaml`

A run manifest is written to `scans/<repo>/` (or to `--manifest-dir`). Checkpoints live under the state directory (`SILENTBLUE_STATE_DIR`, or `~/.silentblue/state`), which must sit outside the repository. That state path is the home directory on Windows, macOS, and Linux.

## Pipeline


| Stage            | What it does                                                          | Model call           |
| ---------------- | --------------------------------------------------------------------- | -------------------- |
| D0 Scope         | Walks the repository and drops anything that resolves outside it      | No                   |
| D1 Context       | Records languages, manifests, and control-related paths               | No                   |
| D2 File list     | Writes the model file list and carries open model findings. Skipped by detect | No                   |
| D3 Units         | Cuts that list into units                                             | No                   |
| D4 Assessment    | Reviews unresolved access-control paths first, then reads each unit. A bad reply is retried once. A cited line becomes a finding | Assess only          |
| D5 Bind          | Keeps model findings whose lines still exist, then adds detector rows. OSV runs after this stage only when the scan asks for it | No                   |
| D6 Review        | After every list path was read, runs one miss pass on clean product files (and single-row refute only when `verify: off`). Secrets and specimens are not sent | Assess only          |
| D7 Dedup         | Collapses nearby detector hits and leaves model findings intact       | No                   |
| D8 Prioritize    | Runs reachability and role classification, assigns cross-file `cluster_id`s, orders gaps, and keeps minted case ids | No                   |
| verify           | Optional second-layer evidence-first verification (cluster sampling for size ≥ 4, then `±40`-line packets + 1 `need_context` hop, host citation gate) | Assess (`auto`) or `--verify` |
| D9 Report        | Writes schema `1.2` JSON, Markdown, SARIF, HTML, and PDF from one object (with `Verification` section when run). YAML when `--format` includes it | No                   |
| D10 Remediate    | Writes one case file per confirmed gap. Report-only unless `--fix`    | One call per gap     |
| D11 Validate     | Three reviewers read a temporary copy. The host records the verdict   | Three calls per case |
| deploy           | Reads the edge files and one named URL. Appends candidate gaps        | No                   |


`--stop-after` accepts `d0` through `d9`. Analysis stops at that stage. A successful scan still writes the report, so `--stop-after d0` produces an empty finding list and the scope metrics. On the detect profile, D2, D3, D4, and D6 are skipped. D10, D11, and `deploy` are separate commands. `scan` leaves source unchanged.

An assess run still reads source when the model names no controls. The report is hollow only when no source unit was built and the detectors also reported nothing. That empty result is untrusted. A reply that is not JSON is retried once. A second failure records a skip reason and leaves the review incomplete. A call that raises is marked degraded. The estimate printed before `yes` prices the measured work for that run. The allowance still stops at `max_calls`. `follow_up_calls` and `verify_calls` report those extra counts.

## Commands


| Command     | Purpose                                                                         |
| ----------- | ------------------------------------------------------------------------------- |
| `setup`     | Confirm Python, config, and the state directory                                 |
| `doctor`    | Same checks, with no network calls. Reports whether a CA bundle loads           |
| `estimate`  | Count in-scope files and bytes, and preview model call/cost allowance (`--profile assess`, `--verify/--no-verify`) |
| `run`       | Open the session. Reuses `findings.json` when present (`--fresh` forces opening detect). Prints the start walkthrough and budget advice. `/budget`, `/help budget`, `/cost`. Sentences map to slash commands. Step order is in How to run |
| `scan`      | Run the detect pipeline. `--profile assess` adds the model review. `--verify/--no-verify` toggles second-layer verification. `--osv` queries OSV. `--fresh` ignores prior findings and checkpoints. `--resume` continues a saved run and `--max-calls N` sets the calls for that invocation. `--output-dir` sets the external output root |
| `verify`    | Run the second-layer verification agent on an existing `findings.json` and rewrite the reports |
| `prompts`   | List or inspect versioned prompt templates (`list` or `show <id>`, including `SILENTBLUE_PROMPTS_DIR` overrides) |
| `deploy`    | Review edge files and one named URL. Appends gaps to the current report         |
| `remediate` | Write case files under `scans/<repo>/security-remediation`. `--fix` applies accepted patches |
| `validate`  | Record a host verdict on each case. Source stays unchanged                      |
| `ingest`    | Import SARIF 2.1.0 results into the report                                      |
| `batch`     | Detect-scan every repository in a list                                          |
| `clean`     | Remove generated reports, remediation cases, manifests, and checkpoints for one repository (`--all` removes the threat model too) |
| `gc`        | Prune old checkpoints. Reports already written are left in place                |




## Exit codes


| Code | Meaning                                                                 |
| ---- | ----------------------------------------------------------------------- |
| 0    | The scan finished, wrote a report, and the release gate passed          |
| 1    | The run failed, an assess stage was degraded, an OSV query did not complete, the model review is incomplete, or a product gap is open |
| 2    | The config, scope, path, or a missing assess credential refused the run |


An empty scope exits 2 and writes no report. An `--output-dir` inside the scanned repository, or a symlinked output directory, exits 2 and is not followed. The meaning of each failure line is in the [troubleshooting guide](docs/troubleshooting.md).

## Configuration

The detect profile ships with the package. `--config` must point at a file outside the repository. A `config.local.yaml` beside that file overrides it and must also live outside the repository. A `config.yaml` discovered inside the repository is ignored.

`advisories: osv` in that config turns on the OSV query for a one-shot `scan`. `verify: off | auto | on` (or `SILENTBLUE_VERIFY` in `.env`, or `--verify`/`--no-verify` on the CLI) controls the second-layer verification pass; `assess` defaults to `auto` and `detect` stays `off`. `SILENTBLUE_VERIFY_PROVIDER`, `SILENTBLUE_VERIFY_MODEL`, `SILENTBLUE_VERIFY_BASE_URL`, and `SILENTBLUE_VERIFY_API_KEY` optionally route verification to a separate model. `SILENTBLUE_PROMPTS_DIR` points to a real directory of override Markdown prompt templates outside the scanned repository (in-repo paths and symlinks/junctions are refused). The session stays offline until `/scan osv` or `/scan assess osv`. `SILENTBLUE_OSV_URL` in `.env` is the HTTPS endpoint that query POSTs to. When it is unset, the query uses `https://api.osv.dev/v1/querybatch`. `SILENTBLUE_CA_BUNDLE` names a CA file outside the repository being scanned. When it is unset, the query uses the system bundle. `setup` prints `ca bundle: missing` and the fix when that bundle cannot be loaded.

Scope defaults skip VCS metadata, virtual environments, `node_modules`, `bower_components`, `site-packages`, build/coverage outputs (`dist`, `build`, `target`, `out`, `.next`, `.nuxt`, `coverage`), and files larger than 512 KiB. Optional `scope.vendor_globs`, `scope.generated_globs`, `scope.test_globs`, and `scope.product_globs` override role classification for custom layouts. Directory links, including Windows junctions, are never followed. File links are inventoried only when `scope.follow_symlinks` is true and the target stays inside the repository. The default is false.

## Findings

Each finding names a control family, a rule, a file and line, a case id, a path role, and a remediation note. The role is `product`, `test`, `specimen`, `docs`, `vendor`, or `generated`. Runnable scripts under `scripts/`, `tools/`, and `bin/` remain `product` paths and receive reachability and remediation checks; tests, fixtures, mocks, and probes use verdict `hygiene` (`Severity: info`, `CVSS: none`), and `vendor`/`generated` stay off the release gate in the Appendix. Unreachable source patterns on Python taint-required rules use verdict `latent` (`Severity: low` or `info`, `CVSS: none`); posture/transport rules such as `tls-verify-disabled` are never demoted to `latent`. The product-gap count is the release gate. The other roles stay on the record. Case ids look like `sb1_` plus 32 hexadecimal characters, and recurring patterns share a cross-file `cluster_id` (`cl1_…`). They join `findings.json`, the Markdown report, the SARIF `partialFingerprints["sbFindingId/v1"]` field, and `scans/<repo>/security-remediation/<case_id>.json`. When second-layer verification dismisses a finding (with a verified packet citation), it moves to the Appendix and carries a SARIF `suppressions` entry; `escalated_from_latent` rows return to the release gate. `findings.json` is schema `1.2` (`1.0` and `1.1` still load). Active source findings carry a report `number`, a CVSS v3.1 score, and a CVSS vector in the same band as their severity. An OSV finding keeps the score and vector from the advisory (or `Severity: low` and `unrated by upstream advisory` when the advisory carries no score), plus `advisory_id` and the package `component`. Unimported packages close as `already_clear`, and backup or unreferenced requirement snapshots (`requirements_backup.txt`, `requirements.old`, etc.) close as `inactive_manifest`. A source finding's component is the file. Severity remains the Silent Blue rank used to order the report.

In Markdown, HTML, PDF, and `/finding`, the heading is the display number, such as `sam-1` for a repository named sample. `/finding 1` and `/finding sam-1` open that same gap. A sentence under the heading gives the severity, rule, file, line, and case id. The finding then uses Title, CVSS, Description, Why it matters, Impact, Evidence, and Remediation (plus Verification when second-layer verification ran, and Threat model when that finding has one). When verification ran, the report also includes a `Verification` section listing the prioritized P1/P2/P3 cluster action queue, escalated `latent` rows, rule signal vs noise, and recurring defect hints. Evidence is a fenced block named with the file. Remediation names the file and line and the control to write there. It does not include a proof of concept. A dependency advisory names the lockfile, the fixed version when one is newer than the installed version, and the command that refreshes that lockfile. Certificate verification stays on. The JSON summary is repeated at the end under Record. The YAML file uses the `findings.json` field names rather than these labels.

Findings are candidates. The deterministic pass covers Python, JavaScript, TypeScript, Ruby, C, C++, Rust, Go, Java, PHP, C#, and shell. The checks look for secrets and default passwords, SQL and document-query construction, directory filters, shell execution, dynamic code execution, templates compiled from strings, headers and markup taken from request data, outbound URLs, file paths, and redirect targets taken from the request, unsafe object decoders, weak password hashes and token generators, unauthenticated ciphers, JWT verification turned off, cookie flags turned off, CSRF checks turned off, request bodies copied into models, request limits turned off, debug flags, host and browser controls turned off, logging turned off, dependencies that are not an exact pin, cleartext dependencies, installs that turn verification off, a relative CA bundle that is not in the repository, downloads piped into a shell, and wide workflow permissions. On C and C++ they also look for unbounded libc string/scan sinks, stack buffers shorter than a literal memcpy/read/I2C/SPI/HAL length, and locals used before initialization. Across languages they also catch multi-line SSRF/path/redirect splits, prototype pollution, unsafe XML entity parsers, session cookies missing SameSite, containers running as root or privileged, GitHub Actions that are unpinned or triggered via workflow_run, framework authz disabled (permitAll / empty permission classes / `$fillable=['*']`), object loads by request id without an owner check, non-constant-time secret compares, fixed crypto IVs, and C format-string sinks. Assess also reviews Dockerfiles, workflows, Terraform, and selected app config files. Tokens in web storage, credentials in logs, certificate checks, and open cross-origin settings remain in the same pass. PyPI and npm declarations are the pin check. A lockfile in the same directory (`package-lock.json`, `poetry.lock`, or `Pipfile.lock`) that names the package suppresses the pin finding.

The assess pass uses those families. In an excerpt it can also record a login or upload handler with no limiter in the shown lines, an object id with no owner comparison, and a password login with no expiry and no second factor in the shown lines. A clean report means these checks did not record a gap. Detect and assess do not prove a deployed limit or review process evidence. They send no traffic unless the scan is run with `--osv` or `/scan osv`, which reads resolved lockfile versions, or an exact manifest pin when that directory has no lockfile, and records one `dependency-vulnerable` finding per advisory. A lockfile hit records whether the package is direct or transitive. The lockfiles are `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `gradle.lockfile`, `packages.lock.json`, and `conan.lock`. `pom.xml` contributes an explicit version only when the directory has no Gradle lockfile. A range with no lockfile is not sent. Deploy sends one request to the URL you name and records deployment gaps as candidates.

Logs and report text pass through redaction for secret-shaped values. File paths are kept so a reviewer can open the line.

### Access control

Every scan lists the entry points an outside caller can reach and follows each one into the helpers it calls. Supported frameworks are FastAPI, Flask, Django and Django REST framework, Gradio, Dash, Streamlit, Chainlit, Socket.IO, GraphQL, MCP tools, Lambda handlers, Express-style routers, Next.js routes, and server actions. The checks look for:

- Entry points with no authentication, including a login that only hides part of the interface while the server handler can be called directly.
- Auth checks that let requests through on an error or a missing setting, and identity taken from a header or field the caller controls.
- Records loaded or changed by a caller-supplied id without an ownership check (IDOR).
- Similarity and text searches over stored user content, such as past chat questions, that return other users' content without an owner filter or redaction.

Each finding's description ends with the request path. When no authentication exists anywhere in the repository, the scan reports one medium, `inconclusive` finding so you can confirm whether a gateway enforces it.

An assess scan starts by sending unresolved request paths to the model, one per call, using up to a quarter of the budget, or all of those paths when the budget has room for the whole run. Set `budgets.access_review_share` to change that share, or to `0` to turn it off. Long files are read in up to four overlapping sections (`budgets.max_sections_per_file`), and the report names any file that was still read only in part. The estimate shows these calls as `access_review_calls` and `long_file_calls`.

The report's `Access control coverage` section and the `access` field in `findings.json` show how many entry points are protected, public, have a gap, touch no data, or were not reviewed. Frameworks without support yet, such as Spring, ASP.NET, Go, Rails, and Laravel, are named there. Threat-model drafts also record principals, private data, and public routes.

## Develop

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

Python callers use `silentblue.sdk`:

```python
from silentblue.sdk import clean, deploy, scan, verify
```

`scan` uses the detect profile unless `profile="assess"` is set. Pass `osv=True` to query OSV, `verify=True` (or `False`) to toggle second-layer verification, `fresh=True` to ignore prior findings and checkpoints, or `output_dir=...` to override `./scans`. `verify` runs second-layer verification against an existing `findings.json` and rewrites the reports. `clean` clears generated outputs and checkpoints for a repository. `deploy` makes no model call. The call order for one repository and for several is in [From code](#from-code). The CI workflow in `.github/workflows/silentblue.yml` runs the test suite and a detect scan. That scan does not pass `--osv`.

See [docs/architecture.md](docs/architecture.md) for the stage contracts and the safety boundaries.

## Release notes

### 0.9.8

- **Placeholder secrets:** Stand-in values such as `your-novita-api-key`, `your-xai-api-key`, and masked keys are closed instead of reported. Model findings that cite only those lines are dropped. `.mdx` documentation is treated as docs.
- **Protocol labels:** OAuth and token-protocol names such as `refresh_token`, `access_token`, and `client_credentials` are closed instead of reported as hardcoded secrets. A real token value on the same kind of constant still reports.
- **Example keys:** A credential value that contains `Example`, including in the middle of the string, is closed as a specimen. A live-shaped key without that mark still reports.
- **Redacted keys:** A credential value that contains `REDACTED`, including in the middle of an AWS-shaped key, is closed as a specimen. A live-shaped key without that mark still reports.
- **Cost and usage token fields:** Assignments such as `output_cost_per_reasoning_token: "reasoning_tokens"` are closed. Those names are rates or count fields, and the values are field names, not credentials. A real `ACCESS_TOKEN` or `api_key` value still reports.
- **Default passwords:** A password set to a well-known default still reports as `default-credential`, including `changeme`, `Default_Password`, `admin`, and names such as `db_password` or `DEFAULT_PASSWORD` in source, JSON, and YAML. Stand-in values such as `your-password` stay closed.
- **Masked secrets:** Hidden, masked, or redacted stand-ins such as `api_key = " *** Hidden ***"` are closed. A real `api_key` or token value still reports.
- **Stand-in words and wrappers:** Common repo markers close whether or not they are wrapped, including `[Redacted]`, `[Filtered]`, `[Placeholder]`, `INSERT_KEY_HERE`, and dummy live shapes such as `ghp_xxxxxxxxxxxxxxxxxxxx`. Brackets and similar wrappers do not change the result. A real key and a default password still report.
- **Report redaction:** A remaining real secret is shown as `[hidden by report]` in the finding evidence. That marker is the report hiding the live value. A source value of `[Redacted]` is a stand-in and is not reported.
- **Secret-store references:** A webhook or credential field set to a reference such as `secrets.action_monitoring_slack` or `${{ secrets.NAME }}` is closed. That value is a name in the secret store, not a URL and not a literal secret. A real key still reports.
- **Report order:** Product findings are numbered from 1 and grouped by severity. The summary counts those same product gaps. The findings index gives Title the remaining width and keeps CVSS narrow.
- **Refresh:** `/refresh` and `silentblue refresh` rewrite an existing report with the current checks. The refresh makes no model calls. A new assess after a version change is still a full review.
- **Request code execution:** Detect follows caller data from an entry point to `eval`, `exec`, a shell, unsafe deserialization, or a string template, including across files. An unauthenticated route that reaches that sink is critical, CVSS 9.8. An authenticated route that still runs caller data stays high. `/refresh` writes the same finding into an existing report with no model calls. A missing login on a data-only route stays an access-control finding.

### Unreleased

- **Call limit:** `max_calls` has no fixed upper limit, so runs that need more than 10,000 calls can be approved and finished. Environment overrides are checked the same way as the config file.
- **Resume with a new allowance:** Each resume gets its own call and cost allowance. When a run stops, the outcome reports where it stopped and how many calls remain. Continue with `/scan resume N`, `--max-calls N`, or a number typed at the prompt.
- **Saved progress:** Resume no longer repeats finished long-file sections, refute and miss-pass calls, or cluster checks, and it keeps OSV results. A resume with nothing usable saved stops with an error.
- **Cost ceiling:** When `SILENTBLUE_MAX_COST_USD` stops a run, the outcome says so.

### 0.9.7

- **Measured budgets:** Budgets are counted from the work a specific run will do. Before assess, resume, or verify, the session shows that breakdown and asks you to approve new `max_calls` and `workers` when needed. Earlier runs refine the assumptions.
- **Resume:** Resume continues a follow-up pass or long file the budget cut short, and keeps verification results already recorded.
- **Case ids:** Several findings on or near the same line no longer stop a scan with `duplicate case id`.
- **Access control:** An entry-point inventory across Python and JavaScript/TypeScript frameworks, with checks for missing or UI-only authentication, fail-open auth, spoofable identity, IDOR, and unscoped searches over user content. Assess reviews unresolved request paths first on a reserved share of the budget. Reports include access-control coverage.
- **Long files:** Assess reads up to four overlapping sections per file and reports files read only in part.
- **Keeping access findings:** Access findings on callbacks stay reachable, common category names such as `IDOR` map to access control, and dismissing one requires citing a control.

### 0.9.6

- **Reachability & posture rules:** Posture/transport rules (`tls-verify-disabled`, `debug-enabled`, weak crypto, disabled auth/CSRF, privileged containers, etc.) are no longer demoted to `latent`. Narrowed `_CONFIG` so identifiers such as `tls.Config` do not trigger demotion. Non-Python files fail open; Python reachability now traces keyword args and 2-hop intra-procedural local assignments. Reachability runs in D8 before verification and report rendering.
- **Path ownership & shebangs:** Added `vendor` and `generated` roles alongside `test` expansion (`mocks`, `fakes`, `stubs`, `testdata`, `e2e`, `conftest.py`, `*Test.java`, `*Tests.cs`, `*.pb.go`, `*_pb2.py`, `zz_generated.*`, `*.min.js`, generated-file headers, `.gitattributes` `linguist-vendored`/`linguist-generated`, and optional `ScopeConfig` glob overrides). Added shebang detection on extensionless scripts (e.g. ZTP shell/Python).
- **Detector precision, clustering, CVSS & remediations:** Case-sensitive, receiver-excluded `_EVAL` so `db.Exec`/`regex.exec` stop firing as `dynamic-eval` (Go SQL assembly routed to `sql-unparameterized`); language/extension gating for non-code files; tighter placeholder/constant-key/logging-metadata checks; cross-file `cluster_id` (`cluster.py`); Integrity (`I`) impact added to MITM/supply-tamper/container-root CVSS vectors; multi-line `http://` guard for TLS remediations.
- **Isolated prompt templates:** Moved all inline prompts to versioned Markdown files under `src/silentblue/prompts/*.md` (packaged in wheel, hashed into `ruleset_digest`, overridable via `SILENTBLUE_PROMPTS_DIR` outside the repo, inspectable via `silentblue prompts list|show` and `/prompts` / `/prompt <name>`).
- **Second-layer verification agent (`verify`):** Replaces single-line D6 refute on `assess` (`verify: auto`), and runs standalone via `silentblue verify --repo <dir>`, `scan --verify`, `silentblue.sdk.verify`, or `/verify`. Clusters of ≥ 4 findings are sampled via `verify-cluster`; remaining first-party and `latent` rows are inspected with `±40`-line evidence packets, caller hits, and 1-hop `need_context` lookups via `verify-finding`. Host gates require verified packet citations, block live-secret dismissal, and recompute CVSS deterministically. Supports separate `SILENTBLUE_VERIFY_PROVIDER` / `SILENTBLUE_VERIFY_MODEL`. `findings.json` is now schema `1.2` (`1.0`/`1.1` remain readable).

### 0.9.5

- Cost estimates price the built model review list (`review_files`) with D6-shaped miss/refute follow-ups; Gemini thinking tokens count toward actual input cost when billed separately.
- Initialized git submodules are walked with the tree; missing `.gitmodules` checkouts appear under `/exclusions`, and changed submodule gitlinks expand into review paths.
- Secret fixture and instructional values close at detect time; non-live secrets can also close on assess evidence (`fixture` / `instructional`).
- C/C++ memory-safety pack covers unbounded libc sinks, format strings, stack buffer vs literal I2C/SPI/HAL/memcpy length, and uninitialized locals.
- Multi-line request-routing, hardening (prototype pollution, XXE, SameSite cookies, Docker/Compose, Actions pinning), frameworks (IDOR seeds, controls-off flags), and crypto heuristics (constant-time compare, static IV, JWT alg/key).
- Assess review lists include Dockerfiles, GitHub workflows, Terraform, and selected application config; Vue uses the JavaScript language pack.
- Miss pass still reviews files that only hold secrets or hygiene; latent product rows still skip miss. Regression corpora live under `tests/fixtures/` with `expectations.json`.