"""List-price cost for an assess run.

Rates come from the model catalog, in USD per one million tokens, at standard
(not batch, fast, or regional) list prices. Each call is priced when it returns:
cached input at the cached rate, cache writes at the write rate, thinking at the
output rate, and OpenAI requests above the long-context threshold at the long
rates. Set both price variables to replace the catalog input and output rates
for the model you are calling; cached tokens are then billed at that input rate.

The pre-run allowance follows the assess shape: one call per review-list unit,
then D6 miss/refute follow-ups, plus a small retry contingency. Prefer the
built review list size over the raw source-file count when both are known.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass

from silentblue.model_catalog import catalog_date, lookup
from silentblue.errors import UsageError

PRICE_DATE = catalog_date()
_ASSUMED_OUTPUT_TOKENS = 600
_CHARS_PER_TOKEN = 4
# Threat card, detector rows, symbol graph, and system text sit above the excerpt.
_REVIEW_PROMPT_TOKENS = 900
_FINDING_DENSITY = 4  # one expected refute candidate per N review files
_RETRY_EVERY = 10  # one parse-retry contingency per this many read units
# A typical review call for per-call comparisons between models.
TYPICAL_CALL_INPUT_TOKENS = 3000


@dataclass(frozen=True)
class Rates:
    """USD per one million tokens for one model. None falls back to ``input``."""

    input: float
    output: float
    cached_input: float | None = None
    cache_write: float | None = None
    long_threshold: int | None = None
    long_input: float | None = None
    long_output: float | None = None
    long_cached_input: float | None = None
    override: bool = False


@dataclass(frozen=True)
class SpendEstimate:
    """A pre-run allowance. Output tokens are assumed until usage is reported."""

    calls: int
    input_tokens: int
    output_tokens: int
    cost_usd: float | None
    rate_known: bool
    model_provider: str
    model_name: str
    price_date: str
    source_files: int = 0
    review_files: int = 0
    units: int = 0
    files_covered: int = 0
    follow_up_calls: int = 0
    verify_calls: int = 0
    output_per_call: int = _ASSUMED_OUTPUT_TOKENS
    access_calls: int = 0
    section_calls: int = 0


@dataclass(frozen=True)
class BudgetAdvice:
    """Size-based ceilings an operator should set before assess or verify."""

    workers: int
    assess_calls: int
    verify_calls: int
    current_workers: int
    current_max_calls: int
    under_provisioned: bool
    notes: tuple[str, ...]


def recommend_budget(
    *,
    source_files: int,
    review_files: int | None = None,
    finding_count: int = 0,
    max_files_per_unit: int = 4,
    current_workers: int = 4,
    current_max_calls: int = 40,
    access_candidates: int = 0,
    section_calls: int = 0,
) -> BudgetAdvice:
    """Recommend workers and call ceilings from inventory and finding volume.

    Assess needs one call per review-list unit plus miss/retry headroom.
    Verify is sized from open findings (cluster sampling plus individual leftovers),
    not from file units. Defaults (4 workers / 40 calls) are fine for small trees
    and will starve large repos before verification starts.
    """

    files = max(0, source_files if review_files is None else review_files)
    per_unit = max(1, max_files_per_unit)
    units = math.ceil(files / per_unit) if files else 0
    retries = units // _RETRY_EVERY
    miss = units
    density = max(0, finding_count) if finding_count > 0 else max(0, files // _FINDING_DENSITY)
    # Cluster triage: ~1 call per ~16 findings when many share a shape; leftover
    # first-party rows still need individual packets (~1 call per ~5 findings).
    verify_calls = min(10_000, max(0, density // 16 + density // 5))
    if density and verify_calls < 40:
        verify_calls = min(40, density)
    # The access review takes up to a quarter of the budget; plan for that share.
    access = min(max(0, access_candidates), max(10, (units + retries + miss) // 3))
    assess_calls = min(10_000, units + retries + miss + max(verify_calls, density // 4) + access + max(0, section_calls))
    workers = _recommend_workers(files)
    needed = max(assess_calls, verify_calls)
    under = current_max_calls < needed or (files >= 80 and current_workers < workers)
    notes: list[str] = []
    if under and current_max_calls < needed:
        notes.append(
            f"Current SILENTBLUE_MAX_CALLS={current_max_calls} is below the "
            f"~{needed} calls this repository size needs for a full assess+verify."
        )
        notes.append(
            f"Set SILENTBLUE_MAX_CALLS={max(assess_calls, verify_calls)} "
            f"(and optionally SILENTBLUE_WORKERS={workers}) in ~/.silentblue/.env, "
            "then quit and restart run."
        )
    if access or section_calls:
        notes.append(
            f"Includes {access} access-control review calls and {section_calls} calls for later sections of long files."
        )
    if finding_count >= 200:
        notes.append(
            "For large finding sets, run detect first, then /verify (or scan --verify) "
            "so the call budget is spent on findings instead of re-reading the tree."
        )
    if files >= 1000:
        notes.append(
            f"A full assess reads all {files:,} listed files and can add thousands of unchecked "
            "model findings. Accept a threat model first (/model draft, /model accept) so assess "
            "reads only changed and cited files, or use /verify on the existing report."
        )
    if not notes and needed:
        notes.append(
            f"Recommended ceilings for this size: workers={workers}, "
            f"assess≈{assess_calls} calls, verify≈{verify_calls} calls."
        )
    return BudgetAdvice(
        workers=workers,
        assess_calls=assess_calls,
        verify_calls=verify_calls,
        current_workers=current_workers,
        current_max_calls=current_max_calls,
        under_provisioned=under,
        notes=tuple(notes),
    )


def format_budget_advice(advice: BudgetAdvice) -> list[str]:
    """Render budget advice lines for estimate and session output."""

    lines = [
        f"recommended_workers: {advice.workers}",
        f"recommended_max_calls_assess: {advice.assess_calls}",
        f"recommended_max_calls_verify: {advice.verify_calls}",
    ]
    if advice.under_provisioned:
        lines.append(
            f"budget_warning: current workers={advice.current_workers}, "
            f"max_calls={advice.current_max_calls} look too small for this repository"
        )
    for note in advice.notes:
        lines.append(f"budget_advice: {note}")
    return lines


def _recommend_workers(review_files: int) -> int:
    """Parallel calls. Most provider accounts time out or rate limit above about a dozen."""

    if review_files >= 200:
        return 12
    if review_files >= 80:
        return 8
    return 4


def rate_for(provider: str, model: str) -> tuple[float, float] | None:
    """Return USD per million input and output tokens, or None when unpublished."""

    rates = rates_for(provider, model)
    if rates is None:
        return None
    return rates.input, rates.output


def rates_for(provider: str, model: str) -> Rates | None:
    """Full rates for a model: the price override, else the catalog, else None."""

    override = _override_rates()
    if override is not None:
        return override
    entry = lookup(provider, model)
    if entry is None:
        return None
    return Rates(
        input=entry.input,
        output=entry.output,
        cached_input=entry.cached_input,
        cache_write=entry.cache_write,
        long_threshold=entry.long_threshold,
        long_input=entry.long_input,
        long_output=entry.long_output,
        long_cached_input=entry.long_cached_input,
    )


def typical_output_tokens(provider: str, model: str) -> int:
    """Output tokens per call, thinking included, assumed before usage is known."""

    entry = lookup(provider, model)
    return entry.typical_output if entry is not None else _ASSUMED_OUTPUT_TOKENS


def price_call(
    rates: Rates,
    *,
    input_tokens: int,
    output_tokens: int,
    cached_tokens: int = 0,
    cache_write_tokens: int = 0,
) -> float:
    """Price one request. ``input_tokens`` includes cached and cache-write tokens.

    ``output_tokens`` must already include thinking. Above ``long_threshold`` the
    long rates apply to every token in the request.
    """

    cached = max(0, min(cached_tokens, input_tokens))
    written = max(0, min(cache_write_tokens, input_tokens - cached))
    fresh = input_tokens - cached - written
    long = rates.long_threshold is not None and input_tokens > rates.long_threshold
    if long:
        in_rate = rates.long_input if rates.long_input is not None else rates.input
        out_rate = rates.long_output if rates.long_output is not None else rates.output
        cached_rate = rates.long_cached_input
    else:
        in_rate = rates.input
        out_rate = rates.output
        cached_rate = rates.cached_input
    if cached_rate is None:
        cached_rate = in_rate
    write_rate = rates.cache_write if rates.cache_write is not None else in_rate
    total = fresh * in_rate + cached * cached_rate + written * write_rate + output_tokens * out_rate
    return total / 1_000_000


def call_cost(
    provider: str,
    model: str,
    *,
    input_tokens: int | None,
    output_tokens: int | None,
    thinking_tokens: int | None = None,
    cached_tokens: int | None = None,
    cache_write_tokens: int | None = None,
    thinking_separate: bool | None = None,
) -> float | None:
    """USD for one reply, or None when usage or the model price is unknown."""

    billed = billable_tokens(
        provider=provider,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        thinking_tokens=thinking_tokens,
        thinking_separate=thinking_separate,
    )
    if billed is None:
        return None
    rates = rates_for(provider, model)
    if rates is None:
        return None
    return price_call(
        rates,
        input_tokens=billed[0],
        output_tokens=billed[1],
        cached_tokens=cached_tokens or 0,
        cache_write_tokens=cache_write_tokens or 0,
    )


def _override_rates() -> Rates | None:
    override_in = os.environ.get("SILENTBLUE_PRICE_INPUT_PER_MILLION", "").strip()
    override_out = os.environ.get("SILENTBLUE_PRICE_OUTPUT_PER_MILLION", "").strip()
    if override_in or override_out:
        if not override_in or not override_out:
            raise UsageError(
                "set both SILENTBLUE_PRICE_INPUT_PER_MILLION and "
                "SILENTBLUE_PRICE_OUTPUT_PER_MILLION"
            )
        try:
            parsed = (float(override_in), float(override_out))
        except ValueError as exc:
            raise UsageError("price overrides must be numbers") from exc
        if parsed[0] < 0 or parsed[1] < 0:
            raise UsageError("price overrides must be zero or positive")
        return Rates(input=parsed[0], output=parsed[1], override=True)
    return None


def dollars(input_tokens: int, output_tokens: int, rate: tuple[float, float]) -> float:
    """Price one token pair at a per-million rate."""

    return (input_tokens * rate[0] + output_tokens * rate[1]) / 1_000_000


def format_usd(value: float | None, known: bool) -> str:
    """Render a cost for the command output and the report."""

    if not known or value is None:
        return "unknown"
    return f"{value:.4f}"


def estimate_spend(
    *,
    profile: str,
    source_files: int,
    max_calls: int,
    max_units: int,
    max_files_per_unit: int,
    max_excerpt_bytes: int,
    provider: str,
    model_name: str,
    review_files: int | None = None,
    expected_findings: int | None = None,
    verify: str = "off",
    access_calls: int = 0,
    section_calls: int = 0,
) -> SpendEstimate:
    """Bound an assess run by the call budget. Detect stays at zero.

    ``review_files`` is the model read list when known; otherwise the inventory
    source-file count is used. Follow-ups mirror D6: miss chunks over the review
    list, refute calls for expected open rows, a second refute slice for
    miss-added rows, and a small retry contingency. Everything still stops at
    ``max_calls``. ``max_units`` is reserved for callers and does not cap D3.
    """

    del max_units  # kept in the signature for callers; D3 does not apply a unit cap
    files = source_files if review_files is None else max(0, review_files)
    per_call_out = typical_output_tokens(provider, model_name)
    if profile != "assess":
        if verify != "on" or files <= 0:
            return SpendEstimate(
                0,
                0,
                0,
                0.0,
                True,
                "",
                "",
                PRICE_DATE,
                source_files,
                0,
                0,
                0,
                0,
                0,
            )
        est_findings = (
            max(0, expected_findings)
            if expected_findings is not None
            else max(1, source_files // _FINDING_DENSITY)
        )
        v_calls = min(max_calls, max(1, est_findings)) if est_findings else 0
        one_packet = (max_excerpt_bytes // _CHARS_PER_TOKEN) + _REVIEW_PROMPT_TOKENS
        in_tok = one_packet * v_calls
        out_tok = per_call_out * v_calls
        rate = rate_for(provider, model_name)
        cost = dollars(in_tok, out_tok, rate) if rate is not None else None
        return SpendEstimate(
            calls=v_calls,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=cost,
            rate_known=rate is not None,
            model_provider=provider,
            model_name=model_name,
            price_date=PRICE_DATE,
            source_files=source_files,
            review_files=0,
            units=0,
            files_covered=0,
            follow_up_calls=0,
            verify_calls=v_calls,
            output_per_call=per_call_out,
        )
    if files <= 0:
        return SpendEstimate(
            0,
            0,
            0,
            0.0,
            True,
            "",
            "",
            PRICE_DATE,
            source_files,
            0,
            0,
            0,
            0,
            0,
        )
    per_unit = max(1, max_files_per_unit)
    chunks = math.ceil(files / per_unit)
    access_calls = min(max_calls, max(0, access_calls))
    read_calls = min(max_calls - access_calls, chunks)
    remaining = max(0, max_calls - access_calls - read_calls)
    section_calls = min(remaining, max(0, section_calls))
    remaining -= section_calls
    retries = min(remaining, read_calls // _RETRY_EVERY)
    remaining -= retries
    miss = min(remaining, chunks)
    remaining -= miss
    findings = (
        max(0, expected_findings)
        if expected_findings is not None
        else max(0, files // _FINDING_DENSITY)
    )
    refute = min(remaining, findings)
    remaining -= refute
    second = min(remaining, max(0, miss // _FINDING_DENSITY))
    verify_calls = refute if verify in {"auto", "on"} else 0
    follow_up = retries + miss + refute + second
    calls = read_calls + follow_up + access_calls + section_calls
    files_covered = min(files, read_calls * per_unit)
    files_in_unit = min(per_unit, files)
    unit_tokens = (max_excerpt_bytes * files_in_unit) // _CHARS_PER_TOKEN
    one_file = (max_excerpt_bytes // _CHARS_PER_TOKEN) + _REVIEW_PROMPT_TOKENS
    input_tokens = (unit_tokens + _REVIEW_PROMPT_TOKENS) * read_calls + one_file * (follow_up + access_calls + section_calls)
    output_tokens = per_call_out * calls
    rate = rate_for(provider, model_name)
    cost = dollars(input_tokens, output_tokens, rate) if rate is not None else None
    return SpendEstimate(
        calls=calls,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cost_usd=cost,
        rate_known=rate is not None,
        model_provider=provider,
        model_name=model_name,
        price_date=PRICE_DATE,
        source_files=source_files,
        review_files=files,
        units=chunks,
        files_covered=files_covered,
        follow_up_calls=follow_up,
        verify_calls=verify_calls,
        output_per_call=per_call_out,
        access_calls=access_calls,
        section_calls=section_calls,
    )


def actual_cost(
    input_tokens: int,
    output_tokens: int,
    *,
    provider: str,
    model_name: str,
    usage_known: bool,
    made_calls: bool,
    spent_usd: float | None = None,
) -> tuple[float | None, bool]:
    """Price reported usage. A detect run is zero. Missing usage stays unknown.

    ``spent_usd`` is the sum of per-call prices and wins when present. Without
    it (checkpoints written before per-call pricing) the totals are priced at
    the model's plain input and output rates.
    """

    if not made_calls:
        return 0.0, True
    if not usage_known:
        return None, True
    if spent_usd is not None:
        return spent_usd, True
    rate = rate_for(provider, model_name)
    if rate is None:
        return None, False
    return dollars(input_tokens, output_tokens, rate), True


def billable_tokens(
    *,
    provider: str,
    input_tokens: int | None,
    output_tokens: int | None,
    thinking_tokens: int | None,
    thinking_separate: bool | None = None,
) -> tuple[int, int] | None:
    """Map provider usage into billable input/output counts.

    Thinking is billed at the output rate. OpenAI, Grok, and Anthropic already
    count it inside the output figure. Gemini's OpenAI-compatible endpoint
    leaves it out of ``completion_tokens``, so it is added to output.
    ``thinking_separate`` is what the reply itself showed; None means the reply
    did not say, and the provider decides.
    """

    if input_tokens is None or output_tokens is None:
        return None
    separate = provider == "gemini" if thinking_separate is None else thinking_separate
    outgoing = output_tokens
    if thinking_tokens and separate:
        outgoing += thinking_tokens
    return input_tokens, outgoing
