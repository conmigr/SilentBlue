"""List-price cost for an assess run.

Rates are short-context public list prices, in USD per one million tokens.
They are not an invoice. A provider can bill cached tokens, long context, or
regional traffic at a different rate. Set both price variables to replace the
table for the model you are calling.

The pre-run allowance follows the assess shape: one call per review-list unit,
then D6 miss/refute follow-ups, plus a small retry contingency. Prefer the
built review list size over the raw source-file count when both are known.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass

from silentblue.errors import UsageError

PRICE_DATE = "2026-11-18"
_ASSUMED_OUTPUT_TOKENS = 600
_CHARS_PER_TOKEN = 4
# Threat card, detector rows, symbol graph, and system text sit above the excerpt.
_REVIEW_PROMPT_TOKENS = 900
_FINDING_DENSITY = 4  # one expected refute candidate per N review files
_RETRY_EVERY = 10  # one parse-retry contingency per this many read units

# (provider, model) -> (input USD per 1M, output USD per 1M)
_RATES: dict[tuple[str, str], tuple[float, float]] = {
    ("openai", "gpt-6.1-terra"): (1.0, 5.0),
    ("anthropic", "claude-sonnet-5-5"): (2.0, 10.0),
    ("grok", "grok-4.7"): (2.0, 6.0),
    ("gemini", "gemini-4-hydrogen"): (1.5, 7.5),
}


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
    assess_calls = min(10_000, units + retries + miss + max(verify_calls, density // 4))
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
    if finding_count >= 200:
        notes.append(
            "For large finding sets, run detect first, then /verify (or scan --verify) "
            "so the call budget is spent on findings instead of re-reading the tree."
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
    if review_files >= 1000:
        return 24
    if review_files >= 500:
        return 16
    if review_files >= 200:
        return 12
    if review_files >= 80:
        return 8
    return 4


def rate_for(provider: str, model: str) -> tuple[float, float] | None:
    """Return USD per million input and output tokens, or None when unpublished."""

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
        return parsed
    return _RATES.get((provider, model))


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
        out_tok = _ASSUMED_OUTPUT_TOKENS * v_calls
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
    read_calls = min(max_calls, chunks)
    remaining = max(0, max_calls - read_calls)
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
    calls = read_calls + follow_up
    files_covered = min(files, read_calls * per_unit)
    files_in_unit = min(per_unit, files)
    unit_tokens = (max_excerpt_bytes * files_in_unit) // _CHARS_PER_TOKEN
    one_file = (max_excerpt_bytes // _CHARS_PER_TOKEN) + _REVIEW_PROMPT_TOKENS
    input_tokens = (unit_tokens + _REVIEW_PROMPT_TOKENS) * read_calls + one_file * follow_up
    output_tokens = _ASSUMED_OUTPUT_TOKENS * calls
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
    )


def actual_cost(
    input_tokens: int,
    output_tokens: int,
    *,
    provider: str,
    model_name: str,
    usage_known: bool,
    made_calls: bool,
) -> tuple[float | None, bool]:
    """Price reported usage. A detect run is zero. Missing usage stays unknown."""

    if not made_calls:
        return 0.0, True
    if not usage_known:
        return None, True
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
) -> tuple[int, int] | None:
    """Map provider usage into billable input/output counts.

    Gemini ``thoughts_token_count`` is billed separately and added to input.
    OpenAI/Grok reasoning tokens are already inside ``completion_tokens``.
    """

    if input_tokens is None or output_tokens is None:
        return None
    incoming = input_tokens
    outgoing = output_tokens
    if thinking_tokens and provider == "gemini":
        incoming += thinking_tokens
    return incoming, outgoing
