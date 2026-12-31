"""Cost estimates use the dated list-price table and reported token counts."""

from __future__ import annotations

import json

import pytest

from silentblue.cost import billable_tokens, dollars, estimate_spend, format_usd, rate_for
from silentblue.errors import UsageError
from silentblue.model import parse_thinking, parse_usage


def test_default_models_have_list_prices():
    assert rate_for("openai", "gpt-6.1-terra") == (1.0, 5.0)
    assert rate_for("anthropic", "claude-sonnet-5-5") == (2.0, 10.0)
    assert rate_for("grok", "grok-4.7") == (2.0, 6.0)
    assert rate_for("gemini", "gemini-4-hydrogen") == (1.5, 7.5)
    assert rate_for("openai", "custom-model") is None


def test_detect_estimate_is_zero():
    estimate = estimate_spend(
        profile="detect",
        source_files=10,
        max_calls=40,
        max_units=20,
        max_files_per_unit=4,
        max_excerpt_bytes=8000,
        provider="openai",
        model_name="gpt-6.1-terra",
    )
    assert estimate.calls == 0
    assert estimate.cost_usd == 0.0
    assert format_usd(estimate.cost_usd, estimate.rate_known) == "0.0000"


def test_budget_advice_scales_with_findings_and_flags_default_ceiling():
    from silentblue.cost import format_budget_advice, recommend_budget

    small = recommend_budget(source_files=20, review_files=20, finding_count=5, current_max_calls=40)
    assert small.workers == 4
    assert small.under_provisioned is False

    huge = recommend_budget(
        source_files=2000,
        review_files=1500,
        finding_count=9000,
        current_workers=4,
        current_max_calls=40,
    )
    assert huge.workers == 12
    assert any("unchecked model findings" in note for note in huge.notes)
    assert huge.verify_calls >= 1000
    assert huge.assess_calls > 40
    assert huge.under_provisioned is True
    text = "\n".join(format_budget_advice(huge))
    assert "recommended_max_calls_verify:" in text
    assert "budget_warning:" in text
    assert "SILENTBLUE_MAX_CALLS" in text


def test_assess_estimate_follows_review_list_and_d6_shape():
    estimate = estimate_spend(
        profile="assess",
        source_files=100,
        review_files=3,
        max_calls=40,
        max_units=20,
        max_files_per_unit=4,
        max_excerpt_bytes=8000,
        provider="openai",
        model_name="gpt-6.1-terra",
    )
    # 1 read unit + 1 miss chunk; refute density on 3 files is 0
    assert estimate.review_files == 3
    assert estimate.source_files == 100
    assert estimate.units == 1
    assert estimate.calls == 2
    assert estimate.follow_up_calls == 1
    assert estimate.cost_usd is not None
    assert estimate.cost_usd > 0
    dense = estimate_spend(
        profile="assess",
        source_files=20,
        review_files=20,
        expected_findings=5,
        max_calls=40,
        max_units=20,
        max_files_per_unit=4,
        max_excerpt_bytes=8000,
        provider="openai",
        model_name="gpt-6.1-terra",
    )
    # 5 read + 5 miss + 5 refute + 1 second-refute = 16
    assert dense.calls == 16
    assert dense.follow_up_calls == 11
    capped = estimate_spend(
        profile="assess",
        source_files=8,
        max_calls=1,
        max_units=20,
        max_files_per_unit=4,
        max_excerpt_bytes=8000,
        provider="openai",
        model_name="gpt-6.1-terra",
    )
    assert capped.calls == 1
    assert capped.follow_up_calls == 0
    assert dollars(1_000_000, 0, (1.0, 5.0)) == 1.0


def test_price_override_replaces_the_table(monkeypatch):
    monkeypatch.setenv("SILENTBLUE_PRICE_INPUT_PER_MILLION", "3")
    monkeypatch.setenv("SILENTBLUE_PRICE_OUTPUT_PER_MILLION", "9")
    assert rate_for("openai", "custom-model") == (3.0, 9.0)


def test_a_partial_price_override_is_refused(monkeypatch):
    monkeypatch.setenv("SILENTBLUE_PRICE_INPUT_PER_MILLION", "3")
    monkeypatch.delenv("SILENTBLUE_PRICE_OUTPUT_PER_MILLION", raising=False)
    with pytest.raises(UsageError):
        rate_for("openai", "gpt-6.1-terra")


def test_usage_is_read_from_each_provider_shape():
    chat = json.dumps(
        {"usage": {"prompt_tokens": 11, "completion_tokens": 7}, "choices": []}
    ).encode()
    assert parse_usage("openai", chat) == (11, 7)
    assert parse_usage("grok", chat) == (11, 7)
    messages = json.dumps({"usage": {"input_tokens": 5, "output_tokens": 2}}).encode()
    assert parse_usage("anthropic", messages) == (5, 2)
    assert parse_usage("openai", b"{}") == (None, None)


def test_thinking_tokens_are_read_when_the_provider_sends_them():
    chat = json.dumps(
        {
            "usage": {
                "prompt_tokens": 11,
                "completion_tokens": 7,
                "completion_tokens_details": {"reasoning_tokens": 3},
            }
        }
    ).encode()
    assert parse_thinking("openai", chat) == 3
    assert parse_thinking("grok", chat) == 3
    gemini = json.dumps({"usage": {"prompt_tokens": 4, "completion_tokens": 2, "thoughts_token_count": 6}}).encode()
    assert parse_thinking("gemini", gemini) == 6
    anthropic = json.dumps({"usage": {"input_tokens": 5, "output_tokens": 2}}).encode()
    assert parse_thinking("anthropic", anthropic) is None
    assert parse_thinking("openai", b"{}") is None


def test_gemini_thinking_is_billed_as_output():
    assert billable_tokens(
        provider="gemini", input_tokens=4, output_tokens=2, thinking_tokens=6
    ) == (4, 8)
    assert billable_tokens(
        provider="openai", input_tokens=11, output_tokens=7, thinking_tokens=3
    ) == (11, 7)
    assert billable_tokens(
        provider="openai", input_tokens=None, output_tokens=7, thinking_tokens=3
    ) is None
