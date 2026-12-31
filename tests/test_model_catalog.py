"""Model catalog, per-call pricing, and the opt-in cost comparison."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from silentblue.model_catalog import load_catalog, lookup
from silentblue.cli import app
from silentblue.cost import actual_cost, call_cost, price_call, rates_for
from silentblue.errors import UsageError
from silentblue.model import (
    PROVIDERS,
    ModelReply,
    parse_cache,
    parse_thinking,
    parse_usage,
    price_lines,
    thinking_separate,
)
from silentblue.models import AppConfig
from silentblue.runtime import StageContext

_BLUE = ("gpt-6-sol", "gpt-6-luna", "gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna")


def test_every_provider_default_is_in_the_catalog_at_its_previous_price():
    previous = {
        "gpt-6.1-terra": (1.0, 5.0),
        "claude-sonnet-5-5": (2.0, 10.0),
        "grok-4.7": (2.0, 6.0),
        "gemini-4-hydrogen": (1.5, 7.5),
    }
    for provider, spec in PROVIDERS.items():
        entry = lookup(provider, spec.default_model)
        assert entry is not None, provider
        assert entry.tier == "default"
        assert (entry.input, entry.output) == previous[spec.default_model]


def test_opt_in_models_are_listed_and_only_blue_openai_models_are_daybreak():
    catalog = load_catalog()
    for model_id in (*_BLUE, "claude-fable-5-2", "gemini-4-carbon", "gemini-4-neon"):
        assert catalog[model_id].tier == "opt-in"
    assert {item.model_id for item in catalog.values() if item.daybreak == "blue"} == set(_BLUE)
    assert lookup("openai", "claude-fable-5-2") is None
    assert (catalog["claude-fable-5-2"].input, catalog["claude-fable-5-2"].output) == (8.0, 40.0)
    assert catalog["gemini-4-neon"].cached_input == 0.15


def test_cached_input_is_billed_at_the_cached_rate():
    rates = rates_for("openai", "gpt-6-luna")
    assert rates is not None
    cost = price_call(rates, input_tokens=200_000, output_tokens=0, cached_tokens=100_000)
    assert cost == pytest.approx(0.1 * 0.10 + 0.1 * 0.01)


def test_openai_long_context_rates_apply_to_the_whole_request():
    rates = rates_for("openai", "gpt-6-sol")
    assert rates is not None
    short = price_call(rates, input_tokens=272_000, output_tokens=1000)
    long = price_call(rates, input_tokens=300_000, output_tokens=1000)
    assert short == pytest.approx((272_000 * 2.0 + 1000 * 10.0) / 1e6)
    assert long == pytest.approx((300_000 * 4.0 + 1000 * 15.0) / 1e6)


def test_gemini_compat_reply_bills_thinking_as_output():
    raw = json.dumps(
        {
            "choices": [{"message": {"content": "{}"}}],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 7,
                "total_tokens": 1195,
                "completion_tokens_details": {"reasoning_tokens": 188},
            },
        }
    ).encode()
    thinking = parse_thinking("gemini", raw)
    assert thinking == 188
    assert thinking_separate(raw, thinking) is True
    cost = call_cost(
        "gemini",
        "gemini-4-neon",
        input_tokens=1000,
        output_tokens=7,
        thinking_tokens=thinking,
        thinking_separate=True,
    )
    assert cost == pytest.approx((1000 * 3.0 + 195 * 15.0) / 1e6)


def test_openai_reasoning_is_not_counted_twice():
    raw = json.dumps(
        {
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 200,
                "total_tokens": 1200,
                "prompt_tokens_details": {"cached_tokens": 400},
                "completion_tokens_details": {"reasoning_tokens": 150},
            }
        }
    ).encode()
    assert thinking_separate(raw, 150) is False
    assert parse_cache("openai", raw) == (400, None)
    cost = call_cost(
        "openai",
        "gpt-6-sol",
        input_tokens=1000,
        output_tokens=200,
        thinking_tokens=150,
        cached_tokens=400,
        thinking_separate=False,
    )
    assert cost == pytest.approx((600 * 2.0 + 400 * 0.20 + 200 * 10.0) / 1e6)


def test_anthropic_cache_reads_and_writes_are_part_of_input():
    raw = json.dumps(
        {
            "usage": {
                "input_tokens": 1000,
                "cache_read_input_tokens": 2000,
                "cache_creation_input_tokens": 500,
                "output_tokens": 100,
            }
        }
    ).encode()
    assert parse_usage("anthropic", raw) == (3500, 100)
    assert parse_cache("anthropic", raw) == (2000, 500)
    cost = call_cost(
        "anthropic",
        "claude-fable-5-2",
        input_tokens=3500,
        output_tokens=100,
        cached_tokens=2000,
        cache_write_tokens=500,
    )
    assert cost == pytest.approx((1000 * 8.0 + 2000 * 0.20 + 500 * 10.0 + 100 * 40.0) / 1e6)


def test_operator_catalog_adds_and_reprices_models(tmp_path, monkeypatch):
    path = tmp_path / "ops.toml"
    path.write_text(
        '[models."my-model"]\nprovider = "openai"\ninput = 1.0\noutput = 2.0\n\n'
        '[models."gpt-6-sol"]\ninput = 1.5\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("SILENTBLUE_MODELS_FILE", str(path))
    assert rates_for("openai", "my-model").input == 1.0
    assert lookup("openai", "my-model").tier == "opt-in"
    sol = lookup("openai", "gpt-6-sol")
    assert (sol.input, sol.output, sol.origin) == (1.5, 10.0, str(path))


def test_operator_catalog_rejects_unknown_fields(tmp_path, monkeypatch):
    path = tmp_path / "bad.toml"
    path.write_text('[models."x"]\nprovider = "openai"\ninput = 1\noutput = 2\nprise = 3\n', encoding="utf-8")
    monkeypatch.setenv("SILENTBLUE_MODELS_FILE", str(path))
    with pytest.raises(UsageError, match="unknown field prise"):
        load_catalog()


class _Fixed:
    def __init__(self, reply: ModelReply) -> None:
        self.reply = reply

    def complete(self, system: str, user: str) -> ModelReply:
        return self.reply


def _ctx(provider: str, name: str, reply: ModelReply) -> StageContext:
    cfg = AppConfig(profile="assess")
    cfg.model.provider = provider
    cfg.model.name = name
    return StageContext(cfg, _Fixed(reply))


def test_each_context_prices_calls_at_its_own_model():
    assess = _ctx("openai", "gpt-6-luna", ModelReply("{}", 1000, 100))
    verify = _ctx("anthropic", "claude-fable-5-2", ModelReply("{}", 1000, 100))
    assess.complete("s", "u")
    verify.complete("s", "u")
    assess.absorb(verify)
    expected = (1000 * 0.10 + 100 * 0.50 + 1000 * 8.0 + 100 * 40.0) / 1e6
    assert assess.spent() == pytest.approx(expected)
    assert assess.model_calls == 2
    spent, known = actual_cost(
        assess.input_tokens,
        assess.output_tokens,
        provider="openai",
        model_name="gpt-6-luna",
        usage_known=True,
        made_calls=True,
        spent_usd=assess.spent(),
    )
    assert known and spent == pytest.approx(expected)


def test_an_unpriced_model_leaves_spend_unknown():
    ctx = _ctx("openai", "not-in-catalog", ModelReply("{}", 10, 10))
    ctx.complete("s", "u")
    assert ctx.spent() is None


def test_price_lines_compare_opt_in_models_to_the_default():
    default = "\n".join(price_lines("anthropic", "claude-sonnet-5-5"))
    assert "Tier: default" in default
    assert "Cost versus default" not in default
    fable = "\n".join(price_lines("anthropic", "claude-fable-5-2"))
    assert "Tier: opt-in" in fable
    assert "Cost versus default claude-sonnet-5-5" in fable
    assert "Thinking is billed as output" in fable


def test_models_cli_lists_and_shows():
    listed = CliRunner().invoke(app, ["models", "list"])
    assert listed.exit_code == 0
    assert "gpt-6-sol" in listed.output and "daybreak-blue" in listed.output
    assert "gpt-6.1-terra" in listed.output
    shown = CliRunner().invoke(app, ["models", "show", "gemini-4-neon"])
    assert shown.exit_code == 0
    assert "Effort levels: low, medium, high, xhigh (default high)" in shown.output
    assert "Daybreak Blue: no" in shown.output
    missing = CliRunner().invoke(app, ["models", "show", "nope"])
    assert missing.exit_code == 2
