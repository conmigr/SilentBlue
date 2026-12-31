"""Per-run services that stay out of the checkpoint."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from silentblue.cost import billable_tokens, call_cost
from silentblue.errors import UsageError
from silentblue.graph import CodeGraph
from silentblue.model import ModelClient, ModelReply, failure_label
from silentblue.models import AppConfig, RunState


class StageContext:
    """Config, model budget, and the in-memory symbol graph for one scan."""

    def __init__(self, config: AppConfig, client: ModelClient | None) -> None:
        self.config = config
        self.client = client
        self.model_calls = 0
        self.resumed_calls = 0
        self.resumed_usd = 0.0
        self.answered_calls = 0
        self.call_failures: list[str] = []
        self.input_tokens = 0
        self.output_tokens = 0
        self.cached_tokens = 0
        self.spent_usd = 0.0
        # False once a call could not be priced, or a resumed run predates per-call pricing.
        self.spent_priced = True
        self.usage_known = True
        self.degraded = False
        self.budget_exhausted = False
        self.graph = CodeGraph()
        self.graph_ready = False
        self._lock = threading.Lock()
        self._local = threading.local()
        self._inflight: dict[int, tuple[float, str]] = {}
        self._inflight_seq = 0
        self.stop_event: threading.Event | None = None
        self.on_progress: Callable[[dict], None] | None = None
        self.on_status: Callable[[str], None] | None = None
        self.on_usage: Callable[[ModelReply | None, str, str, str], None] | None = None
        self.absorbed = False
        self.cost_stopped: float | None = None
        self.store = None
        self.output_dir = None
        self.cwd = None

    def should_stop(self) -> bool:
        """True when a new model call or unit must not start."""

        with self._lock:
            return self._blocked()

    def note_progress(self, **update: object) -> None:
        if self.on_progress is not None:
            self.on_progress(update)

    def note_status(self, message: str) -> None:
        if self.on_status is not None:
            self.on_status(message)

    def begin_work(self, label: str) -> int:
        """Mark an in-flight unit or model call so progress can show activity before it finishes."""

        with self._lock:
            self._inflight_seq += 1
            work_id = self._inflight_seq
            self._inflight[work_id] = (time.monotonic(), label)
            active = len(self._inflight)
            calls = self.model_calls
        self.note_progress(
            detail=f"waiting on model  ({active} in flight)  {label}",
            model_calls=calls,
            inflight=active,
        )
        self.note_status(f"calling model  {label}  ({active} in flight)")
        return work_id

    def end_work(self, work_id: int) -> None:
        with self._lock:
            self._inflight.pop(work_id, None)
            active = len(self._inflight)
            calls = self.model_calls
            label = ""
            if self._inflight:
                _started, label = next(iter(self._inflight.values()))
        detail = f"{active} in flight  {label}".strip() if active else ""
        self.note_progress(detail=detail, model_calls=calls, inflight=active)

    def complete(self, system: str, user: str) -> str | None:
        """Call the model once, or return None when the budget or the route fails."""

        if self.client is None:
            self.degraded = True
            self._local.failure = "call failed"
            return None
        self._local.refused = False
        self._local.failure = ""
        with self._lock:
            if self._blocked():
                self.budget_exhausted = True
                self._local.refused = True
                return None
            self.model_calls += 1
            call_no = self.model_calls
        work_id = self.begin_work(f"call {call_no}")
        try:
            reply = self.client.complete(system, user)
        except UsageError as exc:
            self._local.failure = failure_label(exc)
            self._fail(self._local.failure)
            raise
        except Exception as exc:
            self.degraded = True
            self._local.failure = failure_label(exc)
            self._fail(self._local.failure)
            return None
        finally:
            self.end_work(work_id)
        return self._record(reply)

    def cost_cap_hit(self) -> float | None:
        """The dollar ceiling when it, and not max_calls, is what stops new calls."""

        with self._lock:
            if self.cost_stopped is not None:
                return self.cost_stopped
            cap = self.config.budgets.max_cost_usd
            if cap is None or self.calls_now() >= self.config.model.max_calls:
                return None
            return cap if self.usage_known and self.spent_priced and self.spent_now() >= cap else None

    def calls_now(self) -> int:
        """Calls made by this invocation. Each resume has its own allowance."""

        return self.model_calls - self.resumed_calls

    def spent_now(self) -> float:
        return self.spent_usd - self.resumed_usd

    def _blocked(self) -> bool:
        if self.stop_event is not None and self.stop_event.is_set():
            return True
        if self.calls_now() >= self.config.model.max_calls:
            return True
        cap = self.config.budgets.max_cost_usd
        if cap is None or not self.usage_known or not self.spent_priced:
            return False
        return self.spent_now() >= cap

    def spent(self) -> float | None:
        """USD summed call by call, or None when any call could not be priced."""

        return self.spent_usd if self.spent_priced else None

    def absorb(self, other: StageContext) -> None:
        """Add another context's calls, such as a verify pass on a different model."""

        mine = self.cost_cap_hit()
        self.cost_stopped = mine if mine is not None else other.cost_cap_hit()
        self.absorbed = True
        self.budget_exhausted = self.budget_exhausted or other.budget_exhausted
        self.model_calls += other.model_calls
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cached_tokens += other.cached_tokens
        self.spent_usd += other.spent_usd
        self.spent_priced = self.spent_priced and other.spent_priced
        self.usage_known = self.usage_known and other.usage_known
        self.degraded = self.degraded or other.degraded

    def stamp(self, state: RunState) -> RunState:
        return state.model_copy(
            update={
                "model_calls": self.model_calls,
                "input_tokens": self.input_tokens,
                "output_tokens": self.output_tokens,
                "cached_tokens": self.cached_tokens,
                "spent_usd": self.spent(),
                "usage_known": self.usage_known,
                "degraded": state.degraded or self.degraded,
            }
        )

    def note_loaded(self, state: RunState) -> None:
        self.model_calls = max(self.model_calls, state.model_calls)
        self.resumed_calls = self.model_calls
        self.input_tokens = max(self.input_tokens, state.input_tokens)
        self.output_tokens = max(self.output_tokens, state.output_tokens)
        self.cached_tokens = max(self.cached_tokens, state.cached_tokens)
        if state.spent_usd is None:
            if state.model_calls > 0:
                self.spent_priced = False
        else:
            self.spent_usd = max(self.spent_usd, state.spent_usd)
            self.resumed_usd = self.spent_usd
        self.usage_known = self.usage_known and state.usage_known
        self.degraded = self.degraded or state.degraded

    def _record(self, reply: str | ModelReply) -> str:
        with self._lock:
            if not isinstance(reply, ModelReply):
                self.usage_known = False
                recorded: ModelReply | None = None
                text = reply
            else:
                provider = self.config.model.provider
                billed = billable_tokens(
                    provider=provider,
                    input_tokens=reply.input_tokens,
                    output_tokens=reply.output_tokens,
                    thinking_tokens=reply.thinking_tokens,
                    thinking_separate=reply.thinking_separate,
                )
                if billed is None:
                    self.usage_known = False
                else:
                    self.input_tokens += billed[0]
                    self.output_tokens += billed[1]
                    self.cached_tokens += reply.cached_tokens or 0
                    self.answered_calls += 1
                    priced = call_cost(
                        provider,
                        self.config.model.name,
                        input_tokens=reply.input_tokens,
                        output_tokens=reply.output_tokens,
                        thinking_tokens=reply.thinking_tokens,
                        cached_tokens=reply.cached_tokens,
                        cache_write_tokens=reply.cache_write_tokens,
                        thinking_separate=reply.thinking_separate,
                    )
                    if priced is None:
                        self.spent_priced = False
                    else:
                        self.spent_usd += priced
                if self._blocked():
                    self.budget_exhausted = True
                recorded = reply
                text = reply.text
        self._notify(recorded)
        return text

    def _fail(self, reason: str) -> None:
        with self._lock:
            self.call_failures.append(reason)
            failed = len(self.call_failures)
        self.note_progress(failed_calls=failed, last_failure=reason)
        self._notify(None, reason)

    def _notify(self, reply: ModelReply | None, failure: str = "") -> None:
        if self.on_usage is None:
            return
        self.on_usage(reply, self.config.model.provider, self.config.model.name, failure)
