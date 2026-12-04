"""Tests for the agent provider reliability layer.

A provider failure must be one of: retried (transient), skipped (circuit
open), or reported truthfully (policy/denied, deadline spent). It must never
hang a turn, crash the chat loop, or silently become an empty answer.
"""

import os
import random
import sys
import tempfile

_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp.close()
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_tmp.name}")
os.environ.setdefault("RECON_AGENT_ALLOWLIST_PATH",
                      os.path.join(tempfile.mkdtemp(), "allowlist.json"))
os.environ.setdefault("COMPOSIO_API_KEY", "")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.agent import brain, provider, service  # noqa: E402


class Clock:
    """Fake time: sleep advances the clock instead of blocking."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class FakeBackend:
    """Backend that plays a script of outcomes: a kind name, or 'text'."""

    def __init__(self, name, outcomes, attempts=3):
        self.name = name
        self.attempts = attempts
        self._outcomes = list(outcomes)
        self.calls = 0

    def call(self, prompt, budget_s):
        self.calls += 1
        outcome = self._outcomes.pop(0) if self._outcomes else "text"
        if outcome == "text":
            return "an answer"
        raise provider.ProviderError(self.name, outcome, "scripted")


# --- classification --------------------------------------------------

def test_classify_maps_each_failure_family():
    assert provider.classify(200)[0] == "ok"
    assert provider.classify(429)[0] == "rate_limited"
    assert provider.classify(503)[0] == "unavailable"
    assert provider.classify(408)[0] == "timeout"
    assert provider.classify(401)[0] == "denied"
    assert provider.classify(400, "nope")[0] == "malformed"


def test_classify_reads_policy_body_and_retry_after():
    kind, _ = provider.classify(400, "This request violates our usage policies")
    assert kind == "policy"
    kind, wait = provider.classify(429, "", retry_after="7")
    assert kind == "rate_limited"
    assert wait == 7.0


# --- backoff ---------------------------------------------------------

def test_backoff_is_bounded_and_jittered():
    rng = random.Random(0)
    for attempt in range(1, 8):
        ceiling = min(20.0, 1.5 * (2 ** (attempt - 1)))
        assert 0.0 <= provider.backoff_delay(attempt, rng=rng) <= ceiling


def test_backoff_grows_with_attempts():
    rng = random.Random(1)
    first = max(provider.backoff_delay(1, rng=rng) for _ in range(200))
    later = max(provider.backoff_delay(5, rng=rng) for _ in range(200))
    assert later > first


# --- circuit breaker -------------------------------------------------

def test_breaker_opens_after_threshold_then_allows_again():
    b = provider.Breakers(threshold=2, cooldown_s=10.0)
    assert b.allow("p", now=0.0)
    b.failure("p", now=0.0)
    assert b.allow("p", now=0.0)
    b.failure("p", now=0.0)
    assert not b.allow("p", now=1.0)
    assert b.open_for("p", now=1.0) == 9.0
    assert b.allow("p", now=11.0)
    b.success("p")
    assert b.open_for("p", now=11.0) == 0.0


def test_breaker_cooldown_doubles_on_repeat_trips():
    b = provider.Breakers(threshold=1, cooldown_s=10.0, max_cooldown_s=25.0)
    b.failure("p", now=0.0)
    assert b.open_for("p", now=0.0) == 10.0
    b.failure("p", now=10.0)
    assert b.open_for("p", now=10.0) == 20.0
    b.failure("p", now=30.0)
    assert b.open_for("p", now=30.0) == 25.0


# --- runner ----------------------------------------------------------

def test_transient_failure_retries_then_succeeds():
    clock = Clock()
    backend = FakeBackend("p", ["rate_limited", "text"])
    res = provider.run([backend], "hi", breakers=provider.Breakers(),
                       sleep=clock.sleep, monotonic=clock.monotonic)
    assert res.text == "an answer"
    assert res.source == "p"
    assert [a["outcome"] for a in res.attempts] == ["rate_limited", "ok"]
    assert len(clock.slept) == 1


def test_policy_refusal_is_final_and_not_retried():
    clock = Clock()
    backend = FakeBackend("p", ["policy", "text"])
    res = provider.run([backend], "hi", breakers=provider.Breakers(),
                       sleep=clock.sleep, monotonic=clock.monotonic)
    assert res.source == "degraded"
    assert backend.calls == 1
    assert clock.slept == []
    assert res.attempts[0]["outcome"] == "policy"


def test_policy_refusal_does_not_trip_the_breaker():
    b = provider.Breakers(threshold=1, cooldown_s=60.0)
    provider.run([FakeBackend("p", ["policy"])], "hi", breakers=b,
                 sleep=lambda s: None, monotonic=lambda: 0.0)
    assert b.allow("p", now=0.0)


def test_open_circuit_skips_the_provider():
    b = provider.Breakers(threshold=1, cooldown_s=60.0)
    b.failure("p", now=0.0)
    backend = FakeBackend("p", ["text"])
    res = provider.run([backend], "hi", breakers=b, sleep=lambda s: None,
                       monotonic=lambda: 0.0)
    assert backend.calls == 0
    assert res.attempts[0]["outcome"] == "skipped"


def test_second_provider_carries_the_turn():
    clock = Clock()
    first = FakeBackend("a", ["unavailable", "unavailable", "unavailable"])
    second = FakeBackend("b", ["text"])
    res = provider.run([first, second], "hi", breakers=provider.Breakers(),
                       sleep=clock.sleep, monotonic=clock.monotonic)
    assert res.source == "b"
    assert res.text == "an answer"


def test_deadline_stops_a_hanging_provider():
    clock = Clock()

    def slow(prompt, budget_s):
        # Worst case: a backend that spends its whole budget and then fails.
        clock.now += budget_s
        raise provider.ProviderError("p", "timeout", "slow")

    backend = FakeBackend("p", [], attempts=5)
    backend.call = slow
    res = provider.run([backend], "hi", deadline_s=150.0,
                       breakers=provider.Breakers(), sleep=clock.sleep,
                       monotonic=clock.monotonic)
    assert res.source == "degraded"
    assert res.attempts[-1]["outcome"] == "skipped"
    assert clock.now <= 1000.0 + 150.0 + 1e-6


def test_runner_never_raises_on_a_wild_backend():
    def boom(prompt, budget_s):
        raise RuntimeError("kaboom")

    backend = FakeBackend("p", [])
    backend.call = boom
    res = provider.run([backend], "hi", breakers=provider.Breakers(),
                       sleep=lambda s: None, monotonic=lambda: 0.0)
    assert res.source == "degraded"
    assert res.attempts[0]["outcome"] == "network"


# --- brain + chat wiring ---------------------------------------------

def test_degraded_reply_names_the_providers(monkeypatch):
    # 'denied' is final, so this costs no retry sleep.
    bad = FakeBackend("horde", ["denied"])
    monkeypatch.setattr(brain, "BACKENDS", (bad,))
    monkeypatch.setattr(brain, "BREAKERS", provider.Breakers())
    res = brain.generate_ex("hi")
    assert res.source == "degraded"
    assert "horde" in res.text
    assert "denied" in res.text


def test_chat_reports_a_dead_brain_instead_of_an_empty_answer(monkeypatch):
    attempts = [{"provider": "horde", "attempt": 1, "outcome": "unavailable"}]
    monkeypatch.setattr(
        brain, "generate_ex",
        lambda prompt, deadline_s=None: provider.Result(
            brain.degraded_message(attempts), "degraded", list(attempts)))
    res = service.chat("check my site headers")
    assert res["brain"] == "degraded"
    assert "unreachable" in res["reply"]
    assert res["attempts"][0]["provider"] == "horde"


def test_chat_says_so_when_the_tool_budget_runs_out(monkeypatch):
    call = '```tool_call\n{"name": "fetch_url", "args": {"url": "x"}}\n```'
    monkeypatch.setattr(service, "_run_tool", lambda *a, **k: "ok")
    monkeypatch.setattr(
        brain, "generate_ex",
        lambda prompt, deadline_s=None: provider.Result(call, "test", []))
    res = service.chat("check my site headers")
    assert "Stopped after" in res["reply"]
    assert res["reply"] != ""
