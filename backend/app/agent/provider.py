"""Provider reliability layer for the agent brain.

Every outbound model call goes through here so a provider hiccup becomes a
classified, bounded, retried event instead of an unexplained failure in the
reply. Three things are enforced:

  - classification: a 429, a 5xx, a timeout, a denied key and a policy
    refusal are different failures with different answers. Policy and denied
    are FINAL: they are reported to the user as they are. They are never
    retried and never reworded to get past a provider's own judgement.
  - backoff: retryable failures retry with full-jitter exponential backoff,
    honoring Retry-After, under one wall-clock deadline so a turn cannot hang.
  - circuit breaker: a provider that keeps failing is skipped for a cooldown
    instead of spending the whole deadline on it on every turn.
"""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional, Sequence

from ..ratelimit import parse_retry_after

# Below this much remaining budget a retry or a provider hop is pointless.
MIN_BUDGET_S = 2.0

# Health problems worth another attempt. Anything not listed is final.
RETRYABLE_KINDS = frozenset(
    {"rate_limited", "unavailable", "timeout", "network", "malformed"})
FINAL_KINDS = frozenset({"policy", "denied"})

# Bodies that mean "a policy said no" rather than "the request was malformed".
POLICY_MARKERS = (
    "content policy",
    "usage polic",
    "moderation",
    "flagged",
    "disallowed",
    "safety system",
    "prohibited",
)


class ProviderError(Exception):
    """One classified provider failure."""

    def __init__(self, provider: str, kind: str, detail: str = "",
                 status: Optional[int] = None,
                 retry_after: Optional[float] = None):
        super().__init__(detail or kind)
        self.provider = provider
        self.kind = kind
        self.detail = detail
        self.status = status
        self.retry_after = retry_after


@dataclass
class Result:
    """Outcome of one brain call, with every attempt that led to it."""

    text: str
    source: str
    attempts: list = field(default_factory=list)  # list[dict]


def classify(status: int, body: str = "",
             retry_after: object = None) -> tuple[str, Optional[float]]:
    """Map an HTTP response to (kind, retry_after_seconds)."""
    wait = parse_retry_after(retry_after) if retry_after is not None else None
    if 200 <= status < 300:
        return "ok", None
    if status == 429:
        return "rate_limited", wait
    if status in (408, 425):
        return "timeout", wait
    if status in (401, 402, 403):
        return "denied", wait
    if status >= 500:
        return "unavailable", wait
    lowered = (body or "").lower()
    if any(marker in lowered for marker in POLICY_MARKERS):
        return "policy", wait
    return "malformed", wait


def backoff_delay(attempt: int, base: float = 1.5, cap: float = 20.0,
                  rng: Optional[random.Random] = None) -> float:
    """Full-jitter exponential backoff: uniform(0, min(cap, base * 2**n))."""
    ceiling = min(cap, base * (2 ** max(0, attempt - 1)))
    return (rng or random).uniform(0.0, ceiling)


class _State:
    __slots__ = ("failures", "strikes", "open_until")

    def __init__(self) -> None:
        self.failures = 0
        self.strikes = 0
        self.open_until = 0.0


class Breakers:
    """Per-provider circuit breaker.

    After `threshold` consecutive retryable failures the provider is skipped
    for a cooldown that doubles with each further trip, up to `max_cooldown_s`.
    One clean call resets it. A final failure (policy/denied) never trips it,
    because a policy answer is not a health problem.
    """

    def __init__(self, threshold: int = 3, cooldown_s: float = 120.0,
                 max_cooldown_s: float = 900.0):
        self._threshold = max(1, int(threshold))
        self._cooldown_s = max(0.0, float(cooldown_s))
        self._max_cooldown_s = max(self._cooldown_s, float(max_cooldown_s))
        self._lock = threading.Lock()
        self._states: dict[str, _State] = {}

    def _state(self, name: str) -> _State:
        st = self._states.get(name)
        if st is None:
            st = self._states[name] = _State()
        return st

    def allow(self, name: str, now: Optional[float] = None) -> bool:
        """True when the provider may be called (closed, or half-open)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            st = self._state(name)
            return not (st.open_until and now < st.open_until)

    def success(self, name: str) -> None:
        with self._lock:
            st = self._state(name)
            st.failures = 0
            st.strikes = 0
            st.open_until = 0.0

    def failure(self, name: str, now: Optional[float] = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            st = self._state(name)
            st.failures += 1
            if st.failures >= self._threshold:
                st.strikes += 1
                window = min(self._max_cooldown_s,
                             self._cooldown_s * (2 ** (st.strikes - 1)))
                st.open_until = now + window
                st.failures = 0

    def open_for(self, name: str, now: Optional[float] = None) -> float:
        """Seconds until the provider is eligible again (0 when closed)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            st = self._state(name)
            return max(0.0, st.open_until - now)


def summary(attempts: Sequence[dict]) -> str:
    """Compact 'what happened' line: provider (kinds) per provider."""
    grouped: dict[str, list[str]] = {}
    for a in attempts:
        grouped.setdefault(str(a.get("provider", "?")), []).append(
            str(a.get("outcome", "?")))
    parts = []
    for name, outcomes in grouped.items():
        counts: dict[str, int] = {}
        for outcome in outcomes:
            counts[outcome] = counts.get(outcome, 0) + 1
        detail = ", ".join(f"{k}" if v == 1 else f"{k} x{v}"
                           for k, v in counts.items())
        parts.append(f"{name}: {detail}")
    return "; ".join(parts)


def run(backends: Sequence, prompt: str, *,
        deadline_s: float = 300.0,
        breakers: Optional[Breakers] = None,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic) -> Result:
    """Try each backend in order under one wall-clock deadline.

    `backends` is a sequence of objects with `.name`, `.attempts` and
    `.call(prompt, budget_s) -> text`. A backend may raise ProviderError;
    anything else it raises is counted as a network failure. Never raises.
    """
    breakers = breakers if breakers is not None else Breakers()
    attempts: list[dict] = []
    deadline = monotonic() + max(1.0, float(deadline_s))

    for backend in backends:
        name = str(backend.name)
        if not breakers.allow(name, now=monotonic()):
            attempts.append({"provider": name, "attempt": 0,
                             "outcome": "skipped",
                             "detail": "circuit open after repeated failures"})
            continue
        tries = max(1, int(getattr(backend, "attempts", 1)))
        for n in range(1, tries + 1):
            remaining = deadline - monotonic()
            if remaining <= MIN_BUDGET_S:
                attempts.append({"provider": name, "attempt": n,
                                 "outcome": "skipped",
                                 "detail": "deadline reached"})
                break
            try:
                text = backend.call(prompt, remaining)
            except ProviderError as e:
                attempts.append({"provider": name, "attempt": n,
                                 "outcome": e.kind,
                                 "detail": (e.detail or "")[:200],
                                 "status": e.status})
                if e.kind not in RETRYABLE_KINDS:
                    # Final by policy: report it, do not reword and retry.
                    break
                breakers.failure(name, now=monotonic())
                remaining = deadline - monotonic()
                if n < tries and remaining > MIN_BUDGET_S:
                    delay = e.retry_after if e.retry_after is not None else \
                        backoff_delay(n)
                    sleep(min(delay, remaining - MIN_BUDGET_S))
                continue
            except Exception as e:  # a backend must never escape as a crash
                attempts.append({"provider": name, "attempt": n,
                                 "outcome": "network",
                                 "detail": str(e)[:200]})
                breakers.failure(name, now=monotonic())
                continue
            if text and text.strip():
                breakers.success(name)
                attempts.append({"provider": name, "attempt": n,
                                 "outcome": "ok"})
                return Result(text, name, attempts)
            attempts.append({"provider": name, "attempt": n,
                             "outcome": "malformed",
                             "detail": "empty body"})
            if n < tries:
                room = deadline - monotonic() - MIN_BUDGET_S
                if room > 0:
                    sleep(min(backoff_delay(n), room))

    return Result("", "degraded", attempts)
