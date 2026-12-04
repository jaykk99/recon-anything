"""Uncensored AI brain: Horde-first, keyless, never GPT/Claude/Gemini.

AI Horde workers (koboldcpp serving Stheno, Heretic, Rocinante) do not
do native function calling, so tool use is emulated the ReAct way: the
model is told to emit fenced ```tool_call JSON blocks, which the chat
loop parses and executes. Fallback is Pollinations keyless text (an
availability fallback, not an aligned brain). If both fail, the brain
says so plainly instead of faking an answer.

Every call goes through `.provider`, so a failing provider is a classified,
bounded, retried attempt (with a circuit breaker) rather than an unexplained
dead end. A provider's policy refusal is final and is reported truthfully:
the prompt is not reworded to get past someone else's safety judgement.
"""

from __future__ import annotations

import json
import os
import random
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Optional

from . import provider
from .http_client import client as http_client

HORDE_API = "https://stablehorde.net/api/v2"
HORDE_KEY = os.environ.get("HORDE_API_KEY", "").strip() or "0000000000"

UNCENSORED_MODELS = [
    "koboldcpp/L3-8B-Stheno-v3.2",
    "koboldcpp/Rocinante-X-12B-v1",
    "koboldcpp/gemma-4-31B-it-heretic",
    "koboldcpp/gemma-4-26B-A4B-it-heretic",
]

TOOL_CALL_RE = re.compile(r"```tool_call\s*(\{.*?\})\s*```", re.DOTALL)

_UA = {"User-Agent": "recon-anything-agent/1.0"}

# One wall clock for the whole turn (every backend, every retry).
DEADLINE_S = float(os.environ.get("RECON_AGENT_DEADLINE_S", "300"))

# Process-wide provider health, so a dead provider is skipped across turns.
BREAKERS = provider.Breakers()


def parse_tool_calls(text: str) -> list[dict]:
    """Parse fenced tool_call JSON blocks into [{name, args}]."""
    out = []
    for m in TOOL_CALL_RE.finditer(text or ""):
        try:
            obj = json.loads(m.group(1))
            if not isinstance(obj, dict):
                continue
            name = obj.get("name") or obj.get("tool")
            args = obj.get("args") or {}
            if name and isinstance(args, dict):
                out.append({"name": str(name), "args": args})
        except Exception:
            continue
    return out


def strip_tool_calls(text: str) -> str:
    return TOOL_CALL_RE.sub("", text or "").strip()


def _horde_generate(prompt: str, budget_s: float = 150) -> Optional[str]:
    """Submit an async generation and poll it until it lands or time is up."""
    deadline = time.monotonic() + max(5.0, float(budget_s))
    try:
        with http_client(min(30, max(5, budget_s))) as c:
            r = c.post(f"{HORDE_API}/generate/text/async",
                       json={"prompt": prompt, "params": {
                           "models": UNCENSORED_MODELS,
                           "max_context_length": 8192, "max_length": 800,
                           "temperature": 0.7}},
                       headers={"apikey": HORDE_KEY, **_UA})
            if r.status_code != 202:
                kind, wait = provider.classify(
                    r.status_code, r.text[:2000],
                    r.headers.get("retry-after"))
                raise provider.ProviderError(
                    "horde", kind, f"submit HTTP {r.status_code}",
                    r.status_code, wait)
            job_id = (r.json() or {}).get("id")
            if not job_id:
                raise provider.ProviderError("horde", "malformed",
                                             "submit returned no job id")

            interval = 2.0
            while time.monotonic() < deadline:
                time.sleep(interval + random.uniform(0.0, 0.75))
                interval = min(6.0, interval * 1.5)
                if time.monotonic() >= deadline:
                    break
                s = c.get(f"{HORDE_API}/generate/text/status/{job_id}",
                          headers={"apikey": HORDE_KEY, **_UA}, timeout=30)
                if s.status_code != 200:
                    kind, wait = provider.classify(
                        s.status_code, s.text[:2000],
                        s.headers.get("retry-after"))
                    raise provider.ProviderError(
                        "horde", kind, f"poll HTTP {s.status_code}",
                        s.status_code, wait)
                try:
                    data = s.json() or {}
                except ValueError:
                    raise provider.ProviderError("horde", "malformed",
                                                 "poll body was not JSON")
                if data.get("done"):
                    gens = data.get("generations") or []
                    if gens and isinstance(gens[0], dict):
                        return gens[0].get("text", "")
                    return ""
            raise provider.ProviderError("horde", "timeout",
                                         "no generation before the deadline")
    except provider.ProviderError:
        raise
    except Exception as e:
        raise provider.ProviderError("horde", "network", str(e))


def _pollinations_generate(prompt: str,
                           budget_s: float = 60) -> Optional[str]:
    url = "https://text.pollinations.ai/" + urllib.parse.quote(prompt[:3000])
    try:
        with http_client(min(60, max(10, budget_s))) as c:
            r = c.get(url, headers=_UA)
        kind, wait = provider.classify(r.status_code, r.text[:1000],
                                       r.headers.get("retry-after"))
        if r.status_code != 200:
            raise provider.ProviderError("pollinations", kind,
                                         f"HTTP {r.status_code}",
                                         r.status_code, wait)
        if not r.text.strip():
            raise provider.ProviderError("pollinations", "malformed",
                                         "empty body")
        return r.text
    except provider.ProviderError:
        raise
    except Exception as e:
        raise provider.ProviderError("pollinations", "network", str(e))


@dataclass(frozen=True)
class Backend:
    name: str
    call: object          # (prompt, budget_s) -> text
    attempts: int = 2


BACKENDS = (
    Backend("horde", _horde_generate, attempts=2),
    Backend("pollinations", _pollinations_generate, attempts=2),
)


def degraded_message(attempts: list) -> str:
    """Plain, honest failure text: which providers failed and how."""
    detail = provider.summary(attempts) or "no provider answered"
    return ("The AI brain is unreachable right now (" + detail + "). No answer "
            "was faked. Try again in a minute; if it repeats, the provider "
            "quotas are the usual cause.")


def generate_ex(prompt: str, deadline_s: Optional[float] = None
                ) -> provider.Result:
    """One brain call with diagnostics. Never raises."""
    res = provider.run(BACKENDS, prompt,
                       deadline_s=DEADLINE_S if deadline_s is None
                       else deadline_s,
                       breakers=BREAKERS)
    if res.source == "degraded":
        res.text = degraded_message(res.attempts)
    return res


def generate(prompt: str) -> tuple[str, str]:
    """Returns (text, source). Source is 'horde', 'pollinations', or 'degraded'."""
    res = generate_ex(prompt)
    return res.text, res.source
