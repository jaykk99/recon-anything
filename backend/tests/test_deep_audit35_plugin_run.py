"""Deep-audit batch-35 plugin run() end-to-end (chain stubbed).

Proves generated plugin classes work through the real
Plugin.run path: a vulnerable fixture source produces a finding
under the plugin's own id with validator-ready evidence, clean
shapes produce none, and the no-verified-source path returns a
skip (no guessed findings). The reflection-burn detector is
the run-path representative; the claimed-bucket plugin is
also exercised because its VULN is trigger-only, not a
candidate, and the run path must carry that class through.
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import deep_audit35_fixtures as fx  # noqa: E402
from app.plugins import contract_chain as cc  # noqa: E402
from app.plugins.base import Target  # noqa: E402
from app.plugins.registry import discover  # noqa: E402

ADDR = "0x1111111111111111111111111111111111111111"
PID = "reflection_burn_unit_mismatch"
BUCKET_PID = "withdraw_credits_claimed_bucket_burns_shares"


class FakeCtx:
    def __init__(self, shared=None):
        self.keys = {}
        self.mode = "passive"
        self.http = None
        self.limiter = None
        self.cache = None
        self.run_id = "test"
        self.module_overrides = {}
        self.shared = shared or {}

    def consume(self, kind):
        return list(self.shared.get(kind, []))

    def publish(self, kind, item):
        self.shared.setdefault(kind, []).append(item)


def _patch(monkeypatch, source, code="0x60006000"):
    async def fake_get_code(ctx, chain, address):
        return code

    async def fake_source(ctx, chain, address, key=None):
        return source

    async def fake_resolve(ctx, chain, address, code_hex, meta):
        return {"implementation": "", "via": "", "beacon": ""}

    monkeypatch.setattr(cc, "rpc_get_code", fake_get_code)
    monkeypatch.setattr(cc, "fetch_verified_source", fake_source)
    monkeypatch.setattr(cc, "resolve_implementation",
                        fake_resolve)


def _meta(source):
    if source is None:
        return None
    return {"source": source, "contract_name": "Fixture",
            "compiler": "v0.8.20+commit", "proxy": False,
            "implementation": "", "origin": "Blockscout"}


def _target():
    return Target(raw=f"ethereum:{ADDR}", type="crypto_wallet",
                  normalized=f"ethereum:{ADDR}")


def test_run_flags_vulnerable_source_with_evidence(monkeypatch):
    _patch(monkeypatch, _meta(fx.VULN[PID]))
    plugin = discover()[PID]()
    res = asyncio.run(plugin.run(_target(), FakeCtx()))
    hits = [f for f in res.findings if f.key == PID]
    assert len(hits) == 1
    ev = hits[0].evidence
    assert ev["function"] == "burn"
    assert ev["chain"] == "ethereum"
    assert ev["address"] == ADDR
    assert ev["code"]
    assert ev["kind"] == PID
    assert ev["report_class"] == "candidate"
    assert ev["recipient"] == "CALLER"
    assert ev["gate_analysis"]


def test_run_clean_source_no_findings(monkeypatch):
    _patch(monkeypatch, _meta(fx.CLEAN[PID]))
    plugin = discover()[PID]()
    res = asyncio.run(plugin.run(_target(), FakeCtx()))
    assert [f for f in res.findings if f.key == PID] == []


def test_run_no_source_is_a_skip_not_a_guess(monkeypatch):
    _patch(monkeypatch, None)
    plugin = discover()[PID]()
    res = asyncio.run(plugin.run(_target(), FakeCtx()))
    assert [f for f in res.findings if f.key == PID] == []
    assert "without verified source" in res.reason


def test_run_claimed_bucket_vuln_is_trigger_only(monkeypatch):
    _patch(monkeypatch, _meta(fx.VULN[BUCKET_PID]))
    plugin = discover()[BUCKET_PID]()
    res = asyncio.run(plugin.run(_target(), FakeCtx()))
    hits = [f for f in res.findings if f.key == BUCKET_PID]
    assert len(hits) == 1
    ev = hits[0].evidence
    assert ev["function"] == "_requestWithdraw"
    assert ev["kind"] == BUCKET_PID
    assert ev["report_class"] == "trigger_only"
    assert ev["recipient"] == "HOLDER-SELF"
    assert "FUND-FREEZING" in ev["detail"]


def test_run_claimed_bucket_clean_no_findings(monkeypatch):
    _patch(monkeypatch, _meta(fx.CLEAN[BUCKET_PID]))
    plugin = discover()[BUCKET_PID]()
    res = asyncio.run(plugin.run(_target(), FakeCtx()))
    assert [f for f in res.findings if f.key == BUCKET_PID] == []
