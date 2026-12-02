"""Deep-audit batch-35 detectors: a reflection burn that deducts
raw token units from reflection-scaled balances with no _rTotal
adjustment, a bridge group-key rotation accepted on the old
key's signature alone with no proof of possession from the new
key, an oracle fulfillment that mints / pays msg.sender instead
of the recorded requester, an oracle fulfillment that never
clears the request it pays, and a withdraw that credits a
per-period bucket and burns shares without ever reading the
claimed marker the claim function enforces.

Per plugin: the vulnerable fixture MUST fire with the plugin's
own finding kind + code evidence + gate analysis. Four are
classified candidate (high severity); the claimed-bucket VULN
is FUND-FREEZING by construction - the caller burns its own
shares into a bucket whose payout can never be collected - so
it fires trigger-only at low severity with recipient
HOLDER-SELF and is asserted in its own test. The
FIXED-recipient variant MUST fire trigger-only at low severity
(never a candidate); every clean control MUST stay silent
under ALL five detectors; every other plugin's vulnerable
fixture MUST stay silent under this one (no cross-talk); the
batch-34 fixtures MUST stay silent under all five (no
cross-batch noise); the five new VULN fixtures MUST stay
silent under the relevant neighbours
(withdraw_rounding_drain,
zero_amount_withdrawal_full_balance,
token_sell_hook_burns_pair_reserves_sync,
bridge_wrapped_token_mint_unbacked, fee_on_transfer_overcredit,
bep20_burn_from_overflow, gamefi_asset_duplication_on_burn,
pancake_lp_token_burn_logic,
redeem_burns_shares_for_zero_assets,
rescue_marks_future_bucket_claimed,
claim_callback_before_claimed_flag, signature_replay_no_nonce,
bridge_replay_unbound_digest, merkle_claim_no_claimed_marker,
token_callback_caller_unverified), with ONE documented co-fire
on a VARIANT fixture (see
test_h2_variant_cofires_h1_trigger_only). NOTE:
liquidation_clears_collateral_keeps_debt (batch 29, PR #206)
and evm_caller_token_transferfrom are NOT on master - the
first is an open unmerged PR, the second is not in the
registry at all despite the research log calling it built -
so neighbour silence for them cannot be asserted here; the
fixtures are checked against them in the live run only if
those branches are present. The registry discovers exactly
1500 plugins including all five. The FP-regression rows
(deep_audit13 + deep_audit14) stay silent under all five.
The claimed-bucket finding is FUND-FREEZING, not a stranger
drain - the detail says so honestly and the test pins the
wording.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import deep_audit13_fixtures as fx13  # noqa: E402
import deep_audit14_fixtures as fx14  # noqa: E402
import pytest  # noqa: E402
try:
    import deep_audit34_fixtures as fx34  # noqa: E402
except ModuleNotFoundError:
    # Batch 34 (PR #213) is still unmerged, so its fixtures
    # are not on this base; the cross-batch test below skips
    # with that reason and runs for real once #213 lands.
    fx34 = None  # noqa: E402
import deep_audit35_fixtures as fx  # noqa: E402
from app.plugins.bsc_bep20 import SPECS as BEP20_SPECS  # noqa: E402
from app.plugins.bsc_common import analyze_bsc_source  # noqa: E402
from app.plugins.bsc_gamefi import SPECS as GAMEFI_SPECS  # noqa: E402
from app.plugins.bsc_mev_bridge import SPECS as BRIDGE_SPECS  # noqa: E402
from app.plugins.bsc_pancake import SPECS as PANCAKE_SPECS  # noqa: E402
from app.plugins.deep_audit10 import SPECS_BY_ID as SPECS10, \
    analyze_deep10_source  # noqa: E402
from app.plugins.deep_audit12 import SPECS_BY_ID as SPECS12, \
    analyze_deep12_source  # noqa: E402
from app.plugins.deep_audit15 import SPECS_BY_ID as SPECS15, \
    analyze_deep15_source  # noqa: E402
from app.plugins.deep_audit19 import SPECS_BY_ID as SPECS19, \
    analyze_deep19_source  # noqa: E402
from app.plugins.deep_audit2 import SPECS_BY_ID as SPECS2, \
    analyze_deep2_source  # noqa: E402
from app.plugins.deep_audit20 import SPECS_BY_ID as SPECS20, \
    analyze_deep20_source  # noqa: E402
from app.plugins.deep_audit21 import SPECS_BY_ID as SPECS21, \
    analyze_deep21_source  # noqa: E402
from app.plugins.deep_audit24 import SPECS_BY_ID as SPECS24, \
    analyze_deep24_source  # noqa: E402
from app.plugins.deep_audit35 import SPECS, SPECS_BY_ID, \
    analyze_deep35_source  # noqa: E402
from app.plugins.deep_audit8 import SPECS_BY_ID as SPECS8, \
    analyze_deep8_source  # noqa: E402
from app.plugins.registry import discover  # noqa: E402

IDS = [s.id for s in SPECS]

CANDIDATE_IDS = [
    "reflection_burn_unit_mismatch",
    "bridge_group_key_rotation_no_proof_of_possession",
    "oracle_fulfill_pays_caller_not_requester",
    "oracle_fulfill_replayable_no_state_clear",
]

CLAIMED_BUCKET_ID = "withdraw_credits_claimed_bucket_burns_shares"


def hits_for(src, pid):
    return analyze_deep35_source(src, SPECS_BY_ID[pid])


def test_five_plugins_registered():
    assert len(IDS) == 5
    reg = discover()
    for pid in IDS:
        assert pid in reg, f"{pid} missing from registry"


def test_registry_count_1500():
    reg = discover()
    assert len(reg) == 1500, \
        f"registry size {len(reg)}, expected 1500"


def test_vuln_fires_candidate_with_evidence():
    for pid in CANDIDATE_IDS:
        hits = hits_for(fx.VULN[pid], pid)
        assert hits, f"{pid}: vulnerable fixture did not fire"
        assert len(hits) == 1, (
            f"{pid}: vulnerable fixture must fire exactly once, "
            f"got {len(hits)}")
        assert all(h["kind"] == pid for h in hits)
        for h in hits:
            assert h["code"], f"{pid}: no code evidence"
            assert h["detail"], f"{pid}: no detail"
            assert h["function"], f"{pid}: no function"
            assert h["gate_analysis"], \
                f"{pid}: no gate analysis (validator-ready bar)"
            assert h["report_class"] == "candidate", (
                f"{pid}: vuln fixture must be a candidate, got "
                f"{h['report_class']} ({h.get('recipient')})")
            assert h["severity"] == "high"
            assert h["recipient"] in (
                "CALLER", "CALLER-SUPPLIED", "UNRESOLVED")


def test_claimed_bucket_vuln_fires_trigger_only():
    # FUND-FREEZING, not a stranger drain: the caller burns its
    # own shares into a bucket whose payout can never be
    # collected, so the value is destroyed, not received.
    hits = hits_for(fx.VULN[CLAIMED_BUCKET_ID],
                    CLAIMED_BUCKET_ID)
    assert hits, f"{CLAIMED_BUCKET_ID}: vulnerable fixture " \
        "did not fire"
    assert len(hits) == 1, (
        f"{CLAIMED_BUCKET_ID}: vulnerable fixture must fire "
        f"exactly once, got {len(hits)}")
    assert all(h["kind"] == CLAIMED_BUCKET_ID for h in hits)
    for h in hits:
        assert h["code"], "no code evidence"
        assert h["detail"], "no detail"
        assert h["function"], "no function"
        assert h["gate_analysis"], \
            "no gate analysis (validator-ready bar)"
        assert h["report_class"] == "trigger_only", (
            "claimed-bucket vuln must be trigger-only, got "
            f"{h['report_class']} ({h.get('recipient')})")
        assert h["severity"] == "low"
        assert h["recipient"] == "HOLDER-SELF"
        assert "FUND-FREEZING" in h["detail"], \
            "detail must say honestly that this is " \
            "fund-freezing, not a drain"


def test_variant_fires_trigger_only_never_candidate():
    for pid in fx.VARIANT:
        hits = hits_for(fx.VARIANT[pid], pid)
        assert hits, f"{pid}: FIXED variant did not fire"
        for h in hits:
            assert h["report_class"] == "trigger_only", (
                f"{pid}: FIXED variant escalated to candidate")
            assert h["severity"] == "low"
            assert h["recipient"] == "FIXED"


def test_clean_controls_silent_under_all_five():
    for clean_id, src in fx.CLEAN.items():
        for pid in IDS:
            hits = hits_for(src, pid)
            assert hits == [], (
                f"{pid}: fired on the {clean_id} clean "
                f"control: {hits}")
    for clean_id, src in fx.EXTRA_CLEAN.items():
        for pid in IDS:
            hits = hits_for(src, pid)
            assert hits == [], (
                f"{pid}: fired on extra clean {clean_id}: "
                f"{hits}")


def test_no_cross_talk_between_vuln_fixtures():
    for vuln_id, src in fx.VULN.items():
        for pid in IDS:
            if pid == vuln_id:
                continue
            hits = hits_for(src, pid)
            assert hits == [], (
                f"{pid}: fired on the {vuln_id} fixture: "
                f"{hits}")


def test_no_cross_talk_from_variant_fixtures():
    for var_id, src in fx.VARIANT.items():
        for pid in IDS:
            if pid == var_id:
                continue
            # DOCUMENTED CO-FIRE (see the fixtures module
            # docstring): the H-1 detector also fires
            # trigger-only on the H-2 VARIANT, because paying
            # a fixed treasury instead of the recorded
            # requester IS the H-1 shape at a FIXED
            # destination. Asserted in
            # test_h2_variant_cofires_h1_trigger_only below.
            if var_id == \
                    "oracle_fulfill_replayable_no_state_clear" \
                    and pid == \
                    "oracle_fulfill_pays_caller_not_requester":
                continue
            hits = hits_for(src, pid)
            assert hits == [], (
                f"{pid}: fired on the {var_id} variant: "
                f"{hits}")


def test_h2_variant_cofires_h1_trigger_only():
    # DOCUMENTED CO-FIRE (see the fixtures module docstring):
    # the H-2 VARIANT pays a fixed treasury instead of the
    # recorded requester, which is exactly the H-1 shape at a
    # FIXED destination - so the H-1 detector also fires
    # trigger-only on it. It must NOT fire as a candidate.
    hits = hits_for(
        fx.VARIANT["oracle_fulfill_replayable_no_state_clear"],
        "oracle_fulfill_pays_caller_not_requester")
    assert hits, "H-1 must co-fire on the H-2 VARIANT fixture"
    assert all(h["kind"] ==
               "oracle_fulfill_pays_caller_not_requester"
               for h in hits)
    for h in hits:
        assert h["report_class"] == "trigger_only"
        assert h["severity"] == "low"
        assert h["recipient"] == "FIXED"


def test_batch34_fixtures_silent_under_all_five():
    # No cross-batch noise: the previous batch's fixtures must
    # not fire under any batch-35 detector. Skipped while
    # batch 34 (PR #213) is unmerged - its fixtures are not on
    # this base; verified by hand-probe this run (all five
    # batch-34 VULN / CLEAN / VARIANT / EXTRA_CLEAN sources
    # silent under all five batch-35 detectors).
    if fx34 is None:
        pytest.skip("batch-34 fixtures not on this base "
                    "(PR #213 unmerged)")
    for group in (fx34.VULN, fx34.CLEAN, fx34.VARIANT):
        for fid, src in group.items():
            for pid in IDS:
                hits = hits_for(src, pid)
                assert hits == [], (
                    f"{pid}: fired on batch-34 fixture {fid}: "
                    f"{hits}")
    for clean_id, src in fx34.EXTRA_CLEAN.items():
        for pid in IDS:
            hits = hits_for(src, pid)
            assert hits == [], (
                f"{pid}: fired on batch-34 extra clean "
                f"{clean_id}: {hits}")


def test_fp_regression_rows_silent_under_all_five():
    # The hand-read false-positive fixture shapes stay silent
    # under every batch-35 detector. (The 93-row fp_regression
    # in the task brief is backend/scripts/fp_regression.py,
    # which scores contract_logic rows - run separately, 93
    # PASS / 0 FAIL; the FP_REGRESSION fixture dicts here total
    # 8 rows: 5 in deep_audit13 + 3 in deep_audit14.)
    rows = dict(fx13.FP_REGRESSION)
    rows.update(fx14.FP_REGRESSION)
    assert len(rows) == 8
    for fid, src in rows.items():
        for pid in IDS:
            hits = hits_for(src, pid)
            assert hits == [], (
                f"{pid}: fired on FP-regression {fid}: {hits}")


def test_new_vuln_fixtures_silent_under_neighbours():
    # The new VULN fixtures must not fire under the relevant
    # existing detectors: the rounding / zero-amount withdrawal
    # detectors, the sell-hook burn detector, the bridge
    # wrapped-mint detector, the fee-on-transfer deposit
    # detector, the burn-family detectors (BEP20 burnFrom
    # overflow, gamefi duplication-on-burn, pancake LP burn
    # logic, redeem burns-shares-for-zero-assets), the
    # rescue-marks-future-bucket and claim-callback detectors
    # (the claimed-bucket fixture has no rescue function and
    # its claim sets the flag before payout), the signature /
    # bridge replay detectors (the group-key fixture uses OZ
    # ECDSA, consumes a used-key marker, and binds the digest
    # to the chain id), and the merkle-claim / callback
    # detectors. No co-fire on any VULN fixture this batch.
    # (evm_caller_token_transferfrom and
    # liquidation_clears_collateral_keeps_debt are NOT on
    # master - see the module docstring - so they are not in
    # this list.)
    neighbours = []
    neighbours.append(("withdraw_rounding_drain",
                       lambda src, spec:
                       analyze_deep10_source(src, spec)))
    neighbours.append(("zero_amount_withdrawal_full_balance",
                       lambda src, spec:
                       analyze_deep12_source(src, spec)))
    neighbours.append(("token_sell_hook_burns_pair_reserves_sync",
                       lambda src, spec:
                       analyze_deep24_source(src, spec)))
    neighbours.append(("bridge_wrapped_token_mint_unbacked",
                       lambda src, spec:
                       analyze_bsc_source(src, spec)))
    neighbours.append(("fee_on_transfer_overcredit",
                       lambda src, spec:
                       analyze_deep2_source(src, spec)))
    neighbours.append(("bep20_burn_from_overflow",
                       lambda src, spec:
                       analyze_bsc_source(src, spec)))
    neighbours.append(("gamefi_asset_duplication_on_burn",
                       lambda src, spec:
                       analyze_bsc_source(src, spec)))
    neighbours.append(("pancake_lp_token_burn_logic",
                       lambda src, spec:
                       analyze_bsc_source(src, spec)))
    neighbours.append(("redeem_burns_shares_for_zero_assets",
                       lambda src, spec:
                       analyze_deep21_source(src, spec)))
    neighbours.append(("rescue_marks_future_bucket_claimed",
                       lambda src, spec:
                       analyze_deep21_source(src, spec)))
    neighbours.append(("claim_callback_before_claimed_flag",
                       lambda src, spec:
                       analyze_deep15_source(src, spec)))
    neighbours.append(("signature_replay_no_nonce",
                       lambda src, spec:
                       analyze_deep19_source(src, spec)))
    neighbours.append(("bridge_replay_unbound_digest",
                       lambda src, spec:
                       analyze_deep2_source(src, spec)))
    neighbours.append(("merkle_claim_no_claimed_marker",
                       lambda src, spec:
                       analyze_deep20_source(src, spec)))
    neighbours.append(("token_callback_caller_unverified",
                       lambda src, spec:
                       analyze_deep8_source(src, spec)))
    specs = {}
    specs.update(SPECS21)
    specs.update(SPECS10)
    specs.update(SPECS12)
    specs.update(SPECS24)
    specs.update(SPECS2)
    specs.update(SPECS8)
    specs.update(SPECS15)
    specs.update(SPECS19)
    specs.update(SPECS20)
    for s in (BEP20_SPECS, GAMEFI_SPECS, PANCAKE_SPECS,
              BRIDGE_SPECS):
        specs.update({x.id: x for x in s})
    for vuln_id, src in fx.VULN.items():
        for pid, fn in neighbours:
            spec = specs.get(pid)
            assert spec is not None, f"no spec for {pid}"
            hits = fn(src, spec)
            assert hits == [], (
                f"{pid}: fired on the {vuln_id} fixture: "
                f"{hits}")


def test_reflection_burn_names_the_burn_function():
    hits = hits_for(
        fx.VULN["reflection_burn_unit_mismatch"],
        "reflection_burn_unit_mismatch")
    assert [h["function"] for h in hits] == ["burn"]
    assert "_rTotal" in hits[0]["detail"]
    assert hits[0]["recipient"] == "CALLER"


def test_reflection_burn_rate_conversion_silent():
    hits = hits_for(
        fx.CLEAN["reflection_burn_unit_mismatch"],
        "reflection_burn_unit_mismatch")
    assert hits == []


def test_reflection_burn_plain_erc20_silent():
    hits = hits_for(
        fx.EXTRA_CLEAN["burn_plain_erc20"],
        "reflection_burn_unit_mismatch")
    assert hits == []


def test_group_key_names_the_rotation_function():
    hits = hits_for(
        fx.VULN["bridge_group_key_rotation_no_proof_of_possession"],
        "bridge_group_key_rotation_no_proof_of_possession")
    assert [h["function"] for h in hits] == ["submitGroupKey"]
    assert "proof of possession" in hits[0]["detail"].lower()
    assert hits[0]["recipient"] == "CALLER-SUPPLIED"


def test_group_key_proof_of_possession_silent():
    hits = hits_for(
        fx.CLEAN["bridge_group_key_rotation_no_proof_of_possession"],
        "bridge_group_key_rotation_no_proof_of_possession")
    assert hits == []


def test_group_key_no_signature_silent():
    hits = hits_for(
        fx.EXTRA_CLEAN["rotate_no_signature"],
        "bridge_group_key_rotation_no_proof_of_possession")
    assert hits == []


def test_fulfill_pays_caller_names_the_fulfill_function():
    hits = hits_for(
        fx.VULN["oracle_fulfill_pays_caller_not_requester"],
        "oracle_fulfill_pays_caller_not_requester")
    assert [h["function"] for h in hits] == ["fulfillMintRequest"]
    assert "msg.sender" in hits[0]["detail"]
    assert hits[0]["recipient"] == "CALLER"


def test_fulfill_pays_requester_silent():
    hits = hits_for(
        fx.CLEAN["oracle_fulfill_pays_caller_not_requester"],
        "oracle_fulfill_pays_caller_not_requester")
    assert hits == []


def test_fulfill_caller_is_requester_silent():
    hits = hits_for(
        fx.EXTRA_CLEAN["fulfill_requires_caller_is_requester"],
        "oracle_fulfill_pays_caller_not_requester")
    assert hits == []


def test_fulfill_replay_names_the_fulfill_function():
    hits = hits_for(
        fx.VULN["oracle_fulfill_replayable_no_state_clear"],
        "oracle_fulfill_replayable_no_state_clear")
    assert [h["function"] for h in hits] == ["fulfillMintRequest"]
    assert "fulfilled" in hits[0]["detail"]
    assert hits[0]["recipient"] == "CALLER-SUPPLIED"


def test_fulfill_replay_flag_set_silent():
    hits = hits_for(
        fx.EXTRA_CLEAN["fulfill_flag_set"],
        "oracle_fulfill_replayable_no_state_clear")
    assert hits == []


def test_fulfill_replay_no_payout_silent():
    hits = hits_for(
        fx.EXTRA_CLEAN["fulfill_no_payout"],
        "oracle_fulfill_replayable_no_state_clear")
    assert hits == []


def test_claimed_bucket_names_the_withdraw_function():
    hits = hits_for(
        fx.VULN["withdraw_credits_claimed_bucket_burns_shares"],
        "withdraw_credits_claimed_bucket_burns_shares")
    assert [h["function"] for h in hits] == ["_requestWithdraw"]
    assert "isWithdrawClaimed" in hits[0]["detail"]
    assert hits[0]["recipient"] == "HOLDER-SELF"


def test_claimed_bucket_marker_read_silent():
    hits = hits_for(
        fx.CLEAN["withdraw_credits_claimed_bucket_burns_shares"],
        "withdraw_credits_claimed_bucket_burns_shares")
    assert hits == []


def test_claimed_bucket_marker_cleared_silent():
    hits = hits_for(
        fx.EXTRA_CLEAN["withdraw_claim_clears_marker"],
        "withdraw_credits_claimed_bucket_burns_shares")
    assert hits == []
