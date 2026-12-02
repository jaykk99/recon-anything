"""Live-use run for deep_audit35 (AI dev, 2026-12-02).

Runs the 5 new detectors plus relevant existing ones against the
locally cached verified sources in ~/workspace/recon-verify/src_cache
and ~/workspace/recon-10k/src_cache (deduplicated by address).
Detection only: static analysis of cached source, no network,
no transactions. Writes one JSON object per fire to
runs/2026-12-02-deep-audit35-fires.jsonl in the worktree (falls back
to /tmp when the disk-quota wave blocks the worktree write).

NOTE: liquidation_clears_collateral_keeps_debt (batch 29, PR #206)
is NOT on master, so it cannot run here - the script reports that
plainly instead of pretending it ran. evm_caller_token_transferfrom
is not in the registry at all despite the day-1 log calling it
built, so it cannot run either. pancake_lp_token_burn_logic is
included for comparison.
"""
import glob
import json
import os
import re
import sys
import traceback

WT = "/home/hatch/workspace/wt/recon-dev-2026-12-02/backend"
sys.path.insert(0, WT)

from app.plugins import deep_audit15 as da15  # noqa: E402
from app.plugins import deep_audit19 as da19  # noqa: E402
from app.plugins import deep_audit2 as da2  # noqa: E402
from app.plugins import deep_audit20 as da20  # noqa: E402
from app.plugins import deep_audit21 as da21  # noqa: E402
from app.plugins import deep_audit8 as da8  # noqa: E402
from app.plugins import deep_audit10 as da10  # noqa: E402
from app.plugins import deep_audit12 as da12  # noqa: E402
from app.plugins import deep_audit24 as da24  # noqa: E402
from app.plugins import deep_audit35 as da35  # noqa: E402
from app.plugins import bsc_bep20 as bep20  # noqa: E402
from app.plugins import bsc_gamefi as gamefi  # noqa: E402
from app.plugins import bsc_mev_bridge as mevb  # noqa: E402
from app.plugins import bsc_pancake as pan  # noqa: E402
from app.plugins.bsc_common import analyze_bsc_source  # noqa: E402

OUT = ("/home/hatch/workspace/wt/recon-dev-2026-12-02/runs/"
       "2026-12-02-deep-audit35-fires.jsonl")
OUT_FALLBACK = "/tmp/2026-12-02-deep-audit35-fires.jsonl"

DETECTORS = []
for spec in da35.SPECS:
    DETECTORS.append((spec.id, spec, da35.analyze_deep35_source))
for spec in da2.SPECS:
    if spec.id in ("fee_on_transfer_overcredit",
                   "bridge_replay_unbound_digest"):
        DETECTORS.append((spec.id, spec, da2.analyze_deep2_source))
for spec in da8.SPECS:
    if spec.id in ("token_callback_caller_unverified",):
        DETECTORS.append((spec.id, spec, da8.analyze_deep8_source))
for spec in da10.SPECS:
    if spec.id in ("withdraw_rounding_drain",):
        DETECTORS.append((spec.id, spec, da10.analyze_deep10_source))
for spec in da12.SPECS:
    if spec.id in ("zero_amount_withdrawal_full_balance",):
        DETECTORS.append((spec.id, spec, da12.analyze_deep12_source))
for spec in da15.SPECS:
    if spec.id in ("claim_callback_before_claimed_flag",):
        DETECTORS.append((spec.id, spec, da15.analyze_deep15_source))
for spec in da19.SPECS:
    if spec.id in ("signature_replay_no_nonce",):
        DETECTORS.append((spec.id, spec, da19.analyze_deep19_source))
for spec in da20.SPECS:
    if spec.id in ("merkle_claim_no_claimed_marker",):
        DETECTORS.append((spec.id, spec, da20.analyze_deep20_source))
for spec in da21.SPECS:
    if spec.id in ("redeem_burns_shares_for_zero_assets",
                   "rescue_marks_future_bucket_claimed"):
        DETECTORS.append((spec.id, spec, da21.analyze_deep21_source))
for spec in da24.SPECS:
    if spec.id in ("token_sell_hook_burns_pair_reserves_sync",):
        DETECTORS.append((spec.id, spec, da24.analyze_deep24_source))
for spec in bep20.SPECS:
    if spec.id in ("bep20_burn_from_overflow",):
        DETECTORS.append((spec.id, spec,
                          lambda src, spec, compiler="",
                          contract_name="":
                          analyze_bsc_source(src, spec)))
for spec in gamefi.SPECS:
    if spec.id in ("gamefi_asset_duplication_on_burn",):
        DETECTORS.append((spec.id, spec,
                          lambda src, spec, compiler="",
                          contract_name="":
                          analyze_bsc_source(src, spec)))
for spec in mevb.SPECS:
    if spec.id in ("bridge_wrapped_token_mint_unbacked",):
        DETECTORS.append((spec.id, spec,
                          lambda src, spec, compiler="",
                          contract_name="":
                          analyze_bsc_source(src, spec)))
for spec in pan.SPECS:
    if spec.id in ("pancake_lp_token_burn_logic",):
        DETECTORS.append((spec.id, spec,
                          lambda src, spec, compiler="",
                          contract_name="":
                          analyze_bsc_source(src, spec)))

# liquidation_clears_collateral_keeps_debt is NOT on master
# (batch 29, PR #206 still open) - report, do not pretend.
try:
    from app.plugins import deep_audit29 as da29  # noqa: E402
    for spec in da29.SPECS:
        if spec.id in ("liquidation_clears_collateral_keeps_debt",):
            DETECTORS.append((spec.id, spec,
                              da29.analyze_deep29_source))
    print("liquidation_clears_collateral_keeps_debt: AVAILABLE")
except Exception as e:
    print("liquidation_clears_collateral_keeps_debt: NOT ON MASTER "
          f"({e}) - skipped, not run")


def parse_filename(path):
    base = os.path.basename(path)[:-len(".json")]
    m = re.match(r"^([A-Za-z0-9]+)[-_](0x[0-9a-fA-F]{40})$", base)
    if not m:
        return None, None
    return m.group(1).lower(), m.group(2).lower()


def main():
    sources = {}  # address -> (chain, source, contract_name)
    for d in ("/home/hatch/workspace/recon-verify/src_cache",
              "/home/hatch/workspace/recon-10k/src_cache"):
        for path in sorted(glob.glob(os.path.join(d, "*.json"))):
            chain, addr = parse_filename(path)
            if not addr or addr in sources:
                continue
            try:
                data = json.load(open(path))
            except Exception:
                continue
            if data.get("ok") is False:
                continue
            src = data.get("source") or ""
            if not src or "{" not in src:
                continue
            sources[addr] = (chain, src,
                             data.get("contract_name") or
                             data.get("name") or "")
    print(f"unique sources with code: {len(sources)}")

    fires = []
    errors = 0
    scanned = 0
    for addr, (chain, src, cname) in sorted(sources.items()):
        scanned += 1
        for pid, spec, fn in DETECTORS:
            try:
                hits = fn(src, spec, contract_name=cname)
            except Exception:
                errors += 1
                if errors <= 5:
                    traceback.print_exc()
                continue
            for h in hits or []:
                fires.append({
                    "plugin": pid,
                    "chain": chain,
                    "address": addr,
                    "kind": h.get("kind"),
                    "function": h.get("function"),
                    "recipient": h.get("recipient"),
                    "report_class": h.get("report_class"),
                    "severity": h.get("severity"),
                    "contract_name": cname,
                    "detail": (h.get("detail") or "")[:600],
                })
    dedup = {}
    for f in fires:
        k = (f["plugin"], f["chain"], f["address"], f["kind"],
             f["function"])
        dedup.setdefault(k, f)
    print(f"scanned: {scanned}, analyzer errors: {errors}, "
          f"raw fires: {len(fires)}, deduped fires: {len(dedup)}")
    from collections import Counter
    print("by plugin:", dict(Counter(
        f["plugin"] for f in dedup.values())))
    print("by report_class:", dict(Counter(
        f["report_class"] for f in dedup.values())))
    out = OUT
    try:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w") as fh:
            for f in sorted(dedup.values(),
                            key=lambda x: (x["plugin"], x["chain"],
                                           x["address"])):
                fh.write(json.dumps(f) + "\n")
    except OSError as e:
        print(f"worktree write blocked ({e}); falling back to "
              f"{OUT_FALLBACK}")
        out = OUT_FALLBACK
        with open(out, "w") as fh:
            for f in sorted(dedup.values(),
                            key=lambda x: (x["plugin"], x["chain"],
                                           x["address"])):
                fh.write(json.dumps(f) + "\n")
    print(f"wrote {out} ({len(dedup)} lines)")


if __name__ == "__main__":
    main()
