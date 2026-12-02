"""Deep-audit detectors, batch 35: a reflection-token burn
that deducts raw token units from reflection-scaled balances
without adjusting the reflection total, a bridge group-key
rotation accepted on the old key's signature alone with no
proof of possession of the new key, an oracle fulfillment
callback that pays the caller instead of the recorded
requester, an oracle fulfillment callback that never clears
the request it pays so it replays, and a bucketed withdraw
that credits a caller-chosen receiver and burns shares
without ever reading the claimed marker that makes the
bucket unclaimable.

Five chain-agnostic EVM detectors from the standing backlog
queue, built to the batch-11 / recipient-first standard:
recipient classification computed inside the detector and
carried on the finding (CALLER / CALLER-SUPPLIED = candidate;
FIXED / HOLDER-SELF = trigger-only, never a candidate), the
exact code plus a gate analysis on every finding, and a
finding shape the auto-validator can consume unchanged
(kind, function, recipient, report_class, gate).

- reflection_burn_unit_mismatch: a reflection token whose
  _burn deducts a raw token amount from the reflection-scaled
  _rOwned balance and from _tTotal without adjusting _rTotal -
  the EYEONTHESKY shape (BSC, Nov 29 2026, ~$68.7k / 124.7
  WBNB): burning a negligible raw amount slashes _tTotal and
  spikes the reflection rate, so the pair's computed EOS
  balance collapses to ~1 wei; after pair.sync() the pool's
  reported balance is desynced and a swap treats a negligible
  input as the whole WBNB reserve. A burn that adjusts _rTotal
  in step, or converts the debited amount through the
  reflection rate, is the protected shape. Distinct from built
  token_sell_hook_burns_pair_reserves_sync (a sell hook that
  burns pair-held tokens and syncs mid-sell - this is the
  burn's own unit accounting, no hook and no sync in the
  token) and from bep20_burn_from_overflow (overflow in
  burnFrom, not a reflection-unit mismatch). The burn is
  self-funded but the rate desync creates value beyond the
  caller's own position at the AMM pair, so the caller-side
  burn is a CANDIDATE under the batch-29 excess precedent;
  a burn debiting a fixed address is trigger-only.
- bridge_group_key_rotation_no_proof_of_possession: a bridge
  group-key rotation (submitGroupKey / rotateGroupKey) that
  accepts a caller-supplied new key on a signature by the
  PREVIOUS epoch's key alone, with no proof of possession of
  the new key (no signature made with the new key over a
  challenge, no second recovery bound to the new key) - the
  Gonka shape (Nov 18 2026, ~$1.06M; post-mortem Nov 26):
  the epoch-462 DKG let one participant submit a public
  component derived from everyone else's so it alone knew the
  group private key, because no proof of knowledge was
  required; the contract accepted the key because it was
  signed by the previous epoch's key, and the attacker then
  withdrew the stablecoin reserves and minted 22M unbacked
  WGNK. A rotation that verifies a proof of possession from
  the new key, or binds the new key to a threshold / multisig
  ceremony, is the protected shape. Distinct from built
  bridge_validator_quorum_manipulation (signers counted but
  never deduped - this is key ROTATION, not quorum counting)
  and from bridge_replay_unbound_digest (digest identity
  binding, not key possession). A permissionless rotation is
  a CANDIDATE (any stranger can submit a key only they
  control); an admin-gated rotation still fires but is
  trigger-only, because only the trusted admin can submit.
- oracle_fulfill_pays_caller_not_requester: an oracle
  fulfillment callback (fulfillMintRequest / fulfillRequest /
  rawFulfillment) that looks up the stored request, then
  mints / pays to msg.sender instead of the recorded
  requester, with no check that msg.sender is the requester -
  the Weather Witness shape (CodeHawks First Flight #40,
  H-1): anyone front-runs the oracle fulfillment and steals
  the paying minter's NFT. Paying the recorded requester, or
  requiring msg.sender == requester, is the protected shape.
  Distinct from built token_callback_caller_unverified
  (receipt callbacks with no caller check - this is the
  payout RECIPIENT, not the caller) and from
  flash_loan_callback_auth_bypass (callback caller check).
  An oracle gate on the callback does NOT suppress it: the
  bug is who gets paid, not who called.
- oracle_fulfill_replayable_no_state_clear: an oracle
  fulfillment callback keyed by requestId that reads the
  stored request and pays / mints, but never deletes the
  request record and never sets a fulfilled / consumed flag
  for that requestId, and has no fulfilled guard at entry -
  the Weather Witness shape (CodeHawks First Flight #40,
  H-2): one paid request mints unlimited free NFTs. Deleting
  the request on fulfillment, or marking it fulfilled and
  guarding on the flag, is the protected shape. Distinct from
  built signature_replay_no_nonce (signature nonces, not
  request records) and from merkle_claim_no_claimed_marker
  (a claim with NO claimed marker at all - here the request
  record EXISTS and is the replay vector; the distinguishing
  element is the fulfill/callback + never-cleared-request
  conjunction).
- withdraw_credits_claimed_bucket_burns_shares: a bucketed
  withdraw / redeem path that credits a per-period bucket
  mapping for a caller-chosen receiver and burns the caller's
  shares without ever reading the claimed marker that the
  claim function enforces, where the marker is never cleared
  anywhere - the Firelight shape (Immunefi #89281, High, Aug
  2026): _requestWithdraw credits
  withdrawSharesOf[period][receiver] and burns the shares
  while isWithdrawClaimed[period][receiver] is already set,
  so the payout can never be collected; and because the
  receiver is caller-chosen, anyone can spend 0.000001 fXRP
  to plant one base unit on any account and make it a valid
  rescue target. Reading the claimed marker on the withdraw
  path, or clearing the marker, is the protected shape.
  Distinct from built rescue_marks_future_bucket_claimed
  (#88231: the RESCUE writes the claimed flag on an
  unelapsed period - this is the WITHDRAW side: the credit
  never reads the flag) and from
  claim_callback_before_claimed_flag (flag set after the
  callback) and from redeem_burns_shares_for_zero_assets
  (zero-assets guard asymmetry, not a claimed-marker read).
  This is a FUND-FREEZING class, not a stranger drain: the
  attacker receives nothing, the victim's own withdrawal
  burns into a dead slot - HOLDER-SELF trigger-only, labelled
  honestly like the redeem precedent.

Gate discipline: the reflection burn, the two fulfillment
callbacks and the bucketed withdraw are state-logic bugs, not
access-control bugs - a role gate does NOT suppress them (the
group-key rotation is the exception: an admin-gated rotation
still fires, but the recipient is the trusted admin, so it is
trigger-only rather than a candidate). Only a view / pure
function is skipped (it cannot change state).

Detection only: verified-source static analysis in the fast
lane, never sends a transaction, never calls the contract
for value. Fetch failure is reported honestly by the shared
scaffolding (analyzed 0 / no verified source - skipped),
never dressed up as a clean result.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .base import Cost, Ctx, Finding, Plugin, PluginResult, Target
from . import contract_chain as cc
from . import contract_logic as cl
from .bsc_common import DetectorSpec, S

MAX_ADDRESSES = 4
MAX_CHAIN_PAIRS = 4
FAMILY = "deep35"

SPECS = [
    S("reflection_burn_unit_mismatch", FAMILY,
      severity="high", outcome="a", recipient=True,
      detail="Reflection burn mixes token units with "
             "reflection units: a reflection token's _burn "
             "deducts a raw token amount from the "
             "reflection-scaled _rOwned balance and from "
             "_tTotal without adjusting _rTotal - the "
             "EYEONTHESKY shape: burning a negligible raw "
             "amount slashes _tTotal and spikes the reflection "
             "rate, so the pair's computed token balance "
             "collapses and a swap treats a negligible input "
             "as the pool's whole reserve. A burn that adjusts "
             "_rTotal in step, or converts the debited amount "
             "through the reflection rate, is the protected "
             "shape. The burn is self-funded but the rate "
             "desync creates value beyond the caller's own "
             "position at the AMM pair, so the caller-side "
             "burn is a CANDIDATE under the excess precedent; "
             "a burn debiting a fixed address is trigger-only.",
      fix="Never subtract raw token amounts from "
          "reflection-scaled balances: convert the burn amount "
          "through the reflection rate (amount * _getRate() or "
          "the tokenFromReflection equivalent) before debiting "
          "_rOwned, and adjust _rTotal and _tTotal together on "
          "every burn; add a test that burns a large raw amount "
          "and expects the pair's computed balance unchanged."),
    S("bridge_group_key_rotation_no_proof_of_possession", FAMILY,
      severity="high", outcome="a", recipient=True,
      detail="Bridge group-key rotation with no proof of "
             "possession of the new key: a submitGroupKey / "
             "rotateGroupKey function accepts a caller-supplied "
             "new epoch key on a signature by the PREVIOUS "
             "epoch's key alone, with no proof of possession "
             "from the new key (no signature made with the new "
             "key over a challenge, no second recovery bound "
             "to the new key) - the Gonka shape: the epoch-462 "
             "DKG let one participant alone know the group "
             "private key because no proof of knowledge was "
             "required, and the contract accepted the key "
             "because it was signed by the previous epoch's "
             "key. A rotation that verifies a proof of "
             "possession from the new key, or binds the new "
             "key to a threshold / multisig ceremony, is the "
             "protected shape. A permissionless rotation is a "
             "CANDIDATE; an admin-gated rotation still fires "
             "but is trigger-only.",
      fix="Require proof of possession for every key rotation: "
          "verify a signature made with the new key over the "
          "epoch / chain / contract challenge (or a "
          "proof-of-knowledge of the DKG contribution) before "
          "accepting it, and reject a rotation whose new key "
          "was never proven live; add a test that submits a "
          "key signed only by the old key and expects a "
          "revert."),
    S("oracle_fulfill_pays_caller_not_requester", FAMILY,
      severity="high", outcome="a", recipient=True,
      detail="Oracle fulfillment pays the caller instead of "
             "the recorded requester: a fulfill / callback "
             "function looks up the stored request, then mints "
             "/ pays to msg.sender instead of the recorded "
             "requester, with no check that msg.sender is the "
             "requester - the Weather Witness shape: anyone "
             "front-runs the oracle fulfillment and steals "
             "the paying minter's NFT. Paying the recorded "
             "requester, or requiring msg.sender == requester, "
             "is the protected shape. An oracle gate on the "
             "callback does NOT suppress this: the bug is who "
             "gets paid, not who called.",
      fix="Always pay the requester recorded in the request: "
          "read requests[requestId].requester and mint / pay "
          "to that address, and require msg.sender == "
          "requester when the fulfillment is callable by "
          "anyone; add a test where a stranger calls fulfill "
          "first and expects the NFT / payout to go to the "
          "recorded requester, not the caller."),
    S("oracle_fulfill_replayable_no_state_clear", FAMILY,
      severity="high", outcome="a", recipient=True,
      detail="Oracle fulfillment never clears the request it "
             "pays, so it replays: a fulfill / callback "
             "function keyed by requestId reads the stored "
             "request and pays / mints, but never deletes the "
             "request record and never sets a fulfilled / "
             "consumed flag for that requestId, and has no "
             "fulfilled guard at entry - the Weather Witness "
             "shape: one paid request mints unlimited free "
             "NFTs. Deleting the request on fulfillment, or "
             "marking it fulfilled and guarding on the flag, "
             "is the protected shape.",
      fix="Consume the request on fulfillment: delete "
          "requests[requestId] (or set fulfilled[requestId] "
          "= true) before paying, and require "
          "!fulfilled[requestId] at entry; add a test that "
          "calls fulfill twice on one paid request and "
          "expects the second call to revert."),
    S("withdraw_credits_claimed_bucket_burns_shares", FAMILY,
      severity="high", outcome="a", recipient=True,
      detail="Bucketed withdraw credits a claimed bucket and "
             "burns the shares: a withdraw / redeem path "
             "credits a per-period bucket mapping for a "
             "caller-chosen receiver and burns the caller's "
             "shares without ever reading the claimed marker "
             "that the claim function enforces, where the "
             "marker is never cleared anywhere - the "
             "Firelight #89281 shape: the shares are burned "
             "into a bucket whose payout can never be "
             "collected, and a stranger can plant one base "
             "unit on any account to make it a valid rescue "
             "target. Reading the claimed marker on the "
             "withdraw path, or clearing the marker, is the "
             "protected shape. This is a FUND-FREEZING class, "
             "not a stranger drain: the attacker receives "
             "nothing, the victim's own withdrawal burns into "
             "a dead slot - HOLDER-SELF trigger-only.",
      fix="Read the claimed marker on the withdraw path: "
          "require !isWithdrawClaimed[period][receiver] "
          "before crediting the bucket and burning shares, "
          "and make the rescue unable to mark a bucket that "
          "is still open for new withdrawals; add a test "
          "that withdraws into an already-claimed bucket and "
          "expects a revert with shares intact."),
]
SPECS_BY_ID = {s.id: s for s in SPECS}


# ---------------------------------------------------------------------------
# Shared helpers (mirrors batch 12 / deep16 / deep19 / deep25 / deep28)
# ---------------------------------------------------------------------------

def _scope_fns(src: str, contract_name: str):
    scope = cl._Scope(src, contract_name)
    fns = [fn for fn in scope.functions if "{" in fn["text"]]
    return scope, fns


def _hit(spec: DetectorSpec, fn_name: str, code: str,
         detail: str, gate: str) -> Dict[str, Any]:
    return {"kind": spec.id, "severity": spec.severity,
            "function": fn_name, "code": code, "detail": detail,
            "gate_analysis": gate}


def _classify(item: Dict[str, Any], recipient: str,
              rdetail: str) -> Dict[str, Any]:
    """The Nov 2 receive rule, carried on the finding."""
    item["recipient"] = recipient
    if recipient in ("FIXED", "HOLDER-SELF"):
        item["report_class"] = "trigger_only"
        item["severity"] = "low"
        item["detail"] += (
            f" Recipient analysis: the value / power lands at "
            f"a {recipient} destination ({rdetail}), so a "
            f"stranger can trigger this but receives nothing - "
            f"classified TRIGGER-ONLY under the receive rule.")
    else:
        item["report_class"] = "candidate"
        item["detail"] += (
            f" Recipient analysis: recipient classified "
            f"{recipient} ({rdetail}) - a stranger can receive "
            f"value or control here, classified CANDIDATE under "
            f"the receive rule.")
    return item


def _finish_recipient(spec: DetectorSpec, item: Dict[str, Any],
                      fn_text: str) -> Dict[str, Any]:
    recipient, rdetail = cl.classify_recipient(fn_text)
    return _classify(item, recipient, rdetail)


def _balanced(text: str, open_pos: int) -> Tuple[str, int]:
    """(inner_text, end_pos) for the paren group at open_pos."""
    depth = 0
    for i in range(open_pos, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i], i
    return text[open_pos + 1:], len(text)


def _balanced_brace(text: str, open_pos: int) -> Tuple[str, int]:
    """(inner_text, end_pos) for the brace group at open_pos."""
    depth = 0
    for i in range(open_pos, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i], i
    return text[open_pos + 1:], len(text)


def _split_top(text: str) -> List[str]:
    depth = 0
    parts: List[str] = []
    cur: List[str] = []
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip())
    return [p for p in parts if p]


def _skip_fn(fn: Dict[str, Any], scope) -> bool:
    """Batch-35 gate discipline: these five are state-logic
    bugs, so a role / caller-identity gate does NOT suppress
    them (the group-key rotation is the one exception: an
    admin-gated rotation still fires, but the recipient is
    the trusted admin, so it is trigger-only rather than a
    candidate). Only a view / pure function is skipped - it
    cannot change state."""
    return bool(re.search(r"\b(view|pure)\b", fn["signature"]))


def _fn_params(fn: Dict[str, Any]) -> List[str]:
    """Parameter names from a function signature."""
    sig = fn["signature"]
    if "(" not in sig:
        return []
    inner = sig[sig.index("(") + 1:
                sig.rindex(")") if ")" in sig else len(sig)]
    out: List[str] = []
    for part in _split_top(inner):
        toks = [t for t in part.split()
                if t not in ("calldata", "memory", "storage",
                             "payable")]
        if len(toks) >= 2:
            out.append(toks[-1])
    return out


def _fn_params_typed(fn: Dict[str, Any]) -> List[Tuple[str, str]]:
    """(type, name) parameter pairs from a function signature."""
    sig = fn["signature"]
    stripped = re.sub(r"returns\s*\([^)]*\)", "", sig)
    if "(" not in stripped:
        return []
    i = stripped.find("(")
    inner, _ = _balanced(stripped, i)
    out: List[Tuple[str, str]] = []
    for part in _split_top(inner):
        toks = [t for t in part.split()
                if t not in ("calldata", "memory", "storage",
                             "payable")]
        if len(toks) >= 2:
            out.append((" ".join(toks[:-1]), toks[-1]))
    return out


def _fn_body(text: str) -> str:
    """The function body (after the first `{`), for searches
    that must not match the signature's own parameter names."""
    i = text.find("{")
    return text[i + 1:] if i >= 0 else text


def _mentions(text: str, param: str) -> bool:
    """A word-boundary mention of a parameter name, excluding
    the `value` inside `msg.value` (a parameter literally named
    `value` must not match the msg.value keyword)."""
    return bool(re.search(r"(?<!msg\.)\b" + re.escape(param) +
                          r"\b", text))


_VALUE_MOVE_RE = re.compile(
    r"\.\s*transfer\s*\(|\.\s*transferFrom\s*\(|"
    r"safeTransfer\s*\(|safeTransferFrom\s*\(|"
    r"\.\s*call\s*\{\s*value\s*:|"
    r"\.\s*send\s*\(|\.\s*transfer\s*\{\s*value")


def _moves_value(text: str) -> bool:
    """A token / ETH payout of some kind in the function."""
    return bool(_VALUE_MOVE_RE.search(text))


# ---------------------------------------------------------------------------
# 1. reflection_burn_unit_mismatch
# ---------------------------------------------------------------------------

_BURN_FN_RE = re.compile(r"^(?:burn\w*|_burn\w*)$", re.I)
_ROWNED_DEC_RE = re.compile(
    r"_rOwned\s*\[\s*([^\]]+)\s*\]\s*-=\s*([^;]+);")
_TTOTAL_DEC_RE = re.compile(
    r"_tTotal\s*-=\s*([^;]+);|"
    r"_tTotal\s*=\s*_tTotal\s*-\s*([^;]+);")
_RTOTAL_WRITE_RE = re.compile(
    r"_rTotal\s*(?:-=|\+=|=)")


def _analyze_reflection_burn(src, spec, compiler,
                             contract_name):
    scope, fns = _scope_fns(src, contract_name)
    scoped = scope.scoped_text
    # Reflection accounting must be present: the scaled balance,
    # the reflection total and the token total.
    if "_rOwned" not in scoped or "_rTotal" not in scoped or \
            "_tTotal" not in scoped:
        return []
    out: List[Dict[str, Any]] = []
    for fn in fns:
        if not _BURN_FN_RE.match(fn["name"]):
            continue
        if _skip_fn(fn, scope):
            continue
        body = _fn_body(fn["text"])
        m_owned = _ROWNED_DEC_RE.search(body)
        if m_owned is None:
            continue
        debited = m_owned.group(1).strip()
        raw_amount = m_owned.group(2).strip()
        m_total = _TTOTAL_DEC_RE.search(body)
        if m_total is None:
            continue
        total_amount = (m_total.group(1) or m_total.group(2)
                        or "").strip()
        # The same raw amount must be deducted from both the
        # reflection-scaled balance and the token total: that
        # is the unit mismatch. A rate-converted debit (the
        # amount multiplied by a rate, or divided by one) is
        # the protected shape.
        if raw_amount != total_amount:
            continue
        if re.search(r"\*\s*_getRate|_getRate\s*\(|"
                     r"tokenFromReflection|reflectionFromToken|"
                     r"\*\s*rate\b|\brAtio\b", body):
            continue
        # Adjusting _rTotal in step is the protected shape.
        if _RTOTAL_WRITE_RE.search(body):
            continue
        # Who is debited decides the recipient: the caller
        # burning their own balance can desync the pair rate
        # and extract the reserve via a swap (candidate under
        # the batch-29 excess precedent); a caller-supplied
        # address is a stranger burning someone else's
        # balance (candidate); a fixed / stored address is
        # trigger-only.
        params = _fn_params(fn)
        state = cl.state_variables(scoped)
        if debited == "msg.sender":
            recipient = "CALLER"
            rdetail = ("the burn debits msg.sender's own "
                       "balance, and the rate desync it causes "
                       "lets the caller extract the AMM pair's "
                       "reserve via a swap in the same "
                       "transaction - value beyond the caller's "
                       "own burned position")
        elif debited in params:
            recipient = "CALLER-SUPPLIED"
            rdetail = ("the burn debits the caller-supplied "
                       f"address '{debited}'")
        elif debited in state or re.search(
                r"^0x[0-9a-fA-F]{40}$", debited) or \
                debited in ("address(this)", "treasury",
                            "dead", "burnAddress"):
            recipient = "FIXED"
            rdetail = (f"the burn debits the fixed address "
                       f"'{debited}'")
        else:
            recipient = "UNRESOLVED"
            rdetail = (f"the burn debits '{debited}', which "
                       f"could not be resolved to caller, "
                       f"caller-supplied, or fixed")
        detail = spec.detail + (
            f" Observed: '{fn['name']}' does "
            f"'_rOwned[{debited}] -= {raw_amount}' and "
            f"'_tTotal -= {total_amount}' with no _rTotal "
            f"adjustment and no rate conversion - deducting a "
            f"raw token amount from a reflection-scaled "
            f"balance, so the reflection rate spikes and the "
            f"pair's computed token balance collapses. Gate "
            f"analysis: the unit mismatch is in the burn "
            f"accounting itself, not in any access gate.")
        item = _hit(spec, fn["name"], cc._snip(fn["text"]),
                    detail,
                    "reflection burn deducts raw token units "
                    "from reflection-scaled balances with no "
                    "_rTotal adjustment")
        out.append(_classify(item, recipient, rdetail))
    return out


# ---------------------------------------------------------------------------
# 2. bridge_group_key_rotation_no_proof_of_possession
# ---------------------------------------------------------------------------

_ROTATE_FN_RE = re.compile(
    r"^(?:submitGroupKey|rotateGroupKey|setGroupKey|"
    r"updateGroupKey|submitEpochKey|rotateEpochKey)$")
_KEY_SET_RE = re.compile(
    r"\b(?:groupKey|currentGroupKey|epochKey|bridgeKey|"
    r"validatorKey)\b\s*=\s*([A-Za-z_][A-Za-z0-9_]*)")
_RECOVER_RE = re.compile(
    r"(?:ecrecover|ECDSA\.recover)\s*\(")
_GATE_RE = re.compile(
    r"\bonlyOwner\b|\bonlyAdmin\b|\bonlyRole\b|"
    r"require\s*\(\s*msg\.sender\s*==\s*(?:owner|admin)\b|"
    r"require\s*\(\s*hasRole\s*\(")


def _analyze_group_key_rotation(src, spec, compiler,
                                contract_name):
    scope, fns = _scope_fns(src, contract_name)
    out: List[Dict[str, Any]] = []
    for fn in fns:
        if not _ROTATE_FN_RE.match(fn["name"]):
            continue
        if _skip_fn(fn, scope):
            continue
        body = _fn_body(fn["text"])
        params = _fn_params(fn)
        if not params:
            continue
        m_set = _KEY_SET_RE.search(body)
        if m_set is None:
            continue
        new_key = m_set.group(1)
        if new_key not in params:
            continue
        # The rotation must be authorized by a signature from
        # the CURRENT / previous key: a recovery whose signer
        # is compared to the stored key before the assignment.
        # With no signature verification at all this is a
        # generic ungated rotation, not the Gonka shape.
        recovers = list(_RECOVER_RE.finditer(body))
        if not recovers:
            continue
        old_key_signed = False
        for m in recovers:
            after = body[m.start():m.start() + 400]
            if re.search(
                    r"==\s*(?:groupKey|currentGroupKey|"
                    r"epochKey|bridgeKey|validatorKey)\b|"
                    r"require\s*\(\s*\w+\s*==\s*(?:groupKey|"
                    r"currentGroupKey|epochKey)\b", after):
                old_key_signed = True
                break
        if not old_key_signed:
            continue
        # Proof of possession from the NEW key: a recovery
        # whose recovered signer is compared against the new
        # key (or an address derived from it). The old-key
        # check signs the new key's VALUE, so merely
        # mentioning the new key near a recovery does not
        # count - the comparison target must be the new key.
        pop = False
        for m in recovers:
            after = body[m.start():m.start() + 500]
            if re.search(r"==\s*[^;]{0,160}\b" +
                         re.escape(new_key) + r"\b", after):
                pop = True
                break
            if re.search(r"require\s*\(\s*\w+\s*==\s*"
                         r"address\s*\(\s*uint160\s*\(",
                         after) and \
                    re.search(r"\b" + re.escape(new_key) +
                              r"\b", after):
                pop = True
                break
        if re.search(r"proofOfPossession|possessionProof|"
                     r"provePossession", body, re.I):
            pop = True
        if pop:
            continue
        gated = bool(_GATE_RE.search(fn["signature"]) or
                     _GATE_RE.search(body))
        if gated:
            recipient = "FIXED"
            rdetail = ("only a trusted admin / owner can "
                       "submit the rotation, so the key holder "
                       "is a fixed trusted party")
        else:
            recipient = "CALLER-SUPPLIED"
            rdetail = ("anyone can submit a new epoch key they "
                       "alone control, and the bridge then "
                       "trusts that key to authorize "
                       "withdrawals to the submitter")
        detail = spec.detail + (
            f" Observed: '{fn['name']}' sets the bridge group "
            f"key to the caller-supplied '{new_key}' on a "
            f"signature by the previous epoch's key alone, "
            f"with no proof of possession from the new key - "
            f"so a submitter who alone knows the new key's "
            f"secret controls the bridge's withdrawal "
            f"authorization. Gate analysis: the rotation is "
            f"{'admin-gated (trigger-only: only the trusted '
              'admin can submit)' if gated else 'permissionless '
              '(any stranger can submit a key they control)'}; "
            f"the missing check is the possession proof, not "
            f"the caller gate.")
        item = _hit(spec, fn["name"], cc._snip(fn["text"]),
                    detail,
                    "group-key rotation accepted on the old "
                    "key's signature alone; no proof of "
                    "possession of the new key")
        out.append(_classify(item, recipient, rdetail))
    return out


# ---------------------------------------------------------------------------
# 3. oracle_fulfill_pays_caller_not_requester
# 4. oracle_fulfill_replayable_no_state_clear
# ---------------------------------------------------------------------------

_FULFILL_FN_RE = re.compile(
    r"^(?:fulfill\w*|rawFulfill\w*|rawFulfillment|"
    r"handleOracle\w*|oracleCallback\w*|callback\w*)$", re.I)
_REQUEST_READ_RE = re.compile(
    r"\brequests\s*\[\s*([A-Za-z_][A-Za-z0-9_]*)\s*\]")
_REQUESTER_FIELDS = ("requester", "minter", "user", "owner",
                     "account", "to", "recipient")
_PAYOUT_TO_SENDER_RE = re.compile(
    r"(?:_mint|_safeMint)\s*\(\s*msg\.sender\s*,|"
    r"\.transfer\s*\(\s*msg\.sender\s*,|"
    r"safeTransfer\s*\(\s*msg\.sender\s*,|"
    r"payable\s*\(\s*msg\.sender\s*\)\s*\.\s*transfer\s*\(|"
    r"balances\s*\[\s*msg\.sender\s*\]\s*\+=|"
    r"payable\s*\(\s*msg\.sender\s*\)\s*\.\s*call\s*\{")
_PAYOUT_TO_FIXED_RE = re.compile(
    r"(?:_mint|_safeMint)\s*\(\s*(treasury|owner|admin|"
    r"address\(this\))\s*,|"
    r"\.transfer\s*\(\s*(treasury|owner|admin)\s*,|"
    r"safeTransfer\s*\(\s*(treasury|owner|admin)\s*,")
_FULFILLED_WRITE_RE = re.compile(
    r"\bfulfilled\s*\[\s*[A-Za-z_][A-Za-z0-9_]*\s*\]\s*=|"
    r"\bconsumed\s*\[\s*[A-Za-z_][A-Za-z0-9_]*\s*\]\s*=|"
    r"\brequests\s*\[\s*[A-Za-z_][A-Za-z0-9_]*\s*\]\s*\.\s*"
    r"fulfilled\s*=|"
    r"delete\s+requests\s*\[")
_FULFILLED_GUARD_RE = re.compile(
    r"require\s*\(\s*!\s*fulfilled\s*\[|"
    r"require\s*\(\s*!\s*consumed\s*\[|"
    r"require\s*\(\s*requests\s*\[[^\]]+\]\s*\.\s*"
    r"fulfilled\s*==\s*false|"
    r"if\s*\(\s*fulfilled\s*\[[^\]]+\]\s*\)\s*revert|"
    r"if\s*\(\s*requests\s*\[[^\]]+\]\s*\.\s*fulfilled\s*\)"
    r"\s*revert")


def _fulfill_shape(fn):
    """requestId param for a fulfill fn that reads a stored
    request, or None."""
    body = _fn_body(fn["text"])
    params = _fn_params(fn)
    for m in _REQUEST_READ_RE.finditer(body):
        if m.group(1) in params:
            return m.group(1)
    return None


def _requester_exprs(body, request_id):
    """Expressions that denote the recorded requester for a
    request: direct field reads, and locals assigned from
    them (or from the whole struct, via <alias>.<field>)."""
    exprs = set()
    for field in _REQUESTER_FIELDS:
        exprs.add("requests[%s].%s" % (request_id, field))
    # Local assigned from a requester field read.
    pat = (r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*requests\s*\[\s*" +
           re.escape(request_id) + r"\s*\]\s*\.\s*(" +
           "|".join(_REQUESTER_FIELDS) + r")\b")
    for m in re.finditer(pat, body):
        exprs.add(m.group(1))
    # Local alias of the whole struct.
    pat2 = (r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*requests\s*\[\s*" +
            re.escape(request_id) + r"\s*\]\s*;")
    for m in re.finditer(pat2, body):
        for field in _REQUESTER_FIELDS:
            exprs.add(m.group(1) + "." + field)
    return exprs


def _pays_expr(body, expr):
    """A mint / transfer / balance credit to expr."""
    esc = re.escape(expr)
    pat = (r"(?:_mint|_safeMint)\s*\(\s*" + esc + r"\s*,|"
           r"\.transfer\s*\(\s*" + esc + r"\s*,|"
           r"safeTransfer\s*\(\s*" + esc + r"\s*,|"
           r"payable\s*\(\s*" + esc + r"\s*\)\s*\.\s*"
           r"transfer\s*\(|"
           r"payable\s*\(\s*" + esc + r"\s*\)\s*\.\s*call\s*\{|"
           r"balances\s*\[\s*" + esc + r"\s*\]\s*\+=")
    return bool(re.search(pat, body))


def _analyze_fulfill_pays_caller(src, spec, compiler,
                                 contract_name):
    scope, fns = _scope_fns(src, contract_name)
    out: List[Dict[str, Any]] = []
    for fn in fns:
        if not _FULFILL_FN_RE.match(fn["name"]):
            continue
        if _skip_fn(fn, scope):
            continue
        body = _fn_body(fn["text"])
        request_id = _fulfill_shape(fn)
        if request_id is None:
            continue
        exprs = _requester_exprs(body, request_id)
        # Paying the recorded requester is the protected
        # shape; so is requiring the caller to be the
        # requester.
        if any(_pays_expr(body, e) for e in exprs):
            continue
        if any(re.search(r"require\s*\(\s*msg\.sender\s*==\s*" +
                         re.escape(e) + r"\b", body) or
                re.search(re.escape(e) +
                          r"\s*==\s*msg\.sender\b", body)
                for e in exprs):
            continue
        if not _PAYOUT_TO_SENDER_RE.search(body) and \
                not _PAYOUT_TO_FIXED_RE.search(body):
            continue
        detail = spec.detail + (
            f" Observed: '{fn['name']}' reads the stored "
            f"request requests[{request_id}] but pays "
            f"msg.sender instead, with no msg.sender == "
            f"requester check - so anyone who calls fulfill "
            f"first steals the recorded requester's mint / "
            f"payout. Gate analysis: the bug is the payout "
            f"recipient, not the caller gate; an oracle-only "
            f"modifier would not fix it.")
        item = _hit(spec, fn["name"], cc._snip(fn["text"]),
                    detail,
                    "fulfillment pays msg.sender instead of "
                    "the recorded requester")
        out.append(_finish_recipient(spec, item, fn["text"]))
    return out


def _analyze_fulfill_replayable(src, spec, compiler,
                                contract_name):
    scope, fns = _scope_fns(src, contract_name)
    out: List[Dict[str, Any]] = []
    for fn in fns:
        if not _FULFILL_FN_RE.match(fn["name"]):
            continue
        if _skip_fn(fn, scope):
            continue
        body = _fn_body(fn["text"])
        request_id = _fulfill_shape(fn)
        if request_id is None:
            continue
        # A value move must happen on the fulfill path.
        if not (_moves_value(body) or
                re.search(r"\b_mint\s*\(|\b_safeMint\s*\(",
                          body)):
            continue
        # Protected shapes: the request is deleted, a
        # fulfilled / consumed flag is written, or a
        # fulfilled guard stands at entry.
        if _FULFILLED_WRITE_RE.search(body):
            continue
        if _FULFILLED_GUARD_RE.search(body):
            continue
        detail = spec.detail + (
            f" Observed: '{fn['name']}' pays out for request "
            f"'{request_id}' but never deletes "
            f"requests[{request_id}] and never sets a "
            f"fulfilled / consumed flag for it, with no "
            f"fulfilled guard at entry - so one paid request "
            f"can be fulfilled again and again. Gate "
            f"analysis: the missing state transition is in "
            f"the fulfillment logic itself, not in any "
            f"access gate.")
        item = _hit(spec, fn["name"], cc._snip(fn["text"]),
                    detail,
                    "fulfillment never clears the request it "
                    "pays; no fulfilled flag or guard")
        # Explicit recipient: the shared classifier reads
        # requests[requestId].requester as a FIXED state
        # mapping, but the recorded requester is whoever paid
        # for the request - the caller chooses which request
        # to replay, and when it is the caller's own request
        # the caller receives the repeated payout.
        exprs = _requester_exprs(body, request_id)
        if _PAYOUT_TO_SENDER_RE.search(body):
            recipient = "CALLER"
            rdetail = ("the replayed fulfillment pays "
                       "msg.sender directly")
        elif any(_pays_expr(body, e) for e in exprs):
            recipient = "CALLER-SUPPLIED"
            rdetail = ("the replayed fulfillment pays the "
                       "recorded requester; the caller chooses "
                       "which request to replay, and when the "
                       "request is the caller's own the caller "
                       "receives the repeated payout")
        elif _PAYOUT_TO_FIXED_RE.search(body):
            recipient = "FIXED"
            rdetail = ("the replayed fulfillment pays a fixed "
                       "address")
        else:
            recipient, rdetail = cl.classify_recipient(
                fn["text"])
        out.append(_classify(item, recipient, rdetail))
    return out


# ---------------------------------------------------------------------------
# 5. withdraw_credits_claimed_bucket_burns_shares
# ---------------------------------------------------------------------------

_BUCKET_CREDIT_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*([^\]]+)\s*\]\s*\[\s*"
    r"([^\]]+)\s*\]\s*\+=\s*([^;]+);")
_SHARE_BURN_RE = re.compile(
    r"(?:_burn|_update)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)")
_CLAIMED_MARKER_RE = re.compile(
    r"\b(is\w*Claimed\w*|withdrawClaimed\w*|claimed\w*)\b")
_CLAIMED_CHECK_RE = re.compile(
    r"if\s*\(\s*(is\w*Claimed\w*|withdrawClaimed\w*|"
    r"claimed\w*)\s*\[[^\]]+\]\s*\[[^\]]+\]\s*\)\s*revert|"
    r"require\s*\(\s*!\s*(is\w*Claimed\w*|"
    r"withdrawClaimed\w*|claimed\w*)\s*\[")
_MARKER_CLEAR_RE = re.compile(
    r"\b(is\w*Claimed\w*|withdrawClaimed\w*|claimed\w*)\s*"
    r"\[[^\]]+\]\s*\[[^\]]+\]\s*=\s*false|"
    r"delete\s+(is\w*Claimed\w*|withdrawClaimed\w*|"
    r"claimed\w*)\s*\[")


def _analyze_withdraw_claimed_bucket(src, spec, compiler,
                                     contract_name):
    scope, fns = _scope_fns(src, contract_name)
    scoped = scope.scoped_text
    # The claim side: a claim* function that reverts when a
    # claimed marker is set for the claimer.
    claimed_markers = set()
    for fn in fns:
        if not re.match(r"^claim\w*$", fn["name"], re.I):
            continue
        body = _fn_body(fn["text"])
        for m in _CLAIMED_CHECK_RE.finditer(body):
            claimed_markers.add(m.group(1) or m.group(2))
    if not claimed_markers:
        return []
    # The marker must never be cleared anywhere in the
    # contract: a clearing path is the recovery this bug
    # lacks.
    for marker in claimed_markers:
        if re.search(r"\b" + re.escape(marker) +
                     r"\s*\[[^\]]+\]\s*\[[^\]]+\]\s*=\s*false",
                     scoped) or \
                re.search(r"delete\s+\b" + re.escape(marker) +
                          r"\b", scoped):
            return []
    out: List[Dict[str, Any]] = []
    for fn in fns:
        if not re.match(
                r"^(?:withdraw|redeem|_requestWithdraw|"
                r"requestWithdraw\w*)$", fn["name"], re.I):
            continue
        if _skip_fn(fn, scope):
            continue
        body = _fn_body(fn["text"])
        # The path credits a per-period bucket mapping and
        # burns shares.
        credit = _BUCKET_CREDIT_RE.search(body)
        if credit is None:
            continue
        bucket, _period, receiver, _amount = (
            credit.group(1), credit.group(2), credit.group(3),
            credit.group(4))
        # The bucket must be a contract-level mapping. The
        # shared state_variables() cannot parse nested
        # mappings (mapping(uint256 => mapping(...))), so
        # check the declaration directly - a mapping can
        # only be declared at contract level, never as a
        # local.
        if not re.search(
                r"mapping\s*\([^;]{0,160}\)\s*(?:public|private|"
                r"internal)?\s*" + re.escape(bucket) + r"\b",
                scoped):
            continue
        if not re.search(r"withdraw|bucket|share", bucket, re.I):
            continue
        burn = _SHARE_BURN_RE.search(body)
        if burn is None:
            continue
        # The withdraw path must never read any claimed
        # marker: the one-SLOAD check that would stop the
        # burn into a dead bucket.
        if any(re.search(r"\b" + re.escape(m) + r"\b", body)
               for m in claimed_markers):
            continue
        params = _fn_params(fn)
        receiver = receiver.strip()
        # The receiver is caller-chosen when it is a
        # function parameter (the dust-plant leg); a fixed
        # receiver is the trigger-only variant.
        if receiver in params:
            recv_note = (f"the receiver '{receiver}' is a "
                         f"caller-supplied parameter, so a "
                         f"stranger can plant one base unit on "
                         f"any account and make it a valid "
                         f"rescue target")
            recipient = "HOLDER-SELF"
            rdetail = ("the withdraw burns the caller's own "
                       "shares into a bucket whose payout can "
                       "never be collected - the value is "
                       "destroyed, not received; " + recv_note)
        elif receiver == "msg.sender":
            recipient = "HOLDER-SELF"
            rdetail = ("the withdraw burns the caller's own "
                       "shares into the caller's own bucket, "
                       "which is already marked claimed - the "
                       "value is destroyed, not received")
        else:
            recipient = "FIXED"
            rdetail = (f"the withdraw credits the fixed "
                       f"receiver '{receiver}' and burns the "
                       f"caller's shares into a bucket whose "
                       f"payout can never be collected")
        detail = spec.detail + (
            f" Observed: '{fn['name']}' credits "
            f"'{bucket}[period][{receiver}]' and burns the "
            f"caller's shares without ever reading the claimed "
            f"marker ({', '.join(sorted(claimed_markers))}) "
            f"that the claim function enforces, and the marker "
            f"is never cleared anywhere - so shares burned "
            f"into an already-claimed bucket are destroyed "
            f"with no recovery. {recv_note if receiver in params else ''} "
            f"Gate analysis: the missing marker read is in "
            f"the withdraw logic itself, not in any access "
            f"gate; this is FUND-FREEZING, not a drain.")
        item = _hit(spec, fn["name"], cc._snip(fn["text"]),
                    detail,
                    "withdraw credits a claimed bucket and "
                    "burns shares; the claimed marker is never "
                    "read on the withdraw path and never "
                    "cleared")
        out.append(_classify(item, recipient, rdetail))
    return out


ANALYZERS = {
    "reflection_burn_unit_mismatch":
        _analyze_reflection_burn,
    "bridge_group_key_rotation_no_proof_of_possession":
        _analyze_group_key_rotation,
    "oracle_fulfill_pays_caller_not_requester":
        _analyze_fulfill_pays_caller,
    "oracle_fulfill_replayable_no_state_clear":
        _analyze_fulfill_replayable,
    "withdraw_credits_claimed_bucket_burns_shares":
        _analyze_withdraw_claimed_bucket,
}


def analyze_deep35_source(src: str, spec: DetectorSpec,
                          compiler: str = "",
                          contract_name: str = ""
                          ) -> List[Dict[str, Any]]:
    """Run ONE batch-35 detector over verified source. Returns
    finding dicts {kind(=spec.id), severity, function, code,
    detail, gate_analysis, recipient, report_class}."""
    fn = ANALYZERS.get(spec.id)
    if fn is None:
        return []
    return fn(src, spec, compiler, contract_name)


# ---------------------------------------------------------------------------
# Plugin scaffolding (mirrors the batch-12 / deep16 collection /
# fetch / proxy resolution; analysis is analyze_deep35_source
# per spec)
# ---------------------------------------------------------------------------

class DeepAudit35Plugin(Plugin):
    id = ""
    label = "Deep Audit Detector (Batch 35)"
    accepts = ["crypto_wallet", "domain", "url"]
    passive = True
    cost = Cost.FREEMIUM
    group = "web3"
    requires_keys = []
    description = ""
    phase = 2
    timeout_s = 120
    _spec: Optional[DetectorSpec] = None

    async def run(self, target: Target, ctx: Ctx) -> PluginResult:
        spec = self._spec
        t0 = time.monotonic()
        key = ctx.keys.get("etherscan") or \
            os.environ.get("ETHERSCAN_API_KEY") or None
        work = self._collect(target, ctx)
        if not work or spec is None:
            res = self._skipped(
                "no contract address to analyze: scan a contract "
                "address (optionally chain-prefixed, e.g. bsc:0x...) "
                "or a web target whose pages reference one")
            res.duration_ms = int((time.monotonic() - t0) * 1000)
            return res
        findings: List[Finding] = []
        analyzed = 0
        no_source = 0
        pairs_done = 0
        for chain_hint, addr in work:
            if pairs_done >= MAX_CHAIN_PAIRS:
                break
            try:
                pairs, got = await self._scan_address(
                    ctx, key, chain_hint, addr, findings)
            except Exception:
                pairs, got = 0, False
            pairs_done += pairs
            if pairs:
                analyzed += 1
                if not got:
                    no_source += 1
        dur = int((time.monotonic() - t0) * 1000)
        hits = sum(1 for f in findings if f.key == spec.id)
        res = self._ok(
            findings,
            f"{spec.id}: analyzed {analyzed} contract address(es) "
            f"({no_source} without verified source - skipped, no "
            f"guess made), {hits} finding(s)")
        res.duration_ms = dur
        return res

    def _collect(self, target: Target,
                 ctx: Ctx) -> List[Tuple[Optional[str], str]]:
        out: List[Tuple[Optional[str], str]] = []
        seen = set()

        def add(chain_hint: Optional[str], addr: str) -> None:
            addr = (addr or "").strip()
            if not cc.ADDRESS_RE.match(addr):
                return
            if addr.lower() == cc.ZERO_ADDRESS:
                return
            k = addr.lower()
            if k in seen:
                return
            seen.add(k)
            out.append((chain_hint, addr))

        for raw in (target.normalized, target.raw):
            chain_hint, addr = cc.parse_target_address(raw or "")
            if addr:
                add(chain_hint, addr)
                break
        for kind in ("contract_addresses", "crypto_addresses"):
            for item in ctx.consume(kind):
                a = item if isinstance(item, str) else \
                    str(item.get("address", ""))
                add(None, a)
        for item in ctx.consume("chain_contracts"):
            if isinstance(item, dict):
                hint = item.get("chain")
                add(hint if isinstance(hint, str) and
                    hint in cc.CHAINS else None,
                    str(item.get("address", "")))
        return out[:MAX_ADDRESSES]

    async def _scan_address(self, ctx: Ctx, key: Optional[str],
                            chain_hint: Optional[str], addr: str,
                            findings: List[Finding]
                            ) -> Tuple[int, bool]:
        if chain_hint:
            chain_ids = [chain_hint]
        else:
            chain_ids = list(cc.DEFAULT_CHAIN_ORDER)
        pairs = 0
        got_source = False
        for cid in chain_ids:
            if pairs >= MAX_CHAIN_PAIRS:
                break
            chain = cc.CHAINS[cid]
            code = await cc.rpc_get_code(ctx, chain, addr)
            if code is None or code == "0x" or len(code) < 4:
                continue
            pairs += 1
            if await self._scan_on_chain(ctx, key, chain, addr,
                                         code, findings):
                got_source = True
            if chain_hint:
                break
        return pairs, got_source

    async def _scan_on_chain(self, ctx: Ctx, key: Optional[str],
                             chain: cc.ChainConfig, addr: str,
                             code_hex: str,
                             findings: List[Finding]) -> bool:
        src = await cc.fetch_verified_source(ctx, chain, addr, key)
        res = {"implementation": "", "via": "", "beacon": ""}
        try:
            res = await cc.resolve_implementation(
                ctx, chain, addr, code_hex,
                {"implementation": (src or {}).get(
                    "implementation", "")})
        except Exception:
            pass
        impl = res.get("implementation") or ""
        role = "proxy_shell" if impl else "standalone"
        got = self._analyze_contract(chain, addr, src, findings,
                                     role=role, impl_addr=impl)
        if not impl:
            return got
        impl_code = None
        impl_src = None
        try:
            impl_code = await cc.rpc_get_code(ctx, chain, impl)
            impl_src = await cc.fetch_verified_source(
                ctx, chain, impl, key)
        except Exception:
            impl_code, impl_src = None, None
        if not impl_code or impl_code == "0x" or len(impl_code) < 4:
            return got
        return self._analyze_contract(
            chain, impl, impl_src, findings,
            role="implementation", proxy_addr=addr) or got

    def _analyze_contract(self, chain: cc.ChainConfig, addr: str,
                          src: Optional[Dict[str, Any]],
                          findings: List[Finding], role: str,
                          proxy_addr: str = "",
                          impl_addr: str = "") -> bool:
        spec = self._spec
        if spec is None or not src:
            return False
        url = cc.explorer_url(chain, addr)
        base_ev = {"address": addr, "chain": chain.id,
                   "chain_id": chain.chain_id,
                   "contract_role": role}
        if role == "implementation":
            base_ev["proxy_address"] = proxy_addr
            base_ev["implementation_address"] = addr
            tag = f" [implementation behind proxy {proxy_addr}]"
        elif role == "proxy_shell":
            base_ev["proxy_address"] = addr
            base_ev["implementation_address"] = impl_addr
            tag = f" [proxy shell; implementation {impl_addr}]"
        else:
            tag = ""
        for item in analyze_deep35_source(
                src["source"], spec, src.get("compiler", ""),
                contract_name=src.get("contract_name", "")):
            ev = dict(base_ev)
            ev.update({
                "severity": item["severity"],
                "check": spec.id,
                "kind": spec.id,
                "detector_outcome": spec.outcome,
                "function": item["function"],
                "code": item["code"],
                "detail": item["detail"],
                "bytecode_only": False,
                "source_origin": src.get("origin", ""),
                "contract_name": src.get("contract_name", ""),
                "remediation": spec.fix,
            })
            if item.get("report_class"):
                ev["report_class"] = item["report_class"]
                ev["recipient"] = item.get("recipient", "")
            if item.get("gate_analysis"):
                ev["gate_analysis"] = item["gate_analysis"]
            fn_txt = f"function '{item['function']}' " \
                if item["function"] else ""
            findings.append(self._f(
                "web3", spec.id,
                f"{item['severity'].upper()}: {spec.label}: "
                f"{fn_txt}in contract {addr} on {chain.name}{tag}"
                f"\n\n{item['detail']}\n\nCode:\n{item['code']}",
                source="deep audit detector batch 35 "
                       "(verified source)",
                source_url=url,
                confidence=80 if item["severity"] == "high"
                else 65 if item["severity"] == "medium" else 55,
                passive=True, evidence=ev))
        return True


def _build_plugin_class(spec: DetectorSpec) -> type:
    return type(spec.class_name, (DeepAudit35Plugin,), {
        "id": spec.id,
        "label": spec.label,
        "_spec": spec,
        "description": (
            f"Deep-audit detector (batch 35) for "
            f"{spec.label.lower()}: {spec.detail} Static "
            f"verified-source analysis, fast lane, detection "
            f"only."),
        "__module__": __name__,
    })


for _spec in SPECS:
    globals()[_spec.class_name] = _build_plugin_class(_spec)
