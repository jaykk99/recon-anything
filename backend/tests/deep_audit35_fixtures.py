"""Fixtures for the deep-audit batch-35 detectors.

Per plugin id: VULN[id] MUST fire with its own finding kind,
code evidence, and report_class "candidate" - except
withdraw_credits_claimed_bucket_burns_shares, whose VULN is
FUND-FREEZING by construction (the caller burns its own shares
into a bucket that can never pay out), so it fires
"trigger_only" at low severity with recipient HOLDER-SELF and
is asserted in its own test. CLEAN[id] (the protected shape of
the same class) MUST stay silent under ALL five detectors.
VARIANT[id] carries the same vulnerable shape but the value
lands at a FIXED destination, so it MUST fire with report_class
"trigger_only" at low severity - never a candidate.

Cross-talk by construction:
- The reflection-burn fixture burns a position but names no
  mint / claim / buy function, no pair / sync(), no `.burn(`
  call and no burnFrom, so the sell-hook, pancake-LP-burn and
  burnFrom detectors stay silent on it.
- The group-key fixture uses OZ ECDSA.recover (the
  whole-contract skip for the malleability detector), consumes
  a usedGroupKeys[newKey] marker (the replay detector stays
  silent), and its digest includes block.chainid (the
  cross-chain replay detector stays silent); the rotation fn
  is not named permit.
- The H-1 (fulfill pays caller) VULN deletes the request after
  paying, so the H-2 (replayable) detector stays silent on it.
- The H-2 VULN pays the recorded requester (via the req
  struct alias), so the H-1 detector stays silent on it.
- The claimed-bucket fixture has NO rescue function, its claim
  sets the claimed flag BEFORE any payout, and its deposit has
  no zero-share guards, so the rescue-marks-future-bucket,
  claim-callback and redeem-burns-shares-for-zero detectors
  stay silent on it.
DOCUMENTED CO-FIRE: the H-2 VARIANT pays a fixed treasury
instead of the recorded requester, which is exactly the H-1
shape at a FIXED destination - so the H-1 detector also fires
trigger-only on the H-2 VARIANT fixture. Pinned explicitly in
the test, not pretended silent.
"""

# ---------------------------------------------------------------------------
# 1. reflection_burn_unit_mismatch
# ---------------------------------------------------------------------------

_REFLECTION_VULN = """
contract ReflectionBurnVuln {
    mapping(address => uint256) private _rOwned;
    uint256 private _rTotal = 1000000 * 10**18;
    uint256 private _tTotal = 1000000 * 10**18;

    function _getRate() internal view returns (uint256) {
        return _rTotal / _tTotal;
    }

    function balanceOf(address account) public view returns (uint256) {
        return _rOwned[account] / _getRate();
    }

    function transfer(address to, uint256 amount) public returns (bool) {
        uint256 rAmount = amount * _getRate();
        _rOwned[msg.sender] -= rAmount;
        _rOwned[to] += rAmount;
        return true;
    }

    function burn(uint256 amount) public {
        _rOwned[msg.sender] -= amount;
        _tTotal -= amount;
    }
}
"""

_REFLECTION_VARIANT = """
contract ReflectionBurnVariant {
    mapping(address => uint256) private _rOwned;
    uint256 private _rTotal = 1000000 * 10**18;
    uint256 private _tTotal = 1000000 * 10**18;
    address public treasury;
    address public owner;

    modifier onlyOwner {
        require(msg.sender == owner, "not owner");
        _;
    }

    function _getRate() internal view returns (uint256) {
        return _rTotal / _tTotal;
    }

    function burnFromTreasury(uint256 amount) public onlyOwner {
        require(msg.sender == owner, "not owner");
        _rOwned[treasury] -= amount;
        _tTotal -= amount;
    }
}
"""

_REFLECTION_CLEAN = """
contract ReflectionBurnClean {
    mapping(address => uint256) private _rOwned;
    uint256 private _rTotal = 1000000 * 10**18;
    uint256 private _tTotal = 1000000 * 10**18;

    function _getRate() internal view returns (uint256) {
        return _rTotal / _tTotal;
    }

    function burn(uint256 amount) public {
        uint256 rAmount = amount * _getRate();
        _rOwned[msg.sender] -= rAmount;
        _tTotal -= amount;
        _rTotal -= rAmount;
    }
}
"""

_REFLECTION_EXTRA_CLEAN = {
    "burn_adjusts_rtotal_no_rate": """
contract ReflectionBurnExtraClean1 {
    mapping(address => uint256) private _rOwned;
    uint256 private _rTotal = 1000000 * 10**18;
    uint256 private _tTotal = 1000000 * 10**18;

    function burn(uint256 amount) public {
        _rOwned[msg.sender] -= amount;
        _tTotal -= amount;
        _rTotal -= amount;
    }
}
""",
    "burn_no_ttotal_debit": """
contract ReflectionBurnExtraClean2 {
    mapping(address => uint256) private _rOwned;
    uint256 private _rTotal = 1000000 * 10**18;
    uint256 private _tTotal = 1000000 * 10**18;

    function burn(uint256 amount) public {
        _rOwned[msg.sender] -= amount;
    }
}
""",
    "burn_plain_erc20": """
contract PlainBurnClean {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function burn(uint256 amount) public {
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
}
""",
}

# ---------------------------------------------------------------------------
# 2. bridge_group_key_rotation_no_proof_of_possession
# ---------------------------------------------------------------------------

_GROUP_KEY_VULN = """
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract BridgeKeyRotationVuln {
    using ECDSA for bytes32;
    address public groupKey;
    uint256 public currentEpoch;
    mapping(address => bool) public usedGroupKeys;

    constructor(address _groupKey) {
        groupKey = _groupKey;
    }

    function submitGroupKey(address newKey, uint256 epoch, bytes calldata signature) external {
        require(epoch == currentEpoch + 1, "bad epoch");
        bytes32 digest = keccak256(abi.encode(block.chainid, newKey, epoch));
        address signer = ECDSA.recover(digest, signature);
        require(signer == groupKey, "not signed by current key");
        require(!usedGroupKeys[newKey], "key used");
        usedGroupKeys[newKey] = true;
        groupKey = newKey;
        currentEpoch = epoch;
    }
}
"""

_GROUP_KEY_VARIANT = """
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract BridgeKeyRotationVariant {
    using ECDSA for bytes32;
    address public groupKey;
    uint256 public currentEpoch;
    mapping(address => bool) public usedGroupKeys;
    address public owner;

    modifier onlyOwner {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(address _groupKey) {
        groupKey = _groupKey;
        owner = msg.sender;
    }

    function submitGroupKey(address newKey, uint256 epoch, bytes calldata signature) external onlyOwner {
        require(msg.sender == owner, "not owner");
        require(epoch == currentEpoch + 1, "bad epoch");
        bytes32 digest = keccak256(abi.encode(block.chainid, newKey, epoch));
        address signer = ECDSA.recover(digest, signature);
        require(signer == groupKey, "not signed by current key");
        require(!usedGroupKeys[newKey], "key used");
        usedGroupKeys[newKey] = true;
        groupKey = newKey;
        currentEpoch = epoch;
    }
}
"""

_GROUP_KEY_CLEAN = """
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract BridgeKeyRotationClean {
    using ECDSA for bytes32;
    address public groupKey;
    uint256 public currentEpoch;
    mapping(address => bool) public usedGroupKeys;

    constructor(address _groupKey) {
        groupKey = _groupKey;
    }

    function submitGroupKey(address newKey, uint256 epoch, bytes calldata signature, bytes calldata popSignature) external {
        require(epoch == currentEpoch + 1, "bad epoch");
        bytes32 digest = keccak256(abi.encode(block.chainid, newKey, epoch));
        address signer = ECDSA.recover(digest, signature);
        require(signer == groupKey, "not signed by current key");
        bytes32 popDigest = keccak256(abi.encode(block.chainid, newKey, epoch, "POP"));
        address popSigner = ECDSA.recover(popDigest, popSignature);
        require(popSigner == newKey, "no proof of possession");
        require(!usedGroupKeys[newKey], "key used");
        usedGroupKeys[newKey] = true;
        groupKey = newKey;
        currentEpoch = epoch;
    }
}
"""

_GROUP_KEY_EXTRA_CLEAN = {
    "rotate_no_signature": """
contract BridgeKeyRotationExtraClean1 {
    address public groupKey;
    uint256 public currentEpoch;

    function submitGroupKey(address newKey, uint256 epoch) external {
        require(epoch == currentEpoch + 1, "bad epoch");
        groupKey = newKey;
        currentEpoch = epoch;
    }
}
""",
    "rotate_newkey_from_storage": """
contract BridgeKeyRotationExtraClean2 {
    address public groupKey;
    address public nextGroupKey;
    uint256 public currentEpoch;

    function setNextGroupKey(address candidate) external {
        nextGroupKey = candidate;
    }

    function submitGroupKey(uint256 epoch) external {
        require(epoch == currentEpoch + 1, "bad epoch");
        groupKey = nextGroupKey;
        currentEpoch = epoch;
    }
}
""",
}

# ---------------------------------------------------------------------------
# 3. oracle_fulfill_pays_caller_not_requester
# 4. oracle_fulfill_replayable_no_state_clear
# ---------------------------------------------------------------------------

_FULFILL_PAYS_CALLER_VULN = """
contract WeatherWitnessVuln {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        address requester = requests[requestId].requester;
        _mint(msg.sender, nextTokenId);
        nextTokenId++;
        delete requests[requestId];
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
"""

_FULFILL_PAYS_CALLER_VARIANT = """
contract WeatherWitnessVariant {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;
    address public treasury;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        address requester = requests[requestId].requester;
        _mint(treasury, nextTokenId);
        nextTokenId++;
        delete requests[requestId];
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
"""

_FULFILL_REPLAY_VULN = """
contract WeatherWitnessReplayVuln {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        MintRequest storage req = requests[requestId];
        _mint(req.requester, nextTokenId);
        nextTokenId++;
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
"""

_FULFILL_REPLAY_VARIANT = """
contract WeatherWitnessReplayVariant {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;
    address public treasury;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        MintRequest storage req = requests[requestId];
        _mint(treasury, nextTokenId);
        nextTokenId++;
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
"""

_FULFILL_CLEAN = """
contract WeatherWitnessClean {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        address requester = requests[requestId].requester;
        _mint(requester, nextTokenId);
        nextTokenId++;
        delete requests[requestId];
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
"""

_FULFILL_EXTRA_CLEAN = {
    "fulfill_flag_set": """
contract WeatherWitnessExtraClean1 {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        address requester = requests[requestId].requester;
        _mint(requester, nextTokenId);
        nextTokenId++;
        requests[requestId].fulfilled = true;
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
""",
    "fulfill_guard_only": """
contract WeatherWitnessExtraClean2 {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => bool) public fulfilled;
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        require(!fulfilled[requestId], "already fulfilled");
        address requester = requests[requestId].requester;
        _mint(requester, nextTokenId);
        nextTokenId++;
        fulfilled[requestId] = true;
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
""",
    "fulfill_requires_caller_is_requester": """
contract WeatherWitnessExtraClean3 {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        require(msg.sender == requests[requestId].requester, "not requester");
        _mint(msg.sender, nextTokenId);
        nextTokenId++;
        delete requests[requestId];
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
""",
    "fulfill_no_payout": """
contract WeatherWitnessExtraClean4 {
    struct MintRequest {
        address requester;
        uint256 pincode;
        bool fulfilled;
    }

    mapping(uint256 => MintRequest) public requests;
    mapping(uint256 => uint256) public weatherByRequest;
    uint256 public nextTokenId;

    function requestMint(uint256 requestId, uint256 pincode) external payable {
        requests[requestId] = MintRequest(msg.sender, pincode, false);
    }

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        weatherByRequest[requestId] = weather;
    }
}
""",
    "fulfill_no_request_read": """
contract WeatherWitnessExtraClean5 {
    mapping(uint256 => address) public owners;
    uint256 public nextTokenId;

    function fulfillMintRequest(uint256 requestId, uint256 weather) external {
        _mint(msg.sender, nextTokenId);
        nextTokenId++;
    }

    function _mint(address to, uint256 tokenId) internal {
        owners[tokenId] = to;
    }
}
""",
}

# ---------------------------------------------------------------------------
# 5. withdraw_credits_claimed_bucket_burns_shares
# ---------------------------------------------------------------------------

_CLAIMED_BUCKET_VULN = """
contract FirelightWithdrawVuln {
    mapping(uint256 => mapping(address => uint256)) public withdrawSharesOf;
    mapping(uint256 => mapping(address => bool)) public isWithdrawClaimed;
    mapping(address => uint256) public shares;
    uint256 public currentPeriod;

    function deposit(uint256 amount) external {
        shares[msg.sender] += amount;
    }

    function requestWithdraw(uint256 period, address receiver, uint256 shareAmount) external {
        _requestWithdraw(period, receiver, shareAmount);
    }

    function _requestWithdraw(uint256 period, address receiver, uint256 shareAmount) internal {
        withdrawSharesOf[period][receiver] += shareAmount;
        _burn(msg.sender, shareAmount);
    }

    function claim(uint256 period) external {
        if (isWithdrawClaimed[period][msg.sender]) revert("claimed");
        uint256 amount = withdrawSharesOf[period][msg.sender];
        isWithdrawClaimed[period][msg.sender] = true;
    }

    function _burn(address from, uint256 amount) internal {
        shares[from] -= amount;
    }
}
"""

_CLAIMED_BUCKET_VARIANT = """
contract FirelightWithdrawVariant {
    mapping(uint256 => mapping(address => uint256)) public withdrawSharesOf;
    mapping(uint256 => mapping(address => bool)) public isWithdrawClaimed;
    mapping(address => uint256) public shares;
    uint256 public currentPeriod;
    address public treasury;

    function deposit(uint256 amount) external {
        shares[msg.sender] += amount;
    }

    function requestWithdraw(uint256 period, uint256 shareAmount) external {
        _requestWithdraw(period, shareAmount);
    }

    function _requestWithdraw(uint256 period, uint256 shareAmount) internal {
        withdrawSharesOf[period][treasury] += shareAmount;
        _burn(msg.sender, shareAmount);
    }

    function claim(uint256 period) external {
        if (isWithdrawClaimed[period][msg.sender]) revert("claimed");
        uint256 amount = withdrawSharesOf[period][msg.sender];
        isWithdrawClaimed[period][msg.sender] = true;
    }

    function _burn(address from, uint256 amount) internal {
        shares[from] -= amount;
    }
}
"""

_CLAIMED_BUCKET_CLEAN = """
contract FirelightWithdrawClean {
    mapping(uint256 => mapping(address => uint256)) public withdrawSharesOf;
    mapping(uint256 => mapping(address => bool)) public isWithdrawClaimed;
    mapping(address => uint256) public shares;
    uint256 public currentPeriod;

    function deposit(uint256 amount) external {
        shares[msg.sender] += amount;
    }

    function requestWithdraw(uint256 period, address receiver, uint256 shareAmount) external {
        _requestWithdraw(period, receiver, shareAmount);
    }

    function _requestWithdraw(uint256 period, address receiver, uint256 shareAmount) internal {
        if (isWithdrawClaimed[period][receiver]) revert("claimed");
        withdrawSharesOf[period][receiver] += shareAmount;
        _burn(msg.sender, shareAmount);
    }

    function claim(uint256 period) external {
        if (isWithdrawClaimed[period][msg.sender]) revert("claimed");
        uint256 amount = withdrawSharesOf[period][msg.sender];
        isWithdrawClaimed[period][msg.sender] = true;
    }

    function _burn(address from, uint256 amount) internal {
        shares[from] -= amount;
    }
}
"""

_CLAIMED_BUCKET_EXTRA_CLEAN = {
    "withdraw_no_burn": """
contract FirelightWithdrawExtraClean1 {
    mapping(uint256 => mapping(address => uint256)) public withdrawSharesOf;
    mapping(uint256 => mapping(address => bool)) public isWithdrawClaimed;
    mapping(address => uint256) public shares;
    uint256 public currentPeriod;

    function deposit(uint256 amount) external {
        shares[msg.sender] += amount;
    }

    function _requestWithdraw(uint256 period, address receiver, uint256 shareAmount) internal {
        withdrawSharesOf[period][receiver] += shareAmount;
    }

    function claim(uint256 period) external {
        if (isWithdrawClaimed[period][msg.sender]) revert("claimed");
        uint256 amount = withdrawSharesOf[period][msg.sender];
        isWithdrawClaimed[period][msg.sender] = true;
    }
}
""",
    "withdraw_no_bucket_credit": """
contract FirelightWithdrawExtraClean2 {
    mapping(uint256 => mapping(address => uint256)) public withdrawSharesOf;
    mapping(uint256 => mapping(address => bool)) public isWithdrawClaimed;
    mapping(address => uint256) public shares;
    uint256 public currentPeriod;

    function deposit(uint256 amount) external {
        shares[msg.sender] += amount;
    }

    function _requestWithdraw(uint256 period, address receiver, uint256 shareAmount) internal {
        _burn(msg.sender, shareAmount);
    }

    function claim(uint256 period) external {
        if (isWithdrawClaimed[period][msg.sender]) revert("claimed");
        uint256 amount = withdrawSharesOf[period][msg.sender];
        isWithdrawClaimed[period][msg.sender] = true;
    }

    function _burn(address from, uint256 amount) internal {
        shares[from] -= amount;
    }
}
""",
    "withdraw_claim_clears_marker": """
contract FirelightWithdrawExtraClean3 {
    mapping(uint256 => mapping(address => uint256)) public withdrawSharesOf;
    mapping(uint256 => mapping(address => bool)) public isWithdrawClaimed;
    mapping(address => uint256) public shares;
    uint256 public currentPeriod;

    function deposit(uint256 amount) external {
        shares[msg.sender] += amount;
    }

    function _requestWithdraw(uint256 period, address receiver, uint256 shareAmount) internal {
        withdrawSharesOf[period][receiver] += shareAmount;
        _burn(msg.sender, shareAmount);
    }

    function claim(uint256 period) external {
        if (isWithdrawClaimed[period][msg.sender]) revert("claimed");
        uint256 amount = withdrawSharesOf[period][msg.sender];
        isWithdrawClaimed[period][msg.sender] = true;
    }

    function unclaim(uint256 period) external {
        isWithdrawClaimed[period][msg.sender] = false;
    }

    function _burn(address from, uint256 amount) internal {
        shares[from] -= amount;
    }
}
""",
}

VULN = {
    "reflection_burn_unit_mismatch": _REFLECTION_VULN,
    "bridge_group_key_rotation_no_proof_of_possession": _GROUP_KEY_VULN,
    "oracle_fulfill_pays_caller_not_requester": _FULFILL_PAYS_CALLER_VULN,
    "oracle_fulfill_replayable_no_state_clear": _FULFILL_REPLAY_VULN,
    "withdraw_credits_claimed_bucket_burns_shares": _CLAIMED_BUCKET_VULN,
}

CLEAN = {
    "reflection_burn_unit_mismatch": _REFLECTION_CLEAN,
    "bridge_group_key_rotation_no_proof_of_possession": _GROUP_KEY_CLEAN,
    "oracle_fulfill_pays_caller_not_requester": _FULFILL_CLEAN,
    "oracle_fulfill_replayable_no_state_clear": _FULFILL_CLEAN,
    "withdraw_credits_claimed_bucket_burns_shares": _CLAIMED_BUCKET_CLEAN,
}

VARIANT = {
    "reflection_burn_unit_mismatch": _REFLECTION_VARIANT,
    "bridge_group_key_rotation_no_proof_of_possession": _GROUP_KEY_VARIANT,
    "oracle_fulfill_pays_caller_not_requester": _FULFILL_PAYS_CALLER_VARIANT,
    "oracle_fulfill_replayable_no_state_clear": _FULFILL_REPLAY_VARIANT,
    "withdraw_credits_claimed_bucket_burns_shares": _CLAIMED_BUCKET_VARIANT,
}

EXTRA_CLEAN = {}
EXTRA_CLEAN.update(_REFLECTION_EXTRA_CLEAN)
EXTRA_CLEAN.update(_GROUP_KEY_EXTRA_CLEAN)
EXTRA_CLEAN.update(_FULFILL_EXTRA_CLEAN)
EXTRA_CLEAN.update(_CLAIMED_BUCKET_EXTRA_CLEAN)
