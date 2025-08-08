// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// ------------------------------------------------------------
/// DarkPoolVault — phased, privacy‑preserving OTC settlement scaffold (v0.3)
/// ------------------------------------------------------------
/// Phases per round (batch):
///  1) Registration — solvers register keys with a bond; snapshot taken at phase end.
///  2) Deposit      — users escrow ERC‑20 and submit encrypted orders with a ZK proof
///                    that all registered solvers can decrypt a well‑formed order
///                    bound to a public commitment; snapshot of orders at phase end.
///  3) Settlement   — first solver to submit a completeness + optimality proof over
///                    all active orders executes payouts and may receive a reward.
///
/// Encrypted order blobs are passed via calldata; only their keccak256 is stored.
/// Proof verification is abstracted behind `IVerifier`.
/// ------------------------------------------------------------

interface IERC20 {
    function transfer(address recipient, uint256 amount) external returns (bool);
    function transferFrom(address sender, address recipient, uint256 amount) external returns (bool);
}

library SafeTransfer {
    function safeTransfer(IERC20 token, address to, uint256 amount) internal {
        (bool ok, bytes memory data) = address(token).call(abi.encodeWithSelector(token.transfer.selector, to, amount));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "TRANSFER_FAIL");
    }
    function safeTransferFrom(IERC20 token, address from, address to, uint256 amount) internal {
        (bool ok, bytes memory data) = address(token).call(abi.encodeWithSelector(token.transferFrom.selector, from, to, amount));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "TRANSFER_FROM_FAIL");
    }
}

/// Minimal proof verifier interface (e.g., Groth16)
interface IVerifier { function verifyProof(bytes calldata, uint256[] calldata) external view returns (bool); }

// No admin/governance contract: verifiers are fixed at deployment

contract DarkPoolVault {
    using SafeTransfer for IERC20;

    /// ------------------------------------------------------------
    ///  Phases & scheduling (automatic, time-based)
    /// ------------------------------------------------------------

    enum Phase { Registration, Deposit, Settlement }

    // Hardcoded durations per phase (can be tuned in code)
    uint256 public constant REGISTRATION_SECONDS = 15 minutes;
    uint256 public constant DEPOSIT_SECONDS      = 45 minutes;
    uint256 public constant SETTLEMENT_SECONDS   = 30 minutes;
    uint256 public constant ROUND_SECONDS        = REGISTRATION_SECONDS + DEPOSIT_SECONDS + SETTLEMENT_SECONDS;

    // Round zero epoch (start time); used to compute round id and phase via modulo
    uint256 public immutable roundZeroStart;

    /// @dev Per-round state captured lazily when needed
    struct RoundState {
        bytes32 solverSnapshotHash; // frozen at first deposit in the round
        bytes32 ordersSnapshotHash; // frozen at first settlement in the round
        uint256 activeOrderCount;   // number of active orders at settlement start
        bool    solutionSubmitted;  // true once a valid settlement executes
        uint64  roundStartOrderId;  // first order id in the round (set at first deposit)
    }
    mapping(uint64=>RoundState) public rounds;

    // Solver registry (simple, bonded, capped)
    uint256 public constant SOLVER_BOND_WEI = 10 ether; // placeholder; tune off-chain
    uint256 public constant MAX_SOLVERS = 25;

    struct SolverInfo { bool registered; bytes32 pubkeyHash; }
    mapping(address=>SolverInfo) public solverInfo;
    address[] public solverList;

    // Legacy snapshot fields removed in favor of per-round state

    // Settlement control
    uint256 public solverRewardWei; // optional ETH reward for first solver

    /// ------------------------------------------------------------
    ///  Data structures
    /// ------------------------------------------------------------

    struct Order {
        // Depositor; can cancel during the Deposit phase
        address owner;
        // ERC-20 token deposited as input
        address inputToken;
        // Maximum input amount escrowed
        uint256 maxInputAmount;
        // Commitment to well-formed order fields (receiver revealed only at settlement)
        bytes32 commitment;
        // keccak256 of the encrypted ciphertext blob (supplied via calldata)
        bytes32 blobHash;
        // Batch identifier this order belongs to
        uint64  batchId;
        // Active flag; cleared upon cancel or settlement inclusion
        bool    active;
    }

    struct SettlementLine {
        // Order being settled
        uint64  orderId;
        // Receiver of both payout and any refund
        address receiver;
        // Token paid out to the receiver (token_out)
        address outputToken;
        // Amount of output token delivered (y_i)
        uint256 outputAmount;
        // Amount of input token refunded (Q_i – x_i)
        uint256 refundInputAmount;
    }

    /// ------------------------------------------------------------
    ///  Storage
    /// ------------------------------------------------------------

    // Fixed verifier contracts set at deployment (contain verifying keys in bytecode)
    IVerifier public immutable depositVerifier;
    IVerifier public immutable settlementVerifier;
    mapping(uint64=>bool) public batchSealed; // legacy, unused

    uint64 public nextOrderId = 1;
    mapping(uint64=>Order) public orders;

    /// ------------------------------------------------------------
    ///  Events
    /// ------------------------------------------------------------

    event BatchOpened(uint64 id);
    event BatchSealed(uint64 id); // legacy
    event OrderDeposited(
        uint64 indexed id,
        address indexed owner,
        address indexed inputToken,
        uint256 maxInputAmount,
        bytes32 commitment,
        bytes32 blobHash,
        uint64 batchId
    );
    event OrderCancelled(uint64 id);
    event OrderRefunded(uint64 id,address owner,uint64 roundId,address inputToken,uint256 amount);
    event BatchSettled(uint64 id,bytes32 transcript,uint256 nLines);
    event PhaseChanged(uint8 newPhase,uint64 batchId);
    event SolverRegistered(address indexed solver,bytes32 pubkeyHash,uint256 totalRegistered);
    event SolverSnapshot(bytes32 snapshotHash,uint256 n);
    event OrdersSnapshot(bytes32 snapshotHash,uint256 n);
    event SolverRewardFunded(uint256 amount,uint256 total);
    event OrderRefunded(uint64 indexed id, address indexed owner, uint64 indexed roundId, address token, uint256 amount);

    constructor(address _depositVerifier, address _settlementVerifier){
        depositVerifier = IVerifier(_depositVerifier);
        settlementVerifier = IVerifier(_settlementVerifier);
        roundZeroStart = block.timestamp;
        emit BatchOpened(1);
        emit PhaseChanged(uint8(currentPhase()), currentRoundId());
    }


    /// ------------------------------------------------------------
    ///  Solver registry (Phase 1)
    /// ------------------------------------------------------------

    function registerSolver(bytes32 pubkeyHash) external payable {
        require(currentPhase()==Phase.Registration, "PHASE");
        require(msg.value==SOLVER_BOND_WEI, "BOND: exact bond required");
        require(!solverInfo[msg.sender].registered, "DUP: already registered");
        require(solverList.length < MAX_SOLVERS, "CAP: max solvers reached");
        solverInfo[msg.sender] = SolverInfo({registered:true, pubkeyHash:pubkeyHash});
        solverList.push(msg.sender);
        emit SolverRegistered(msg.sender, pubkeyHash, solverList.length);
    }

    function fundSolverReward() external payable {
        require(msg.value>0, "ZERO: amount");
        solverRewardWei += msg.value;
        emit SolverRewardFunded(msg.value, solverRewardWei);
    }

    /// ------------------------------------------------------------
    ///  User entry / exit (Phase 2)
    /// ------------------------------------------------------------

    function deposit(
        address inputToken,
        uint256 maxInputAmount,
        bytes32 commitment,
        bytes calldata blob,
        bytes calldata depositProof
    ) external returns(uint64 id){
        require(currentPhase()==Phase.Deposit, "PHASE");
        require(maxInputAmount>0,"ZERO: maxInputAmount");
        bytes32 blobHash = keccak256(blob);
        // Build verifier inputs from on-chain commitments to avoid extra calldata
        uint64 roundId = currentRoundId();
        RoundState storage rs = rounds[roundId];
        // Lazily snapshot solver set at first deposit in the round
        if(rs.solverSnapshotHash == bytes32(0)){
            rs.solverSnapshotHash = _computeSolverSnapshotHash();
            rs.roundStartOrderId = nextOrderId;
            emit SolverSnapshot(rs.solverSnapshotHash, solverList.length);
        }
        // Parse AEAD tag and per-solver ECIES-style wraps from the blob header
        // Layout: [32B AEAD_TAG][MAX_SOLVERS * (32B R_x || 32B R_y || 32B encK)]
        uint256 headerBytes = 32 + (MAX_SOLVERS * 96);
        require(blob.length >= headerBytes, "BLOB: header too small");
        bytes32 aeadTag;
        assembly { aeadTag := calldataload(blob.offset) }
        // Build verifier inputs (all as 128-bit limbs):
        // [commit_lo, commit_hi, aead_lo, aead_hi,
        //  (R_x_lo, R_x_hi, R_y_lo, R_y_hi, enc_lo, enc_hi) x MAX_SOLVERS,
        //  pkh_lo/hi x MAX_SOLVERS]
        uint256 totalInputs = 4 + (6*MAX_SOLVERS) + (2*MAX_SOLVERS);
        uint256[] memory verifierInputs = new uint256[](totalInputs);
        (verifierInputs[0], verifierInputs[1]) = _splitTo128Limbs(commitment);
        (verifierInputs[2], verifierInputs[3]) = _splitTo128Limbs(aeadTag);
        uint256 idx = 4;
        // Per-solver wraps
        for(uint i=0;i<MAX_SOLVERS;++i){
            bytes32 rx; bytes32 ry; bytes32 encK;
            // Each entry occupies 96 bytes after the initial 32B tag
            let ioff := add(blob.offset, add(32, mul(96, i)))
            assembly { rx := calldataload(ioff) }
            assembly { ry := calldataload(add(ioff, 32)) }
            assembly { encK := calldataload(add(ioff, 64)) }
            (verifierInputs[idx], verifierInputs[idx+1]) = _splitTo128Limbs(rx); idx += 2;
            (verifierInputs[idx], verifierInputs[idx+1]) = _splitTo128Limbs(ry); idx += 2;
            (verifierInputs[idx], verifierInputs[idx+1]) = _splitTo128Limbs(encK); idx += 2;
        }
        // Solver pubkey hashes
        for(uint i=0;i<MAX_SOLVERS;++i){
            bytes32 pkh = (i<solverList.length) ? solverInfo[solverList[i]].pubkeyHash : bytes32(0);
            (verifierInputs[idx], verifierInputs[idx+1]) = _splitTo128Limbs(pkh);
            idx += 2;
        }
        require(IVerifier(config.verifier()).verifyProof(depositProof, verifierInputs), "DEPOSIT_PROOF: invalid");
        id = nextOrderId++;
        orders[id]=Order({owner:msg.sender,inputToken:inputToken,maxInputAmount:maxInputAmount,commitment:commitment,blobHash:blobHash,batchId:roundId,active:true});
        IERC20(inputToken).safeTransferFrom(msg.sender,address(this),maxInputAmount);
        emit OrderDeposited(id,msg.sender,inputToken,maxInputAmount,commitment,blobHash,roundId);
    }

    function cancel(uint64 id) external {
        Order storage o=orders[id];
        require(o.active,"INACTIVE");
        require(o.owner==msg.sender,"OWNER");
        require(currentPhase()==Phase.Deposit && o.batchId==currentRoundId(), "LOCKED");
        o.active=false;
        IERC20(o.inputToken).safeTransfer(o.owner,o.maxInputAmount);
        emit OrderCancelled(id);
    }

    // Admin phase controls removed — phases are time-based

    /// @notice After a round's settlement window passes without a solution, anyone can refund active orders
    /// @param roundId The target round id to process refunds for
    /// @param maxOrders Maximum number of orders to iterate in this call to avoid gas blowups
    function refundExpiredSettlement(uint64 roundId, uint64 maxOrders) external {
        require(currentPhase()!=Phase.Settlement || currentRoundId()!=roundId, "ROUND_ACTIVE");
        RoundState storage rs = rounds[roundId];
        require(!rs.solutionSubmitted, "SOLVED");
        uint64 start = rs.roundStartOrderId;
        uint64 end = nextOrderId;
        uint64 processed;
        for(uint64 id=start; id<end && processed<maxOrders; ++id){
            Order storage o=orders[id];
            if(o.active && o.batchId==roundId){
                o.active=false;
                IERC20(o.inputToken).safeTransfer(o.owner,o.maxInputAmount);
                emit OrderRefunded(id,o.owner,roundId,o.inputToken,o.maxInputAmount);
            }
            unchecked { ++processed; }
        }
    }

    /// @notice Allow an order owner to individually refund their order after the round's settlement window ended without a solution
    /// @param orderId The id of the order to refund
    function refundExpiredOrder(uint64 orderId) external {
        Order storage o = orders[orderId];
        require(o.active, "INACTIVE");
        require(o.owner == msg.sender, "OWNER");
        uint64 roundId = o.batchId;
        // Refund allowed only after the round fully elapsed and no solution was submitted
        require(currentRoundId() > roundId, "ROUND_NOT_EXPIRED");
        require(!rounds[roundId].solutionSubmitted, "SOLVED");
        o.active = false;
        IERC20(o.inputToken).safeTransfer(o.owner, o.maxInputAmount);
        emit OrderRefunded(orderId,o.owner,roundId,o.inputToken,o.maxInputAmount);
    }

    /// ------------------------------------------------------------
    ///  Settlement helpers
    /// ------------------------------------------------------------

    /**
     * Transcript hash over immutable on‑chain data + calldata. The zk circuit computes the same
     * value internally so the verifier can check equality against the field element public input.
     *
     * Warning: we rely on the **order** of SettlementLine entries being identical in the circuit
     * and here. The solver *must* feed them in the same order.
     */
    function computeTranscriptHash(uint64 roundId, SettlementLine[] calldata s) public view returns(bytes32 H){
        RoundState storage rs = rounds[roundId];
        bytes memory enc=abi.encodePacked(uint256(roundId), rs.solverSnapshotHash, rs.ordersSnapshotHash);
        for(uint i; i<s.length;++i){
            Order storage o=orders[s[i].orderId];
            enc=abi.encodePacked(
                enc,
                uint256(s[i].orderId),
                o.commitment,
                o.owner,
                o.inputToken,
                o.maxInputAmount,
                s[i].receiver,
                s[i].outputToken,
                s[i].outputAmount,
                s[i].refundInputAmount
            );
        }
        H=keccak256(enc);
    }

    /// ------------------------------------------------------------
    ///  Settlement entry point
    /// ------------------------------------------------------------

    function settleBatch(uint64 batchId,SettlementLine[] calldata s,bytes calldata proof) external {
        require(currentPhase()==Phase.Settlement, "PHASE");
        uint64 roundId = currentRoundId();
        require(batchId==roundId, "BATCH: mismatch");

        RoundState storage rs = rounds[roundId];
        // Lazily snapshot orders at first settlement in the round
        if(rs.ordersSnapshotHash==bytes32(0)){
            (bytes32 root, uint256 n) = _computeOrdersSnapshotHash(roundId);
            rs.ordersSnapshotHash = root;
            rs.activeOrderCount = n;
            emit OrdersSnapshot(root, n);
        }

        // Recompute transcript hash & construct verifier inputs internally (2 limbs of 128 bits)
        bytes32 H=computeTranscriptHash(roundId, s);
        (uint256 limbLo, uint256 limbHi) = _splitTo128Limbs(H);
        uint256[] memory publicInputs = new uint256[](2);
        publicInputs[0] = limbLo;
        publicInputs[1] = limbHi;

        // Verify proof before touching state (feasibility + completeness + optimality)
        require(settlementVerifier.verifyProof(proof,publicInputs),"PROOF: invalid");

        uint256 included;
        // Execute payouts / refunds; enforce one-time inclusion via active flag
        for(uint i; i<s.length;++i){
            SettlementLine calldata ln=s[i];
            Order storage o=orders[ln.orderId];
            require(o.active && o.batchId==batchId,"ORDER: inactive or wrong batch");
            require(ln.refundInputAmount<=o.maxInputAmount,"REFUND>DEP: refund exceeds deposit");
            o.active=false; // burn the order (prevents duplicates)
            unchecked { ++included; }

            if(ln.refundInputAmount>0) IERC20(o.inputToken).safeTransfer(ln.receiver,ln.refundInputAmount);
            if(ln.outputAmount>0) IERC20(ln.outputToken).safeTransfer(ln.receiver,ln.outputAmount);
        }
        require(included==rs.activeOrderCount, "INCOMPLETE: not all active orders included");
        rs.solutionSubmitted = true;
        emit BatchSettled(batchId,H,s.length);

        // Pay solver reward if provisioned
        if(solverRewardWei>0){
            uint256 amt=solverRewardWei; solverRewardWei=0;
            (bool ok,) = msg.sender.call{value:amt}(""); require(ok, "REWARD: transfer failed");
        }
    }

    /// ------------------------------------------------------------
    ///  Helpers
    /// ------------------------------------------------------------

    function _computeSolverSnapshotHash() internal view returns(bytes32 H){
        bytes memory enc;
        for(uint i; i<solverList.length; ++i){
            address a = solverList[i];
            SolverInfo memory s = solverInfo[a];
            if(s.registered){ enc = abi.encodePacked(enc, a, s.pubkeyHash); }
        }
        H = keccak256(enc);
    }

    function _computeOrdersSnapshotHash(uint64 roundId) internal view returns(bytes32 H, uint256 n){
        bytes memory enc;
        uint64 start = rounds[roundId].roundStartOrderId;
        for(uint64 id=start; id<nextOrderId; ++id){
            Order storage o=orders[id];
            if(o.active && o.batchId==roundId){
                enc = abi.encodePacked(enc, uint256(id), o.commitment, o.owner, o.inputToken, o.maxInputAmount, o.blobHash);
                unchecked { ++n; }
            }
        }
        H = keccak256(enc);
    }

    /// ------------------------------------------------------------
    ///  Time/phase helpers
    /// ------------------------------------------------------------

    function currentRoundId() public view returns(uint64){
        uint256 elapsed = block.timestamp - roundZeroStart;
        return uint64(elapsed / ROUND_SECONDS) + 1; // rounds are 1-indexed
    }

    function currentPhase() public view returns(Phase){
        uint256 offset = (block.timestamp - roundZeroStart) % ROUND_SECONDS;
        if(offset < REGISTRATION_SECONDS) return Phase.Registration;
        if(offset < REGISTRATION_SECONDS + DEPOSIT_SECONDS) return Phase.Deposit;
        return Phase.Settlement;
    }

    /// @dev Split a bytes32 into two 128-bit limbs as uint256 values (low, high)
    function _splitTo128Limbs(bytes32 x) internal pure returns(uint256 lo, uint256 hi){
        uint256 v = uint256(x);
        lo = uint128(v);
        hi = v >> 128;
    }
}
