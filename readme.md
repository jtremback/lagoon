# Dark‑Pool OTC Exchange — Project Overview

> **Status**: Architecture frozen, Solidity scaffold `DarkPoolVault.sol` v0.3 implemented (see sibling file).

This README condenses every design decision we covered so far and lays out the concrete implementation roadmap you can port into a local dev environment.

---

## 0  High‑level goals

| Requirement                    | How we satisfy it                                                                                                                         |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- |
| **Privacy of order details**   | Users encrypt their intents to attested TEEs; only a decryption‐capable enclave sees plaintext.                                           |
| **Safety of funds**            | A Groth16 zk‑SNARK proves that the settlement obeys all order constraints and per‑token conservation. Contract verifies before transfers. |
| **No privileged TEE operator** | Ephemeral‑Key Attestation (EKA): any enclave can post a fresh key + SGX / TDX / SEV quote. A modest solver bond deters spam.              |

---

## 1  On‑chain components

### 1.1  `DarkPoolVault.sol` (v0.3)

* **Deposits** (`deposit`) — escrow ERC‑20 + on‑chain Poseidon/Keccak commitment `C_i` and the encrypted blob supplied in calldata. The contract records `keccak256(blob)` as `blobHash`. Nothing reveals `receiver`.
* **Batch control** — admin seals a batch (`sealCurrentBatch`) and opens the next one (`openNextBatch`).
* **Cancellations** — allowed until the batch is sealed; refunds go to the depositor.
* **Settlement** (`settleBatch`) — solver submits:

  * `SettlementLine[]`   → `(orderId, receiver, payoutToken, payoutAmt, refundAmt)`
  * Groth16 `proof`      → proves feasibility **+** optional optimality gap
  * `publicInputs[0]`   → field‐encoded transcript hash (contract recomputes)
* **Verification flow**

  1. Check batch sealed & solver registry (if used).
  2. Recompute transcript hash; assert it matches public input.
  3. `verifier.verifyProof()` — must return true.
  4. Loop through settlement lines, mark orders inactive, transfer refunds+payouts to `receiver`.

### 1.2  `Config.sol`

Central address book holding `verifier` and `solverRegistry`. Upgradable via admin/timelock without touching `DarkPoolVault` bytecode.

### 1.3  (Opt.) `SolverRegistry.sol`

Immutable bond per key; contract address is swappable via `Config`. Prevents spam of fake solver keys.

---

## 2  Off‑chain flow

1. **Key announce window** — each attested enclave posts `(PK_eph, quote)` on IPFS; wallets fetch the list.
2. **User intent encryption**

   * Compress & encrypt order JSON once with random AES‑GCM key `K`.
   * Wrap `K` for every advertised TEE via HPKE (≈ 48 B per key).
   * Include the encrypted blob bytes directly in the `deposit` calldata; the contract computes and records its `keccak256` hash.
3. **Solver**

   * Pull blobs, decrypt in‑TEE, build an LP (Section 3), solve for fills `(x_i, y_i)` and duals.
   * Produce Groth16 proof.
   * Construct `SettlementLine[]` and call `settleBatch`.

---

## 3  Solver & ZK proving

### 3.1  LP formulation (global‑optimal version)

Variables per order `i`: `x_i` (input filled, ≤ `Q_i`), `y_i` (output delivered).

* Constraint: `y_i ≥ r_i · x_i` (limit price).
* Token conservation per token `t`.
* Objective: **maximize total surplus** under a fixed numeraire price vector `P`.
* Partial fills **allowed** to stay linear.

### 3.2  Proof content

* **Feasibility**: openings of `C_i`, bounds, price guards, token conservation.
* **Optimality** (optional): include dual potentials & KKT checks for **zero gap**. Provides on‑chain verifiable “global optimality”.
* Circuit tech stack: Arkworks + Groth16 on BN254 (≈ 220–350 k gas verify for 5 k orders).

---

## 4  Security & privacy knobs

* **TEEs**: diversify—Intel SGX/TDX, AMD SEV‑SNP, ARM CCA.
* **Solver spam**: bond per key + per‑PPID limit + brief key‑announce window.
* **Censorship fallback**: any user can cancel before sealing; after sealing a timelock allows them to withdraw if no solver settles.
* **Rounding**: circuit rounds in user‑safe direction (`y_i ≥ ceil(r_i·x_i)`).

---

## 5  Build roadmap

| Phase                   | Deliverables                                                                                        |
| ----------------------- | --------------------------------------------------------------------------------------------------- |
| **0** MVP(direct pairs) | *Deploy contracts*; circuit proves only feasibility; solver matches per pair.                       |
| **1** Multi‑hop LP      | Expand solver to LP described in §3.1; keep proof feasibility‑only.                                 |
| **2** Global optimality | Add dual certificate & KKT constraints; on‑chain picks best proof (gap 0 wins).                     |
| **3** Scaling           | Batch >5k orders via recursive STARK or chunked Groth16; optimize calldata with Merkle payout root. |
| **4** Hardening         | Multi‑TEE attestation, monitoring, PAO oracle for diverse TEEs, fee skimming.                       |

---

## 6  Dev environment setup

```bash
pnpm install        # hardhat + foundry tooling
forge test          # solidity tests (deposit, cancel, settle‑success, settle‑fail)
# Arkworks prover
cargo run --release --bin prove_batch examples/batch.json  # outputs proof + calldata
```

Copy `DarkPoolVault.sol` and this README into your IDE; the next tasks are:

1. Wire up the Groth16 verifier (BN254) and add Poseidon hashing.
2. Implement the Rust LP solver + Arkworks circuit skeleton.
3. Write Hardhat scripts that simulate deposit → seal → settlement loop.

Happy building!
