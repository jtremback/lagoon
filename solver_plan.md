Yep—that’s the trade-off. If you want a **provable global optimum**, you keep the core problem **linear/convex**, which means **partials must be allowed** (continuous fills). With that settled, here’s a concrete plan for:

* the **solver** (multi-hop, LP form),
* the **proof** (zero duality gap → global optimality),
* and a **practical circuit layout** (Arkworks/Groth16 on bn254 so it’s cheap on Ethereum).

I’ll give you Rust-ish pseudocode you can actually wire up.

---

# 1) Problem model (LP you can solve & prove optimal for)

We clear a batch across many tokens and intents. Each intent/order `i` has:

* `t_in(i)`, `t_out(i)` (token IDs),
* deposit cap `Q_i` (in `t_in` units),
* min exchange rate `r_i` (units `t_out / t_in`),
* partial fills **allowed** (0 ≤ fill ≤ `Q_i`).

## Variables

* `x_i ∈ [0, Q_i]` — how much input token is actually consumed.
* `y_i ≥ 0` — how much output token is delivered.

(Trick: you can eliminate the nonlinear feel by keeping `y_i` independent and enforcing `y_i ≥ r_i x_i` linearly.)

## Constraints

* **Price guard** per order: `y_i ≥ r_i · x_i`.
* **Per-token conservation** (fees = 0 for now):
  For each token `t`:  `Σ_{i: t_out=t} y_i  =  Σ_{i: t_in=t} x_i`.
* **Bounds**: `0 ≤ x_i ≤ Q_i`, `y_i ≥ 0`.

## Objective (pick one; both are linear)

* **Total surplus vs numeraire `P`**:
  maximize  `Σ_i ( P[t_out(i)]·y_i − P[t_in(i)]·x_i )`.

  * `P` can be a robust TWAP vector, last batch’s duals, or a fixed governance numeraire.

This is a straight LP → **strong duality holds**.

---

# 2) Solver procedure (multi-hop, fast)

You don’t need a MILP or generalized-flow exotic; the LP above is enough.

### Implementation sketch (Rust)

* Build the LP using OR-Tools / CoinOR or translate to a min-cost-flow on a bipartite expansion if you prefer.
* Run a cost-scaling or SSPA solver; get `(x_i, y_i)`.
* Also extract a **dual certificate** (token potentials `π_t` and multiplier `σ_i` for each price guard).

```rust
struct Order { t_in: u32, t_out: u32, Q: i128, r_num: i128, r_den: i128 } // fixed-point
struct Solution { x: Vec<i128>, y: Vec<i128>, pi: Vec<i128>, sigma: Vec<i128> }

fn solve_lp(orders: &[Order], P: &[i128]) -> Solution {
    // 1) Build LP: vars x_i, y_i. Constraints: price guard, conservation, bounds.
    // 2) Solve with cost-scaling min-cost flow reduction or LP solver.
    // 3) Read primal values (x,y) and duals: π_t for conservation equalities, σ_i ≥ 0 for price guards.
    // Return both; we’ll prove optimality from KKT (zero duality gap).
}
```

**Complexity**: Thousands of orders per batch is easy on a modern CPU (<< 1s). Multi-hop falls out naturally via conservation; you never materialize paths on chain.

---

# 3) What the ZK proof checks (feasibility + *global* optimality)

We’ll use **Groth16 on bn254** via Arkworks for the lowest verify gas on Ethereum.

## Public inputs (to the verifier contract)

* Poseidon commitments `C_i` for each order deposited earlier.
* For each order `i`: the **payout tuple** you intend to execute:

  * `(addr_i, token_in, refund_i = Q_i − x_i)` and `(addr_i, token_out, payout_i = y_i)`.
    (Yes, this reveals the final amounts—settlement must, and it’s fine.)
* The price vector `P[t]`.
* A tiny rounding slack `τ` (e.g., 1 wei in fixed-point).
* Optionally: a Merkle root of the payout list instead of per-order rows (gas saver once you’re past MVP).

## Witness (private to the circuit)

* Plaintext intents for each `i`: `(t_in, t_out, Q_i, r_i, addr_i, salt_i, …)` that hash to `C_i` with Poseidon.
* The primal fills `(x_i, y_i)`.
* Dual variables:

  * `π_t` for each token conservation equality (free sign).
  * `σ_i ≥ 0` for each price-guard inequality.

## Constraints enforced in the circuit

### A) Safety / feasibility

1. **Commitment opening:** `Poseidon(plaintext_i) == C_i`.
2. **Bounds:** `0 ≤ x_i ≤ Q_i`, `y_i ≥ 0` (range-check with field-safe fixed-point).
3. **Price guards:** `y_i ≥ r_i · x_i`.
4. **Per-token conservation:** for each token `t`,
   `Σ_{i: t_out=t} y_i  ==  Σ_{i: t_in=t} x_i`.
5. **Payout consistency:** public `refund_i` equals `Q_i − x_i`; public `payout_i` equals `y_i`; tokens and addresses match the intent.

### B) **Global optimality (zero duality gap)**

Derive KKT from the LP. Let’s write the Lagrangian:

```
L = Σ_i (P_out y_i − P_in x_i)
  + Σ_t π_t ( Σ_{i: out=t} y_i − Σ_{i: in=t} x_i )
  + Σ_i σ_i ( y_i − r_i x_i )
  + Σ_i α_i x_i            with α_i ≤ 0 enforces x_i ≥ 0
  + Σ_i β_i (Q_i − x_i)    with β_i ≤ 0 enforces x_i ≤ Q_i
  + Σ_i γ_i y_i            with γ_i ≤ 0 enforces y_i ≥ 0
```

KKT conditions inside the circuit:

* **Dual feasibility** (stationarity → coefficients on x\_i, y\_i must vanish within τ):

  * For each `i`:

    * `(-P_in) + ( -π_{t_in(i)} ) + ( -σ_i r_i ) + α_i − β_i = 0`
    * `( P_out) + (  π_{t_out(i)} ) + (  σ_i     ) + γ_i = 0`
  * And the sign constraints: `σ_i ≥ 0`, `α_i ≤ 0`, `β_i ≤ 0`, `γ_i ≤ 0`.
* **Complementary slackness** (cheap multiplicative checks):

  * `σ_i · (y_i − r_i x_i) = 0`
  * `α_i · x_i = 0`
  * `β_i · (Q_i − x_i) = 0`
  * `γ_i · y_i = 0`
* **Zero duality gap**:
  Compute the **primal objective**
  `LB = Σ_i (P_out y_i − P_in x_i)`
  and the **dual objective**
  `UB = Σ_i β_i Q_i`  (after eliminating primal vars in L at stationarity; the usual derivation)
  and assert `UB − LB ≤ τ`.
  (Exact zero if you avoid rounding; `τ` handles fixed-point.)

> Result: if the proof verifies, your `(x,y)` is **globally optimal** for the LP given `P`.

### Circuit size (order-of-magnitude)

* Per order: \~30–60 constraints for feasibility + \~20–30 for KKT (a few muls for complementarity, adds for stationarity).
* With 5k orders you’re in the low millions of constraints → still fine for Groth16 with modern provers; verify cost on L1 ≈ 220–350k gas.

---

# 4) Encoding details that matter

* **Commitments**: store **Poseidon** hash on chain for cheap in-circuit verification. (You can also store a keccak for UX; not used by the circuit.)
* **Fixed-point**: pick a single scale, e.g., 1e12, and clamp inputs so `r_i x_i` never overflows the field; the circuit enforces bounds.
* **Fees**: add per-token fee variables `fee_t ≥ 0` and modify conservation to
  `Σ_out y  =  Σ_in x  − fee_t`. Put `fee_t` as public so the contract can skim.
* **Rounding**: always round in the **user-safe** direction: enforce `y_i ≥ ceil(r_i x_i)`. Represent `r_i` as rational `(r_num, r_den)` and enforce `y_i * r_den ≥ x_i * r_num`.

---

# 5) Arkworks stack vs Circom/Noir

* **Arkworks + Groth16 (bn254)**

  * 👍 Lowest verify gas on Ethereum mainnet today; mature.
  * 👍 You’re already comfy in Rust; reuse Poseidon gadgets, range checks, etc.
  * 👎 Circuit ergonomics are lower-level (R1CS).
* **Noir (Barretenberg/Plonkish)**

  * 👍 Nicer DSL, good tooling.
  * 👎 L1 verify a bit more expensive; proofs larger.
* **Circom/snarkjs**

  * 👍 Huge ecosystem, lots of examples.
  * 👎 JS toolchain; similar gas to Arkworks Groth16 if you target bn254.

**Recommendation**: ship v0 on **Arkworks Groth16** for gas efficiency and your Rust flow; keep circuit abstractions clean so you can port to Noir later if you want.

---

# 6) Minimal end-to-end shape (what hits chain)

1. Users deposit + post `C_i` (Poseidon commitment) and off-chain ciphertext blob.
2. A solver:

   * pulls blobs in a TEE, builds LP, solves → `(x,y)`, duals `(π,σ,α,β,γ)`,
   * constructs a proof with Arkworks,
   * submits: `{payouts[], proof, P, τ}`.
3. Contract checks the proof and executes the payouts atomically.

(If you later want solver **competition**, you can still keep **global optimality**: either all honest solvers tie with gap 0, or you switch to the ε-gap race by relaxing KKT to “UB−LB ≤ ε”.)

---

## Next steps (I can sketch code)

* **Rust solver skeleton** (OR-Tools) producing `(x,y)` and duals.
* **Arkworks circuit** scaffolding with: Poseidon commitment checks, feasibility constraints, and KKT checks with fixed-point.
* **Solidity verifier + settlement** calling a standard Groth16 verifier and transferring per-order payouts.

Tell me your target batch size (orders/tokens) and preferred fixed-point scale, and I’ll draft the Rust LP and the Arkworks constraint modules you can drop in.
