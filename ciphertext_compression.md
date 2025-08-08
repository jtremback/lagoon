### One-shot “envelope” encryption — why you don’t need N full ciphertexts

**Goal:** make a single order readable by *any* attested solver enclave in the next batch, without exploding its size or the user’s CPU work.

---

#### 1  Wrap once, reuse many times

1. **Compress + encrypt the order** once with a random symmetric key `K` (e.g. AES-GCM).
2. For each solver enclave’s public key `PKᵢ` published in the key-announce window, run **HPKE/ECIES** to create a tiny *key-wrap* ciphertext `wrapᵢ = Enc(PKᵢ, K)`.
3. Publish:

```
ciphertext = {
  aes_ciphertext : <~600 B>,
  wraps          : [ wrap₁, wrap₂, … wrap_N ]   // ~48 B each
}
```

Only the 48-byte wraps scale with `N`; the big payload is still stored once.

---

#### 2  Why size stays modest

*Typical numbers* (compressed JSON ≈ 600 B, 30 solver keys):

| Component       | Bytes           | Repeats |
| --------------- | --------------- | ------- |
| AES-GCM payload | \~600           | 1       |
| Tag + IV        | 28              | 1       |
| 30 key wraps    | 30 × 48 = 1 440 | N       |

**Total blob ≈ 2 100 B** → still only \~32 k gas if you embed it in calldata, or a few cents if you put it in an EIP-4844 blob.

---

#### 3  Solver decryption flow

*Inside each enclave*:

```
for wrapᵢ in wraps:
    if Dec(SKᵢ, wrapᵢ) succeeds:
        K ← result
        plaintext ← AES-GCM-dec(ciphertext, K)
        break
```

First successful unwrap gives the symmetric key; no need to try the others.

---

#### 4  Security & liveness

* Authenticity: each wrap is HPKE-encrypted to a public key whose attestation has been posted on chain.
* Confidentiality: only the holder of the matching enclave secret key can open its wrap.
* Availability: a single missing wrap doesn’t matter—every legitimate solver has its own copy.

---

#### 5  Implementation hints

* **HPKE (RFC 9180)** libraries exist in JS, Rust, and most wallets.
* Include the full wraps array inside the blob; the on-chain `blobHash`/CID commits to it.
* In the ZK circuit you only need to hash the entire blob; you do **not** need to prove anything about the wraps.

That’s the whole trick: one big ciphertext, many tiny key-wraps—linear work for the sender, constant payload for the heavy data.
