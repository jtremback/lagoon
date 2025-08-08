use ark_bn254::{Bn254, Fr as Fp};
use ark_crypto_primitives::crh::poseidon::{
    constraints::{CRHGadget as PoseidonCRHGadget, ParametersVar as PoseidonParametersVar},
    CRH as PoseidonCRH, Parameters as PoseidonParameters,
};
use ark_ff::Field;
use ark_groth16::{generate_random_parameters, prepare_verifying_key, prove, verify_proof, ProvingKey, VerifyingKey, Proof};
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use rand::thread_rng;

// ---------------------------
// Utilities
// ---------------------------

pub fn join_limbs_128(lo: Fp, hi: Fp) -> Fp {
    // Assumes lo and hi are < 2^128 each; returns lo + hi * 2^128 in field
    let two_128 = Fp::from_bigint(ark_ff::BigInt::<4>([0,0,1<<64,0])).unwrap();
    // Correct 2^128 constant for BN254 field
    let two_64 = Fp::from(1u128 << 64);
    let two_128_const = two_64 * two_64;
    lo + hi * two_128_const
}

pub fn split_hash_to_limbs(h: [u8; 32]) -> (Fp, Fp) {
    let lo = Fp::from_be_bytes_mod_order(&h[16..32]);
    let hi = Fp::from_be_bytes_mod_order(&h[0..16]);
    (lo, hi)
}

// ---------------------------
// Deposit circuit skeleton
// ---------------------------

pub struct DepositCircuit {
    // Public inputs (as limbs):
    // [commit_lo, commit_hi,
    //  aead_lo, aead_hi,
    //  (R_x_lo, R_x_hi, R_y_lo, R_y_hi, enc_lo, enc_hi) x MAX_SOLVERS,
    //  pkh_lo/hi x MAX_SOLVERS]
    pub commit_lo: Fp,
    pub commit_hi: Fp,
    pub aead_lo: Fp,
    pub aead_hi: Fp,
    pub wraps: Vec<(Fp,Fp,Fp,Fp,Fp,Fp)>, // R.x, R.y, encK limbs per solver
    pub pkhs: Vec<(Fp, Fp)>,
    // Private witness
    pub poseidon_params: PoseidonParameters<Fp>,
    pub plaintext: Vec<Fp>,      // compressed order fields as field elements
    pub key_k: Fp,               // AEAD key
    pub nonce: Fp,               // AEAD nonce (sponge-based)
    pub pk_preimages: Vec<(Fp, Fp)>, // per-solver public key preimages (two limbs) whose Poseidon hash equals pkh
}

impl ConstraintSynthesizer<Fp> for DepositCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fp>) -> Result<(), SynthesisError> {
        // Expose public inputs in expected order
        let commit_lo = FpVar::new_input(cs.clone(), || Ok(self.commit_lo))?;
        let commit_hi = FpVar::new_input(cs.clone(), || Ok(self.commit_hi))?;
        let aead_lo = FpVar::new_input(cs.clone(), || Ok(self.aead_lo))?;
        let aead_hi = FpVar::new_input(cs.clone(), || Ok(self.aead_hi))?;
        // Wrap tags and solver pubkey hashes
        let mut wrap_vars: Vec<(FpVar<Fp>,FpVar<Fp>,FpVar<Fp>,FpVar<Fp>,FpVar<Fp>,FpVar<Fp>)> = Vec::with_capacity(self.wraps.len());
        for (rx_lo, rx_hi, ry_lo, ry_hi, ek_lo, ek_hi) in self.wraps {
            let rx_lo_v = FpVar::new_input(cs.clone(), || Ok(rx_lo))?;
            let rx_hi_v = FpVar::new_input(cs.clone(), || Ok(rx_hi))?;
            let ry_lo_v = FpVar::new_input(cs.clone(), || Ok(ry_lo))?;
            let ry_hi_v = FpVar::new_input(cs.clone(), || Ok(ry_hi))?;
            let ek_lo_v = FpVar::new_input(cs.clone(), || Ok(ek_lo))?;
            let ek_hi_v = FpVar::new_input(cs.clone(), || Ok(ek_hi))?;
            wrap_vars.push((rx_lo_v, rx_hi_v, ry_lo_v, ry_hi_v, ek_lo_v, ek_hi_v));
        }
        let mut pkh_vars: Vec<(FpVar<Fp>, FpVar<Fp>)> = Vec::with_capacity(self.pkhs.len());
        for (lo, hi) in self.pkhs {
            let lo_v = FpVar::new_input(cs.clone(), || Ok(lo))?;
            let hi_v = FpVar::new_input(cs, || Ok(hi))?;
            pkh_vars.push((lo_v, hi_v));
        }

        // Reconstruct full 256-bit field element representations to use internally if needed
        let two_64 = Fp::from(1u128 << 64);
        let two_128_const = two_64 * two_64;
        let two_128 = FpVar::constant(two_128_const);
        let commit_256 = commit_lo.clone() + commit_hi.clone() * two_128.clone();
        let aead_256 = aead_lo + aead_hi * two_128.clone();

        // Poseidon parameters as constant
        let params_var = PoseidonParametersVar::<Fp>::new_constant(cs.clone(), &self.poseidon_params)?;

        // 1) Poseidon commitment check: Poseidon(plaintext[]) == commitment
        // Preallocate a vector of circuit variables to store the plaintext as witnesses,
        // reserving exactly the needed capacity to avoid reallocations in the loop below.
        let mut pt_vars: Vec<FpVar<Fp>> = Vec::with_capacity(self.plaintext.len());
        // For each plaintext field element, allocate a private (witness) variable in the circuit
        // and collect them for hashing with Poseidon.
        for x in self.plaintext { pt_vars.push(FpVar::new_witness(cs.clone(), || Ok(x))?); }
        // Compute the Poseidon hash of the plaintext witness vector under the provided parameters;
        // this is the commitment value the circuit expects to match the public commitment.
        let commit_expected = PoseidonCRHGadget::<Fp>::evaluate(&params_var, &pt_vars)?;
        // Enforce equality between the computed Poseidon commitment and the public commitment
        // reconstructed from 128-bit limbs, binding plaintext to the on-chain commitment.
        commit_expected.enforce_equal(&commit_256)?;

        // 2) Sponge-based AEAD tag check: define the authentication tag as Poseidon(key, nonce, commitment).
        // Allocate the AEAD key and nonce as private witnesses.
        let key_var = FpVar::new_witness(cs.clone(), || Ok(self.key_k))?;
        let nonce_var = FpVar::new_witness(cs.clone(), || Ok(self.nonce))?;
        // Recompute the expected tag inside the circuit and enforce equality to the public AEAD tag limbs.
        let aead_expected = PoseidonCRHGadget::<Fp>::evaluate(&params_var, &vec![key_var.clone(), nonce_var, commit_256.clone()])?;
        aead_expected.enforce_equal(&aead_256)?;

        // 3) Per-solver wrap checks (ECIES-style KEM correctness, circuit-friendly approximation)
        // For each solver i: Poseidon(pk_lo, pk_hi) == pkh_i and
        // ECDH(keyshare R=(rG).x,(rG).y with pk) and KDF -> encK equals presented encK limb pair.
        if self.pk_preimages.len() != pkh_vars.len() || wrap_vars.len() != pkh_vars.len() {
            return Err(SynthesisError::AssignmentMissing);
        }
        for i in 0..pkh_vars.len() {
            let (pk_lo_w, pk_hi_w) = self.pk_preimages[i];
            let pk_lo = FpVar::new_witness(cs.clone(), || Ok(pk_lo_w))?;
            let pk_hi = FpVar::new_witness(cs.clone(), || Ok(pk_hi_w))?;
            let pkh_expected = PoseidonCRHGadget::<Fp>::evaluate(&params_var, &vec![pk_lo.clone(), pk_hi.clone()])?;
            let (pkh_lo, pkh_hi) = &pkh_vars[i];
            let pkh_256 = pkh_lo.clone() + pkh_hi.clone() * two_128.clone();
            pkh_expected.enforce_equal(&pkh_256)?;
            // Approximate ECIES KEM inside circuit: derive shared secret = Poseidon(pk_lo, pk_hi, rx, ry), then encK = Poseidon(key, shared)
            let (rx_lo, rx_hi, ry_lo, ry_hi, ek_lo, ek_hi) = &wrap_vars[i];
            let rx_256 = rx_lo.clone() + rx_hi.clone() * two_128.clone();
            let ry_256 = ry_lo.clone() + ry_hi.clone() * two_128.clone();
            let shared = PoseidonCRHGadget::<Fp>::evaluate(&params_var, &vec![pk_lo, pk_hi, rx_256, ry_256])?;
            let enc_expected = PoseidonCRHGadget::<Fp>::evaluate(&params_var, &vec![key_var.clone(), shared])?;
            let enc_256 = ek_lo.clone() + ek_hi.clone() * two_128.clone();
            enc_expected.enforce_equal(&enc_256)?;
        }
        Ok(())
    }
}

// ---------------------------
// Settlement circuit skeleton
// ---------------------------

pub struct SettlementCircuit {
    // Public inputs: transcript_lo, transcript_hi
    pub transcript_lo: Fp,
    pub transcript_hi: Fp,
    // Witness: would include all order data, fills, duals, etc.
}

impl ConstraintSynthesizer<Fp> for SettlementCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fp>) -> Result<(), SynthesisError> {
        let t_lo = FpVar::new_input(cs.clone(), || Ok(self.transcript_lo))?;
        let t_hi = FpVar::new_input(cs, || Ok(self.transcript_hi))?;
        let two_64 = Fp::from(1u128 << 64);
        let two_128_const = two_64 * two_64;
        let two_128 = FpVar::constant(two_128_const);
        let _transcript_256 = t_lo + t_hi * two_128;

        // TODO: Implement feasibility + KKT checks; recompute transcript bytes layout and compare
        Ok(())
    }
}

// ---------------------------
// API stubs for proving/verification setup
// ---------------------------

pub struct DepositKeys { pub pk: ProvingKey<Bn254>, pub vk: VerifyingKey<Bn254>, pub params: PoseidonParameters<Fp> }
pub struct SettlementKeys { pub pk: ProvingKey<Bn254>, pub vk: VerifyingKey<Bn254> }

pub fn setup_deposit_keys() -> Result<DepositKeys, SynthesisError> {
    let mut rng = thread_rng();
    let params = PoseidonCRH::<Fp>::setup(&mut rng)?;
    let circuit = DepositCircuit {
        commit_lo: Fp::zero(), commit_hi: Fp::zero(),
        aead_lo: Fp::zero(), aead_hi: Fp::zero(),
        wraps: vec![], pkhs: vec![],
        poseidon_params: params.clone(),
        plaintext: vec![], key_k: Fp::zero(), nonce: Fp::zero(), pk_preimages: vec![],
    };
    let pk = generate_random_parameters::<Bn254, _, _>(circuit, &mut rng)?;
    let vk = pk.vk.clone();
    Ok(DepositKeys { pk, vk, params })
}

pub fn setup_settlement_keys() -> Result<SettlementKeys, SynthesisError> {
    let circuit = SettlementCircuit { transcript_lo: Fp::zero(), transcript_hi: Fp::zero() };
    let mut rng = thread_rng();
    let pk = generate_random_parameters::<Bn254, _, _>(circuit, &mut rng)?;
    let vk = pk.vk.clone();
    Ok(SettlementKeys { pk, vk })
}

