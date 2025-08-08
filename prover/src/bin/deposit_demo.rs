use ark_bn254::{Bn254, Fr as Fp};
use ark_groth16::{prove, verify_proof, prepare_verifying_key, Proof};
use lagoon_prover::{DepositCircuit, setup_deposit_keys};

fn main() {
    // Demo: build a trivial deposit circuit instance and generate a proof
    let keys = setup_deposit_keys().expect("setup");
    let circuit = DepositCircuit {
        commit_lo: Fp::from(1u8),
        commit_hi: Fp::from(2u8),
        aead_lo: Fp::from(3u8),
        aead_hi: Fp::from(4u8),
        wraps: vec![],
        pkhs: vec![],
        poseidon_params: keys.params.clone(),
        plaintext: vec![],
        key_k: Fp::from(7u8),
        nonce: Fp::from(8u8),
        pk_preimages: vec![],
    };
    let mut rng = rand::thread_rng();
    let proof = prove(&keys.pk, circuit, &mut rng).expect("prove");
    let pvk = prepare_verifying_key(&keys.vk);
    let public_inputs = [Fp::from(1u8),Fp::from(2u8),Fp::from(3u8),Fp::from(4u8)];
    let ok = verify_proof(&pvk, &proof, &public_inputs).expect("verify");
    println!("deposit demo verify: {}", ok);
}

