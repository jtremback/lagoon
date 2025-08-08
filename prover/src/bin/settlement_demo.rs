use ark_bn254::{Bn254, Fr as Fp};
use ark_groth16::{prove, verify_proof, prepare_verifying_key, Proof};
use lagoon_prover::{SettlementCircuit, setup_settlement_keys};

fn main() {
    // Demo: build a trivial settlement circuit instance and generate a proof
    let keys = setup_settlement_keys().expect("setup");
    let circuit = SettlementCircuit { transcript_lo: Fp::from(11u8), transcript_hi: Fp::from(22u8) };
    let mut rng = rand::thread_rng();
    let proof = prove(&keys.pk, circuit, &mut rng).expect("prove");
    let pvk = prepare_verifying_key(&keys.vk);
    let public_inputs = [Fp::from(11u8),Fp::from(22u8)];
    let ok = verify_proof(&pvk, &proof, &public_inputs).expect("verify");
    println!("settlement demo verify: {}", ok);
}

