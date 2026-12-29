/// On-chain Post-Quantum signature verifier backed by OpenZeppelin's `cairo-pq-verifiers`.
///
/// For `falcon_512` and `hybrid_slh_dsa`: expects `signature` layout = `[29 packed NTT public_key felts || 31 direct signature felts]`,
/// verifies `poseidon_hash_span(public_key) == pq_pub_hash`, and delegates cryptographic verification
/// to `pqbench_falcon_512::Falcon512ShakeDirectVerifier`.
use core::poseidon::poseidon_hash_span;
use pqbench_falcon_512::{Falcon512ShakeDirectVerifier, PUBKEY_FELTS, SIG_FELTS_DIRECT};

pub fn verify_falcon_512_direct(
    pq_pub_hash: felt252, message_hash: felt252, signature: Span<felt252>,
) -> bool {
    let expected_len = PUBKEY_FELTS + SIG_FELTS_DIRECT;
    if signature.len() != expected_len {
        return false;
    }
    let pub_key = signature.slice(0, PUBKEY_FELTS);
    if poseidon_hash_span(pub_key) != pq_pub_hash {
        return false;
    }
    let sig_felts = signature.slice(PUBKEY_FELTS, SIG_FELTS_DIRECT);
    Falcon512ShakeDirectVerifier::verify(message_hash, pub_key, sig_felts)
}

#[starknet::contract]
pub mod ChirontePqVerifier {
    use crate::pq_account::ChirontePqAccount::{
        MODE_FALCON_512, MODE_HYBRID_FALCON_512, MODE_HYBRID_SLH_DSA,
    };
    use crate::pq_account::IPqVerifier;
    use super::verify_falcon_512_direct;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl ChirontePqVerifierImpl of IPqVerifier<ContractState> {
        fn verify_pq_signature(
            self: @ContractState,
            pq_mode: felt252,
            pq_pub_hash: felt252,
            message_hash: felt252,
            signature: Span<felt252>,
        ) -> bool {
            if pq_mode == MODE_FALCON_512
                || pq_mode == MODE_HYBRID_FALCON_512
                || pq_mode == MODE_HYBRID_SLH_DSA {
                return verify_falcon_512_direct(pq_pub_hash, message_hash, signature);
            }
            false
        }
    }
}
