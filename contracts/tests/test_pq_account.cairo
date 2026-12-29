use core::traits::TryInto;
use starknet::ContractAddress;
use snforge_std::{
    declare, ContractClassTrait, DeclareResultTrait,
    start_cheat_caller_address, stop_cheat_caller_address,
    start_cheat_transaction_hash_global, stop_cheat_transaction_hash_global,
    start_cheat_signature_global, stop_cheat_signature_global,
    start_cheat_transaction_version_global,
};
use openzeppelin_account::interface::{ISRC6Dispatcher, ISRC6DispatcherTrait, ISRC6_ID};
use openzeppelin_introspection::interface::{ISRC5Dispatcher, ISRC5DispatcherTrait};
use chironte_pq_account::pq_account::{
    IChirontePqAccountDispatcher, IChirontePqAccountDispatcherTrait,
    IPqVerifierDispatcher, IPqVerifierDispatcherTrait,
};

#[starknet::contract]
mod MockPqVerifier {
    use chironte_pq_account::pq_account::IPqVerifier;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl MockVerifierImpl of IPqVerifier<ContractState> {
        fn verify_pq_signature(
            self: @ContractState,
            pq_mode: felt252,
            pq_pub_hash: felt252,
            message_hash: felt252,
            signature: Span<felt252>,
        ) -> bool {
            if signature.len() == 0 {
                return false;
            }
            // Deterministic test check: first felt must equal pq_pub_hash + message_hash and non-zero mode
            pq_mode != 0 && *signature.at(0) == (pq_pub_hash + message_hash)
        }
    }
}

fn zero_addr() -> ContractAddress {
    0.try_into().unwrap()
}

#[test]
fn test_pq_account_hybrid_and_falcon_modes() {
    let verifier_class = declare("MockPqVerifier").unwrap().contract_class();
    let (verifier_addr, _) = verifier_class.deploy(@array![]).unwrap();

    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let ecdsa_pub: felt252 = 0x12345;
    let pq_pub_hash: felt252 = 0xabcde;

    // Deploy in Falcon-512 mode
    let mut ctor_args = array![];
    ctor_args.append(ecdsa_pub);
    ctor_args.append('falcon_512');
    ctor_args.append(pq_pub_hash);
    ctor_args.append(verifier_addr.into());

    let (account_addr, _) = account_class.deploy(@ctor_args).unwrap();
    let pq = IChirontePqAccountDispatcher { contract_address: account_addr };
    let src6 = ISRC6Dispatcher { contract_address: account_addr };

    assert(pq.get_pq_mode() == 'falcon_512', 'wrong pq mode');
    assert(pq.get_pq_public_key_hash() == pq_pub_hash, 'wrong pq pub hash');

    let tx_hash: felt252 = 0x777;
    // Direct in-contract Falcon-512 verification rejects malformed 1-felt or 2-felt sigs
    assert(src6.is_valid_signature(tx_hash, array![0x111]) == 0, 'invalid sig should fail');
    assert(src6.is_valid_signature(tx_hash, array![0x111, 0x222]) == 0, 'short falcon sig fails');

    // Only self can update PQ config
    start_cheat_caller_address(account_addr, account_addr);
    pq.set_pq_config('ecdsa', 0, zero_addr());
    stop_cheat_caller_address(account_addr);
    assert(pq.get_pq_mode() == 'ecdsa', 'mode should be ecdsa');

    // Validate __validate__ rejects invalid hybrid signature
    start_cheat_caller_address(account_addr, account_addr);
    pq.set_pq_config('hybrid_slh_dsa', pq_pub_hash, verifier_addr);
    stop_cheat_caller_address(account_addr);

    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(array![0x1, 0x2, pq_pub_hash + tx_hash].span());
    // Invalid ECDSA (0x1, 0x2) with valid PQ still fails in hybrid mode
    assert(
        src6.is_valid_signature(tx_hash, array![0x1, 0x2, pq_pub_hash + tx_hash]) == 0,
        'hybrid requires valid ecdsa',
    );
    stop_cheat_signature_global();
    stop_cheat_transaction_hash_global();
}

#[test]
#[should_panic(expected: 'ONLY_SELF')]
fn test_non_self_cannot_set_pq_config() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class
        .deploy(@array![0x12345, 'ecdsa', 0, 0])
        .unwrap();
    let pq = IChirontePqAccountDispatcher { contract_address: account_addr };

    let attacker: ContractAddress = 0x9999.try_into().unwrap();
    start_cheat_caller_address(account_addr, attacker);
    pq.set_pq_config('ecdsa', 0, zero_addr());
}

#[test]
fn test_chironte_pq_verifier_rejects_malformed_and_invalid_falcon_sig() {
    let verifier_class = declare("ChirontePqVerifier").unwrap().contract_class();
    let (verifier_addr, _) = verifier_class.deploy(@array![]).unwrap();
    let verifier = IPqVerifierDispatcher { contract_address: verifier_addr };

    // Unsupported mode returns false
    assert(!verifier.verify_pq_signature('unknown', 0x123, 0x456, array![0x1].span()), 'unknown mode');
    // Wrong length (must be 29 pub + 31 sig = 60 felts) returns false
    assert(!verifier.verify_pq_signature('falcon_512', 0x123, 0x456, array![0x1, 0x2].span()), 'wrong len');

    // Correct length (60 felts) with mismatched pub_hash returns false for both falcon_512 and hybrid_slh_dsa
    let mut payload = array![];
    let mut i: u32 = 0;
    while i < 60 {
        payload.append(0x1);
        i += 1;
    };
    assert(!verifier.verify_pq_signature('falcon_512', 0x999, 0x456, payload.span()), 'wrong pub hash');
    assert(
        !verifier.verify_pq_signature('hybrid_slh_dsa', 0x999, 0x456, payload.span()),
        'hybrid wrong pub hash',
    );
}

#[test]
fn test_src5_supports_isrc6() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let src5 = ISRC5Dispatcher { contract_address: account_addr };
    assert(src5.supports_interface(ISRC6_ID), 'must support ISRC6_ID');
}

#[test]
fn test_ecdsa_rejects_malleable_trailing_felts() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let src6 = ISRC6Dispatcher { contract_address: account_addr };
    // Length != 2 must always be rejected
    assert(src6.is_valid_signature(0x777, array![0x1, 0x2, 0x3]) == 0, 'trailing felt rejected');
    assert(src6.is_valid_signature(0x777, array![0x1]) == 0, 'short sig rejected');
}

#[test]
fn test_set_ecdsa_public_key_by_self() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let pq = IChirontePqAccountDispatcher { contract_address: account_addr };

    start_cheat_caller_address(account_addr, account_addr);
    pq.set_ecdsa_public_key(0x54321);
    stop_cheat_caller_address(account_addr);
    assert(pq.get_ecdsa_public_key() == 0x54321, 'ecdsa key not updated');
}

#[test]
#[should_panic(expected: 'ONLY_SELF')]
fn test_non_self_cannot_set_ecdsa_public_key() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let pq = IChirontePqAccountDispatcher { contract_address: account_addr };
    let attacker: ContractAddress = 0x9999.try_into().unwrap();
    start_cheat_caller_address(account_addr, attacker);
    pq.set_ecdsa_public_key(0x54321);
}

#[test]
#[should_panic(expected: 'INVALID_TX_VERSION')]
fn test_execute_rejects_invoke_v0() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let src6 = ISRC6Dispatcher { contract_address: account_addr };

    start_cheat_caller_address(account_addr, zero_addr());
    start_cheat_transaction_version_global(0);
    src6.__execute__(array![]);
}

#[test]
fn test_set_pq_config_allows_zero_verifier_and_hybrid_falcon_mode() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let pq = IChirontePqAccountDispatcher { contract_address: account_addr };

    start_cheat_caller_address(account_addr, account_addr);
    pq.set_pq_config('hybrid_falcon_512', 0xabcde, zero_addr());
    stop_cheat_caller_address(account_addr);
    assert(pq.get_pq_mode() == 'hybrid_falcon_512', 'wrong hybrid falcon mode');
    assert(pq.get_pq_verifier() == zero_addr(), 'verifier should be zero');
}

#[test]
#[should_panic(expected: 'INVALID_TX_VERSION')]
fn test_validate_rejects_invoke_v0() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let src6 = ISRC6Dispatcher { contract_address: account_addr };

    start_cheat_caller_address(account_addr, zero_addr());
    start_cheat_transaction_version_global(0);
    src6.__validate__(array![]);
}

#[starknet::interface]
trait IArgentUpgradeHook<TContractState> {
    fn execute_after_upgrade(ref self: TContractState, data: Array<felt252>);
}

#[test]
fn test_execute_after_upgrade_allows_self() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let hook = IArgentUpgradeHookDispatcher { contract_address: account_addr };

    start_cheat_caller_address(account_addr, account_addr);
    hook.execute_after_upgrade(array![]);
    stop_cheat_caller_address(account_addr);
}

#[test]
#[should_panic(expected: 'ONLY_SELF')]
fn test_execute_after_upgrade_rejects_non_self() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class.deploy(@array![0x12345, 'ecdsa', 0, 0]).unwrap();
    let hook = IArgentUpgradeHookDispatcher { contract_address: account_addr };

    let attacker: ContractAddress = 0x9999.try_into().unwrap();
    start_cheat_caller_address(account_addr, attacker);
    hook.execute_after_upgrade(array![]);
}
