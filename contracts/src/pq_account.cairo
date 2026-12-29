use starknet::ContractAddress;

#[starknet::interface]
pub trait IPqVerifier<TContractState> {
    fn verify_pq_signature(
        self: @TContractState,
        pq_mode: felt252,
        pq_pub_hash: felt252,
        message_hash: felt252,
        signature: Span<felt252>,
    ) -> bool;
}

#[starknet::interface]
pub trait IChirontePqAccount<TContractState> {
    fn get_pq_mode(self: @TContractState) -> felt252;
    fn get_pq_public_key_hash(self: @TContractState) -> felt252;
    fn get_pq_verifier(self: @TContractState) -> ContractAddress;
    fn get_ecdsa_public_key(self: @TContractState) -> felt252;
    fn set_pq_config(
        ref self: TContractState,
        pq_mode: felt252,
        pq_pub_hash: felt252,
        pq_verifier: ContractAddress,
    );
    fn set_ecdsa_public_key(ref self: TContractState, new_public_key: felt252);
}

#[starknet::contract(account)]
pub mod ChirontePqAccount {
    use core::ecdsa::check_ecdsa_signature;
    use core::num::traits::Zero;
    use openzeppelin_account::interface::{ISRC6, ISRC6_ID};
    use openzeppelin_introspection::interface::{ISRC5, ISRC5_ID};
    use openzeppelin_introspection::src5::SRC5Component;
    use openzeppelin_upgrades::UpgradeableComponent;
    use openzeppelin_upgrades::interface::IUpgradeable;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{
        ClassHash, ContractAddress, SyscallResultTrait, VALIDATED, get_caller_address,
        get_contract_address, get_tx_info,
    };
    use crate::pq_verifier::verify_falcon_512_direct;
    use super::IChirontePqAccount;

    pub const MODE_ECDSA: felt252 = 'ecdsa';
    // Legacy identifier kept for ABI compatibility with mobile clients; hybrid mode verifies ECDSA + Falcon-512
    pub const MODE_HYBRID_SLH_DSA: felt252 = 'hybrid_slh_dsa';
    pub const MODE_HYBRID_FALCON_512: felt252 = 'hybrid_falcon_512';
    pub const MODE_FALCON_512: felt252 = 'falcon_512';
    const ECDSA_SIG_LEN: u32 = 2;
    const ARGENT_ACCOUNT_ID: felt252 = 0x68cfd18b92d1907b8ba3cc324900277f5a3622099431ea85dd8089255e4181;
    const LEGACY_ACCOUNT_ID: felt252 = 0xa66bd575;

    component!(path: SRC5Component, storage: src5, event: SRC5Event);
    component!(path: UpgradeableComponent, storage: upgradeable, event: UpgradeableEvent);

    impl SRC5InternalImpl = SRC5Component::InternalImpl<ContractState>;
    impl UpgradeableInternalImpl = UpgradeableComponent::InternalImpl<ContractState>;

    #[abi(embed_v0)]
    impl SRC5Impl of ISRC5<ContractState> {
        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            if interface_id == ISRC6_ID
                || interface_id == ISRC5_ID
                || interface_id == ARGENT_ACCOUNT_ID
                || interface_id == LEGACY_ACCOUNT_ID {
                return true;
            }
            self.src5.supports_interface(interface_id)
        }
    }

    #[storage]
    struct Storage {
        ecdsa_public_key: felt252,
        pq_mode: felt252,
        pq_pub_hash: felt252,
        pq_verifier: ContractAddress,
        #[substorage(v0)]
        src5: SRC5Component::Storage,
        #[substorage(v0)]
        upgradeable: UpgradeableComponent::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        PqConfigUpdated: PqConfigUpdated,
        EcdsaPublicKeyUpdated: EcdsaPublicKeyUpdated,
        #[flat]
        SRC5Event: SRC5Component::Event,
        #[flat]
        UpgradeableEvent: UpgradeableComponent::Event,
    }

    #[derive(Drop, starknet::Event)]
    struct PqConfigUpdated {
        pq_mode: felt252,
        pq_pub_hash: felt252,
        pq_verifier: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    struct EcdsaPublicKeyUpdated {
        public_key: felt252,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        ecdsa_public_key: felt252,
        pq_mode: felt252,
        pq_pub_hash: felt252,
        pq_verifier: ContractAddress,
    ) {
        self.src5.register_interface(ISRC6_ID);
        self.ecdsa_public_key.write(ecdsa_public_key);
        let initial_mode = if pq_mode == 0 { MODE_ECDSA } else { pq_mode };
        self._apply_pq_config(initial_mode, pq_pub_hash, pq_verifier);
    }

    #[abi(embed_v0)]
    impl ChirontePqAccountImpl of IChirontePqAccount<ContractState> {
        fn get_pq_mode(self: @ContractState) -> felt252 {
            let mode = self.pq_mode.read();
            if mode == 0 { MODE_ECDSA } else { mode }
        }

        fn get_pq_public_key_hash(self: @ContractState) -> felt252 {
            self.pq_pub_hash.read()
        }

        fn get_pq_verifier(self: @ContractState) -> ContractAddress {
            self.pq_verifier.read()
        }

        fn get_ecdsa_public_key(self: @ContractState) -> felt252 {
            self.ecdsa_public_key.read()
        }

        fn set_pq_config(
            ref self: ContractState,
            pq_mode: felt252,
            pq_pub_hash: felt252,
            pq_verifier: ContractAddress,
        ) {
            assert(get_caller_address() == get_contract_address(), 'ONLY_SELF');
            self._apply_pq_config(pq_mode, pq_pub_hash, pq_verifier);
        }

        fn set_ecdsa_public_key(ref self: ContractState, new_public_key: felt252) {
            assert(get_caller_address() == get_contract_address(), 'ONLY_SELF');
            assert(new_public_key != 0, 'ZERO_ECDSA_PUB_KEY');
            self.ecdsa_public_key.write(new_public_key);
            self.emit(EcdsaPublicKeyUpdated { public_key: new_public_key });
        }
    }

    #[abi(embed_v0)]
    impl SRC6Impl of ISRC6<ContractState> {
        fn __execute__(self: @ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
            assert(get_caller_address().is_zero(), 'INVALID_CALLER');
            let tx_info = get_tx_info().unbox();
            assert(tx_info.version != 0, 'INVALID_TX_VERSION');
            let mut results: Array<Span<felt252>> = array![];
            for call in calls {
                let res = starknet::syscalls::call_contract_syscall(
                    call.to, call.selector, call.calldata,
                )
                    .unwrap_syscall();
                results.append(res);
            };
            results
        }

        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            let _ = calls;
            assert(get_caller_address().is_zero(), 'INVALID_CALLER');
            let tx_info = get_tx_info().unbox();
            assert(tx_info.version != 0, 'INVALID_TX_VERSION');
            let is_valid = self._is_valid_sig(tx_info.transaction_hash, tx_info.signature);
            assert(is_valid, 'INVALID_PQ_SIGNATURE');
            VALIDATED
        }

        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            if self._is_valid_sig(hash, signature.span()) {
                VALIDATED
            } else {
                0
            }
        }
    }

    #[external(v0)]
    fn __validate_deploy__(
        self: @ContractState,
        class_hash: ClassHash,
        contract_address_salt: felt252,
        ecdsa_public_key: felt252,
        pq_mode: felt252,
        pq_pub_hash: felt252,
        pq_verifier: ContractAddress,
    ) -> felt252 {
        let _ = (class_hash, contract_address_salt, ecdsa_public_key, pq_mode, pq_pub_hash, pq_verifier);
        assert(get_caller_address().is_zero(), 'INVALID_CALLER');
        let tx_info = get_tx_info().unbox();
        assert(tx_info.version != 0, 'INVALID_TX_VERSION');
        let is_valid = self._is_valid_sig(tx_info.transaction_hash, tx_info.signature);
        assert(is_valid, 'INVALID_PQ_SIGNATURE');
        VALIDATED
    }

    #[external(v0)]
    fn __validate_declare__(self: @ContractState, class_hash: ClassHash) -> felt252 {
        let _ = class_hash;
        assert(get_caller_address().is_zero(), 'INVALID_CALLER');
        let tx_info = get_tx_info().unbox();
        assert(tx_info.version != 0, 'INVALID_TX_VERSION');
        let is_valid = self._is_valid_sig(tx_info.transaction_hash, tx_info.signature);
        assert(is_valid, 'INVALID_PQ_SIGNATURE');
        VALIDATED
    }

    #[abi(embed_v0)]
    impl UpgradeableImpl of IUpgradeable<ContractState> {
        fn upgrade(ref self: ContractState, new_class_hash: ClassHash) {
            assert(get_caller_address() == get_contract_address(), 'ONLY_SELF');
            self.upgradeable.upgrade(new_class_hash);
        }
    }

    #[external(v0)]
    fn perform_upgrade(
        ref self: ContractState, new_implementation: ClassHash, data: Span<felt252>,
    ) {
        assert(get_caller_address() == get_contract_address(), 'ONLY_SELF');
        self.upgradeable.upgrade(new_implementation);
        if data.len() == 4 {
            let ecdsa_pub_key = *data.at(0);
            let pq_mode = *data.at(1);
            let pq_pub_hash = *data.at(2);
            let pq_verifier: ContractAddress = (*data.at(3)).try_into().expect('INVALID_VERIFIER');
            if ecdsa_pub_key != 0 {
                self.ecdsa_public_key.write(ecdsa_pub_key);
                self.emit(EcdsaPublicKeyUpdated { public_key: ecdsa_pub_key });
            }
            self._apply_pq_config(pq_mode, pq_pub_hash, pq_verifier);
        }
    }

    #[external(v0)]
    fn execute_after_upgrade(ref self: ContractState, data: Array<felt252>) {
        let _ = data;
        assert(get_caller_address() == get_contract_address(), 'ONLY_SELF');
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn _apply_pq_config(
            ref self: ContractState,
            pq_mode: felt252,
            pq_pub_hash: felt252,
            pq_verifier: ContractAddress,
        ) {
            assert(
                pq_mode == MODE_ECDSA
                    || pq_mode == MODE_HYBRID_SLH_DSA
                    || pq_mode == MODE_HYBRID_FALCON_512
                    || pq_mode == MODE_FALCON_512,
                'INVALID_PQ_MODE',
            );
            if pq_mode != MODE_FALCON_512 {
                assert(self.ecdsa_public_key.read() != 0, 'ZERO_ECDSA_PUB_KEY');
            }
            if pq_mode != MODE_ECDSA {
                assert(pq_pub_hash != 0, 'ZERO_PQ_PUB_HASH');
            }
            // pq_verifier is retained as optional metadata for ABI compatibility; verification runs in-contract
            self.pq_mode.write(pq_mode);
            self.pq_pub_hash.write(pq_pub_hash);
            self.pq_verifier.write(pq_verifier);
            self.emit(PqConfigUpdated { pq_mode, pq_pub_hash, pq_verifier });
        }

        fn _is_valid_sig(
            self: @ContractState, msg_hash: felt252, signature: Span<felt252>,
        ) -> bool {
            let mode = self.get_pq_mode();
            if mode == MODE_ECDSA {
                if signature.len() != ECDSA_SIG_LEN {
                    return false;
                }
                return check_ecdsa_signature(
                    msg_hash, self.ecdsa_public_key.read(), *signature.at(0), *signature.at(1),
                );
            }

            let pub_hash = self.pq_pub_hash.read();

            if mode == MODE_HYBRID_SLH_DSA || mode == MODE_HYBRID_FALCON_512 {
                if signature.len() <= ECDSA_SIG_LEN {
                    return false;
                }
                let ecdsa_ok = check_ecdsa_signature(
                    msg_hash, self.ecdsa_public_key.read(), *signature.at(0), *signature.at(1),
                );
                if !ecdsa_ok {
                    return false;
                }
                let pq_sig = signature.slice(ECDSA_SIG_LEN, signature.len() - ECDSA_SIG_LEN);
                return verify_falcon_512_direct(pub_hash, msg_hash, pq_sig);
            }

            if mode == MODE_FALCON_512 {
                return verify_falcon_512_direct(pub_hash, msg_hash, signature);
            }

            false
        }
    }
}
