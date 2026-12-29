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

fn falcon_512_ts_vector_sig() -> Array<felt252> {
    array![
        0x1f29e7a0e773c00176084a242cb793e046aa414fb5f0b66e4867b6580ea4061,
        0x2f43702ba7296afa08268df9e7844c003fa70d4904e1c3b0053c85ca6da4c0d,
        0x4ac34e7888fcd4566d5eeb8f31df69b0455e6046a66187c207f38e4e5fd1630,
        0x28cc1b9f8517c60dcf03b50983bafc50266bacb1af88920f63b51d3c25654b2,
        0x148c589a0ee64b393e5929c57c438c003399802ff20ea213ae2ba15dcc0e180,
        0x37335a6cd5b73daa5c7a2e0e0297b9803afc297577e3c8800c970eacec093b7,
        0x2b53628e27dcec62a79ca8d0c48f1d0238a2a80ad7c2b03b38d9d4b96af71a,
        0x17dca25c78ef6b1813bdfc40817a5620406119054d383e3c35f72171461d7ef,
        0x4614b33434ae44f365726da5026d993010a8981e7927aa243f13e30591a1899,
        0x2e0de4d406fa9d89e0f03d1720da9330248c5e9a2764e4f55d36a320b1e6b45,
        0x515c58dc4c30f0b0e6104d7aa4841e018a680102ee08d6784549e21dea2233,
        0x200eeec3d45e16b084790ad51ddae00030fe9d60a34bdbcbcef4ce427412c09,
        0x2a92825de7c6638f4f044fcc0c0bc94018d90a737e07f389f081ae19e36438c,
        0x3caa8bb3df68791784541f6c52168cf020d34360459861b6a98401491ad0a30,
        0x26973a4ba13784593fdf095d41be8670428a28e6b691e55ac97650a5e30951b,
        0x353fa62a523e88d542ea2f6cc4e1aff021d8a89257ae6998a68166f5817a818,
        0x39a13bb3f2a3dbc37d307d2a4f6d1ba04ae2a76fd9850f6461b9246f4b05bbd,
        0x16a81a2d1d6cf80c1e337fd045de3f40411bf2474b3cd77c83281bbccce8ead,
        0x2fc4f87c3309533e371878af775f00a0236814273e8e582f58074ef7dfc4a21,
        0x1514335fc52323bc8c31ef3f5cdc8c602d594df049a5b44da23112f572222e3,
        0x39471750975150ab12dc895cc167e3a03bd5654901dfd9c99afb6c011c1e5ef,
        0x2c71171232a04af76e0d96c15142690007229c9fb3c5bb06ed901109f5e215d,
        0x2c39ee817fee23824ff0a080580be401d35937982544f898bc2c00eee7254b,
        0x43db5bbd344a72d436698d70e312fd9004a2fbbd65babadc226c6ed13cbf3f6,
        0x4bebf496c00680bd729f877b726a4e201e88d41167590b3bfff02b5c53f48e9,
        0x99d7d208b9edbc705d99c2fb7a0aea04905cfca57060e01d1461961a6ae7ad,
        0xe90e1c786fb640f16f5d0ff47365a00879d955544065cb55c84c3ccf419a5,
        0x3b4a87ce4d708eba0274d5da7551cc801f11e58354ac9796435a2485e23899e,
        0x757846c450c933660c960411ac8,
        0x1e7063706769cb1ebe12e734d106f04b98cc576a4b62cd3c26fc2a5e8feee,
        0x4c0dd0c4976ecdcde6ad747ba6a412d04cc623b2f50f2eb3550267e417481a8,
        0xa6b209f6de73e0da999645c6200d404ba0d80095b48ee1edaecf04a890afe,
        0x4cc48df16beba3dcf3b29821e3c81ba04abb9dde8d69786b8ea6a612bf2e091,
        0x7d08ad46ed9f11d3449a46d90601204cdc993827d35cb407cdf1fd5a5b28f,
        0x4c5c5da78e85a9d2b2eec152c16b0d204cc48911529ae8b15adde6263e2b2c6,
        0xa37a81c460f15498d1b7beaee8d380001b35d1ab47c10880a9c72b5dd8ef2,
        0x15a31ac29f94fb5a0450aa2e0eb23404cb2ec0490b022db25222c94924b07b,
        0x12bb6a637f60173fb49d0305c96fbd04c075f45041dbdc21ecaf45a6810d0f,
        0x4c3aaa152cc11b50012eeef7cdeb03f04cc48c5f8143a6673a3279a1ff8d1ad,
        0x19729743d6d7d960e99b450721c2800030fcf96af9db195ef41bf36a63a45d,
        0x4cbe279011deab08b60d7ef384add500019f27b9db12e3315799b80df2201b5,
        0x4c2aa405db1025bbf8db58339d2702804c8f9ef35b50f19cb1e60aea62df075,
        0x30166b93077e6b9a3a40177b9417c0005e95843ec1b5a03596d490ea60123,
        0x4818d98e247daa2bd307e4cd2f13300100717d00b6b1578c687bea33c3fee,
        0x5021455ae8e2fc89347f720c93bc804be0f2d0457d2d6b89abb84714fe1d0,
        0x4cc6294616a34a48299feab72ea318a04bb5ad37bf5276855e5805a86a12eed,
        0x4c5127155fd944e0e97db62fdf03f9e0003816cbf030cb6fb690fccabe61040,
        0xe201f80f2e53b993fbf5adf7623d10019f2ed699c08858a5eb6dacbafa3a9,
        0x4baf3e1f75ab5af14855f20a7dabee004c2c4a9b0f2f5a425342cec5b2cad3c,
        0x180acf5061a1a48d1a2bbdddd3ff00011bb0b08fa22a2863bc7d62f810fe6,
        0x4c9473b72ee1c39bed6b0ad4232037804cc15289d3b471e2bf84d0367abdd01,
        0x84fd998252b9b44706de13fd300a80015f051a179c6745e4fcb282188d0d3,
        0x13a2584a86d6cf36811b6dd669c08304cac7a0466c55829bad0a370f1d2e43,
        0x903a3f369dd7e33ff2ccf8826ffd104c97ae491385b9547ec7b420256d07b,
        0x4c544f4133cc16388cb96dfcfdcad4300016749629281e113eae29891a01ff8,
        0x4cbc880649e27d28c54fb0c0f2d9efe0009510c803ea5f29d7b2649cd2a7288,
        0x4cf163c0297d2f3366162f0d128fe9404cd15d23ea01296df26e627fa786eac,
        0x1901cd4bb0e060594c1de6ee2ee9,
        0x573d7a09b11e0c05a1b462008d6eb1d022492579,
        0x81d064eb1d18b2124e681e40ec40e6b38c69b1a8,
    ]
}

fn hybrid_ts_vector_sig() -> Array<felt252> {
    array![
        0x473435454e9577069ec9e35091b73d8aae195f28cccce85e627aa3ba4927e03,
        0x700ec19195240e097c47edba25be59078d5ebc9128bc0e68dc2b46e3f07656d,
        0x41825c78613e60fa770069b1eba170301073c900698ffe91774bacc6aef6115,
        0x4b9dfde88a9087df602dc1e3feb2a25008084003c2893f7aabe5539558920a9,
        0x1ded5cd845ca5f5e3f8a534bbda73df02f01ee8ff6cabfba2e6fbf7418be3c1,
        0xbe9b76d698ebcf86a5ca10af1101af02efa41c3949dee715eeb6096801532a,
        0x343eb17b266e92bf3530366561528c0367393cabb2476277994bb201cc2525,
        0xb48fe6e55805a1743126d287d1c8d601d34a30931365f2cb72fb944b7cabb9,
        0x10f17bb18df56b585ebeed27e633da30017ab7fe120978447041738b672c242,
        0x430ef83b1d0a4f3170c6353284274b0038899db711bb193e51ce05d1954668,
        0x19d5476134e69e577801df2d9222eac0255ed0096460d3949fdb0a2785b7a5a,
        0x19b84ee449747cafe228cf893c378de0223282ba5ff7a48b0405efce6aa9211,
        0xd94301572f92c29a1ba3cf0289237104441de12044054e20f12a8640a463a9,
        0x2827a5f36382b83cf3e567b5b4485ee04435d7ea30b0525672e6e205a4b4e26,
        0x3ea2e674894cee659d403603af607df024cfe79dd7da645e3fe2a903fca9787,
        0x44219ef861349f0c31f2c14df6ab2c90452098f7a778968d67341ed3984cafb,
        0x3a7fadfee64f5b7e6021ab7565278d402a39ab1788c1fdab3b1fe5d2da084d3,
        0x2fa49db5751eac625848bbc2bd8fd43043ce9749f09324d4342883c7ca6712c,
        0x14f1600699aaf61f65c0ee1a79e8e7e02ce4f9e7b6fe2374525bbeb81473847,
        0x44aa1b13f6adc083a2b4757e58f032702c50980db4a63ef4ef11e24009c89ba,
        0x40e8c388b95690521ab0edf5ffc56050114b85331620d0437a9c5915b7d9467,
        0x94923fa13bffd68e984f0cb99afd50008c0ff8c15e428c94224f041248dca5,
        0x29bfaabed8e4cfedd645f7a073a3305003e2006420cf83a7f861d4149eecfdb,
        0x32d7bfab41f87ce2473d2e5fcbc9f6202442ed36e7156a33ddee3d83f68098a,
        0x337a8e767377187553a5faeb1e5fd010432500804f1f0fdc070c166954f3676,
        0x4c6e6f4b87ddfb9d296b681b753586a044d2347fb9141d652d46def4f5cec5a,
        0x20095feb28265d3a16b5267f4f8de4200cebc75a1e035ffa190fc76051c9133,
        0x415442d58a67f43f5d41adaeee846a047de1d000d63c65d25a7ce597362851,
        0x13a66ab7c499d208a769a7576d805e501dfa289e5c5303f911ef8de2c5f86d7,
        0x16493fc1956d9f8189eba69fce5c48904b06e4cd7aac74497dc7ed55c442649,
        0x16105aa3084bd9b41b494ae72878,
        0x1757f18de73fd7912dd59832a1bfd704c713233e14f857fbde857d74194de2,
        0x4ba73b829444f8fb84393422e0cae2004c6c612cfd684ef441a50d45a87c01f,
        0x1676ca5608e64a73cac04c20e90f50001b34d1365fee88c110385e228617b,
        0x4c846e4a67b266f85a3699f6122406704ce62a0ab41fe1b398257832ea89fd5,
        0x2674119e0792f616da2673104213e0000808419048a42fcb7c30bd695f1b7,
        0x582e6f713df9b0caad7b1e91fd19704cd164c94f0f8444ab4809f8cf99219,
        0x5b583e4277f0fc3adb45737249226000c061296c22cb2f754ca7db7f3c421,
        0x1c0d4c96d4a1d7a76f8874ca1862d204cb7bb92e2484e43c138c4f5b08811a,
        0x4c9ad820210a8a2cd867d5457c9bd89002a9392935f0b6202ebcd171dca10a0,
        0x19ab5100d901bf590ad9e863b029c001b0d1d4e254c75ba117b607d4ef39f,
        0x4aced4d928d8cc8d36fc3bd8b08cee504ccfc0705a70f3bb2f15620c8a99f8b,
        0xa1eadcf1ff8556ffada3cf4514277000fba0a1177beb2d804e02913f713d2,
        0x571873dbf6fb8cd37ce8a9c1ef04bd752b303e872a5a995a17ce95b04a,
        0x89d2dd42cb859c3804883c2f0b0dd0007ea0224f8bdec6b3c4dfa41ccce8c,
        0x4c05cb6acd0d7e4065d12cea9feff8504bb0dbdc0744b959c468374693150df,
        0x4bfdc8f04ead6287e85132a11139d9f0010ee3dcf59aa65f0ba1d39a898e071,
        0xc526c4740021d17442f1621ea91220011bb7916338622f95be83c547730be,
        0x401a2d485a835d5768f936e62a04e001da73d936d8b3aa2998b55db4581a6,
        0x4c35e42ce9ed4d1f7fe0f1a46211dec04c82d92b55212fdb5ddb3529956ae38,
        0x4cd2f8b443cdecb43a66e2aac29afe0001b8caa9223b25d426d01942401b417,
        0x9b7a910c26331ae2961fbbfd7a0bc04bedbe78b3418b660ed9dd809382e68,
        0xc1f24efedff68890c8ba6addceff704aa39b7930594157709c06106266d46,
        0x143c2a0c0e42101ad9c163b5f800ec001308846c726f412d3603a06e5562fc,
        0x4344f3b9c47effdb8da5c68300f0a04c2912793d2bc302fadf2f89c610098,
        0x1cdf684871bdac106b76682f6f06a001b8c68dee3e6ff03bcc33fcf349f93,
        0x1e41429ae22767277f62f82429c16204cb152279071997ffaae575e653be60,
        0x4bc8ed94c1181fbcb0c39f993e9411104cee36cdc947495628d4c9d790c7df2,
        0x1054250566a755f119df8d948412c404c6124072d06bf117ce7fcb21466e89,
        0x4f10c6ba12c00662af4b07323c,
        0x4036f7e66a7cb3167f187fa1f4c3c9da4c536c1,
        0x932a3ef7705eeacb7c0bc23ea104f6e5c9fd5af8,
    ]
}

#[test]
fn test_e2e_falcon_512_ts_vector_verifies_on_verifier_and_account() {
    let verifier_class = declare("ChirontePqVerifier").unwrap().contract_class();
    let (verifier_addr, _) = verifier_class.deploy(@array![]).unwrap();
    let verifier = IPqVerifierDispatcher { contract_address: verifier_addr };

    let tx_hash: felt252 = 0x04a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde;
    let pq_pub_hash: felt252 = 0x576d7474d71ba00c94a7f7143182be30650b62a6ef631245314823c25163ef8;
    let sig = falcon_512_ts_vector_sig();

    assert(verifier.verify_pq_signature('falcon_512', pq_pub_hash, tx_hash, sig.span()), 'verifier failed');

    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let (account_addr, _) = account_class
        .deploy(@array![0, 'falcon_512', pq_pub_hash, verifier_addr.into()])
        .unwrap();
    let src6 = ISRC6Dispatcher { contract_address: account_addr };
    assert(src6.is_valid_signature(tx_hash, sig) == starknet::VALIDATED, 'account sig failed');

    let sig2 = falcon_512_ts_vector_sig();
    start_cheat_caller_address(account_addr, zero_addr());
    start_cheat_transaction_version_global(3);
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig2.span());
    assert(src6.__validate__(array![]) == starknet::VALIDATED, 'validate failed');
}

#[test]
fn test_e2e_hybrid_ts_vector_verifies_on_account() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let ecdsa_pub: felt252 = 0x1b4fc4a44546eecebc2339b6e6c5ddcbd3f3cdbc5fa23eab2bd800d831a1b2d;
    let pq_pub_hash: felt252 = 0x417117ae2890b5b3b6f49e4e8c6c8a99e22192946167649b7380c6fcc7405f7;
    let tx_hash: felt252 = 0x04a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde;

    let (account_addr, _) = account_class
        .deploy(@array![ecdsa_pub, 'hybrid_slh_dsa', pq_pub_hash, 0])
        .unwrap();
    let src6 = ISRC6Dispatcher { contract_address: account_addr };
    let sig = hybrid_ts_vector_sig();
    assert(src6.is_valid_signature(tx_hash, sig) == starknet::VALIDATED, 'hybrid sig failed');

    let sig2 = hybrid_ts_vector_sig();
    start_cheat_caller_address(account_addr, zero_addr());
    start_cheat_transaction_version_global(3);
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig2.span());
    assert(src6.__validate__(array![]) == starknet::VALIDATED, 'hybrid validate failed');
}

#[test]
fn test_bench_validate_ecdsa() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let ecdsa_pub: felt252 = 0x1b4fc4a44546eecebc2339b6e6c5ddcbd3f3cdbc5fa23eab2bd800d831a1b2d;
    let tx_hash: felt252 = 0x04a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde;
    let (account_addr, _) = account_class.deploy(@array![ecdsa_pub, 'ecdsa', 0, 0]).unwrap();
    let src6 = ISRC6Dispatcher { contract_address: account_addr };

    start_cheat_caller_address(account_addr, zero_addr());
    start_cheat_transaction_version_global(3);
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(
        array![
            0x473435454e9577069ec9e35091b73d8aae195f28cccce85e627aa3ba4927e03,
            0x700ec19195240e097c47edba25be59078d5ebc9128bc0e68dc2b46e3f07656d,
        ]
            .span(),
    );
    assert(src6.__validate__(array![]) == starknet::VALIDATED, 'ecdsa bench');
}

#[test]
fn test_bench_validate_falcon_512() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let pq_pub_hash: felt252 = 0x576d7474d71ba00c94a7f7143182be30650b62a6ef631245314823c25163ef8;
    let tx_hash: felt252 = 0x04a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde;
    let (account_addr, _) = account_class.deploy(@array![0, 'falcon_512', pq_pub_hash, 0]).unwrap();
    let src6 = ISRC6Dispatcher { contract_address: account_addr };
    let sig = falcon_512_ts_vector_sig();

    start_cheat_caller_address(account_addr, zero_addr());
    start_cheat_transaction_version_global(3);
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig.span());
    assert(src6.__validate__(array![]) == starknet::VALIDATED, 'falcon bench');
}

#[test]
fn test_bench_validate_hybrid_falcon_512() {
    let account_class = declare("ChirontePqAccount").unwrap().contract_class();
    let ecdsa_pub: felt252 = 0x1b4fc4a44546eecebc2339b6e6c5ddcbd3f3cdbc5fa23eab2bd800d831a1b2d;
    let pq_pub_hash: felt252 = 0x417117ae2890b5b3b6f49e4e8c6c8a99e22192946167649b7380c6fcc7405f7;
    let tx_hash: felt252 = 0x04a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde;
    let (account_addr, _) = account_class
        .deploy(@array![ecdsa_pub, 'hybrid_falcon_512', pq_pub_hash, 0])
        .unwrap();
    let src6 = ISRC6Dispatcher { contract_address: account_addr };
    let sig = hybrid_ts_vector_sig();

    start_cheat_caller_address(account_addr, zero_addr());
    start_cheat_transaction_version_global(3);
    start_cheat_transaction_hash_global(tx_hash);
    start_cheat_signature_global(sig.span());
    assert(src6.__validate__(array![]) == starknet::VALIDATED, 'hybrid bench');
}
