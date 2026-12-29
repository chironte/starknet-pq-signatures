# Starknet Post-Quantum Signatures (`chironte/starknet-pq-signatures`)

Post-Quantum **Falcon-512** account contract, on-chain verifier, and TypeScript client/packing SDK for Starknet, enabling hybrid (`ECDSA + Falcon-512`) and pure post-quantum (`Falcon-512`) Account Abstraction validation.

## Purpose & Ecosystem Contribution

Standard Starknet accounts rely exclusively on STARK-curve ECDSA, which is vulnerable to Shor's algorithm on future fault-tolerant quantum computers. **Starknet Post-Quantum Signatures** pairs OpenZeppelin's Cairo Falcon-512 verifier (`cairo-pq-verifiers`) with a deterministic TypeScript client SDK that handles key derivation, negacyclic NTT transformation, and 60-felt signature packing so Starknet wallets can validate Falcon-512 signatures on-chain.

## Architecture

### 1. Cairo Contracts (`contracts/`)
- **`contracts/src/pq_account.cairo` (`ChirontePqAccount`):** `ISRC6` / `ISRC5` upgradeable account contract supporting:
  - `MODE_ECDSA` (`'ecdsa'`): standard 2-felt STARK-curve ECDSA.
  - `MODE_FALCON_512` (`'falcon_512'`): pure Falcon-512 verification (60 felts).
  - `MODE_HYBRID_FALCON_512` / `MODE_HYBRID_SLH_DSA` (`'hybrid_falcon_512'` / `'hybrid_slh_dsa'`): hybrid `2 + 60 = 62`-felt verification requiring both ECDSA and Falcon-512 signatures to pass.
  - Self-only rotation (`set_pq_config`, `set_ecdsa_public_key`) and `INVOKE` v0 rejection.
- **`contracts/src/pq_verifier.cairo` (`ChirontePqVerifier` & `verify_falcon_512_direct`):**
  - Enforces the 60-felt layout `[29 packed NTT public_key felts || 29 packed s1 felts || salt_a (20B LE) || salt_b (20B LE)]`.
  - Verifies `poseidon_hash_span(pub_key) == pq_pub_hash` before delegating to `pqbench_falcon_512::Falcon512ShakeDirectVerifier::verify`.

### 2. TypeScript Client SDK (`ts/`)
- **`ts/src/index.ts`:**
  - `derivePqKeyPair`: Deterministic HKDF-SHA256 derivation (`48`-byte seed) with mode-separated domain strings (`chironte:pq:hybrid-falcon512:v1` / `chironte:pq:falcon512:v1`).
  - `nttFalcon512` & `packFalcon512CoeffsTo29Felts`: Forward negacyclic NTT over $\mathbb{Z}_{12289}[x]/(x^{512}+1)$ and 9-coefficients-per-half-felt packing (`18` coefficients per felt across 28 felts + `8` coefficients in the 29th felt).
  - `signPostQuantumHash`: Signs little-endian 32-byte Starknet message hashes with `@noble/post-quantum` Falcon-512 and emits the exact 60-felt calldata expected by `ChirontePqVerifier`.

## Algorithms, Standards & Dependencies

- **Post-Quantum Signature:** Falcon-512 ($N = 512$, $Q = 12289$) with SHAKE-512 hash-to-point.
- **Key Derivation:** HKDF-SHA256 (`@noble/hashes`).
- **On-Chain Public Key Commitment:** Starknet Poseidon (`poseidon_hash_span` over 29 packed NTT felts).
- **Cairo Dependencies:** `starknet 2.11.4`, `openzeppelin_account/introspection/upgrades 1.0.0`, `pqbench_falcon_512` & `pqbench_interface` (`OpenZeppelin/cairo-pq-verifiers` rev `bece5c07`), `snforge_std 0.65.0`.
- **TypeScript Dependencies:** `@noble/post-quantum ^0.6.1`, `@noble/hashes ^1.7.1`, `starknet ^8.5.0`.

## Installation, Build & Tests

### Cairo Contracts (`contracts/`)
```bash
cd contracts
scarb build
snforge test
```

### TypeScript SDK (`ts/`)
```bash
cd ts
npm install
npm test
```

## Integration Example

```ts
import { derivePqKeyPair, signPostQuantumHash } from '@chironte/starknet-pq-signatures';

const masterKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const txHash = '0x04a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde';

const kp = derivePqKeyPair(masterKey, 0, 'falcon_512');
const pqSignatureFelts = signPostQuantumHash(masterKey, 0, 'falcon_512', txHash);
// kp.publicKeyHash -> stored on-chain in ChirontePqAccount
// pqSignatureFelts -> 60 felts passed in transaction signature (or [r, s, ...pqSignatureFelts] for hybrid)
```

## Deployed Contracts (Starknet Sepolia)

- **`ChirontePqAccount` Class Hash (Sepolia):**
  - Class Hash: `0x01a544c42788ec689ed50428fb6c64cd6f50d593da55cb7c46e52a3274abbe87`
  - Explorer: https://sepolia.voyager.online/class/0x01a544c42788ec689ed50428fb6c64cd6f50d593da55cb7c46e52a3274abbe87
- **`ChirontePqVerifier` Contract (Sepolia):**
  - Address: `0x0737ca35a90611c4d43cf579ba9d743d7325b1135b62614640a5b1faa6c2459e`
  - Explorer: https://sepolia.voyager.online/contract/0x0737ca35a90611c4d43cf579ba9d743d7325b1135b62614640a5b1faa6c2459e
- **Mainnet:** Not yet deployed.

## Test Results

- **Cairo (`snforge test`, `snforge 0.65.0`, `scarb 2.22.0`):** **`12 passed, 0 failed, 0 ignored`** (`contracts/tests/test_pq_account.cairo`: self-only config rotation, `INVOKE` v0 rejection, ECDSA malleability rejection, malformed/invalid Falcon-512 signature rejection, hybrid & Falcon mode execution paths).
- **TypeScript (`node --test`):** **`2 passed, 0 failed`** (`ts/test/post-quantum.test.ts`: deterministic HKDF keypair derivation and 60-felt Poseidon-matched signature layout).

## Known Limitations & Development Status

- **Legacy ABI identifier:** `MODE_HYBRID_SLH_DSA` (`'hybrid_slh_dsa'`) is retained solely for ABI compatibility with existing clients; both hybrid modes execute **ECDSA + Falcon-512**, not SLH-DSA.
- **Verification cost:** On-chain Falcon-512 verification in Cairo consumes significantly more L2 gas than STARK-curve ECDSA; full Mainnet gas benchmarking is pending.
- **Status:** Experimental; deployed on Starknet Sepolia only.

## Security Considerations

- **No formal third-party security audit has been performed** on `ChirontePqAccount`, `ChirontePqVerifier`, or `@chironte/starknet-pq-signatures`.
- `derivePqKeyPair` relies on the secrecy of the caller-supplied master key; keys must remain strictly client-side.

## License

Licensed under the **MIT License** ([LICENSE](LICENSE)). See [NOTICE](NOTICE) for third-party attributions.
