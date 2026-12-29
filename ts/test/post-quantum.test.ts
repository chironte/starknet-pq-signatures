import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { hash } from 'starknet';
import {
  derivePqKeyPair,
  signPostQuantumHash,
  computePqPublicKeyHash,
} from '../src/index.ts';

describe('Post-Quantum Deterministic Key Derivation & Signing', () => {
  const masterKey = '0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const sampleTxHash = '0x04a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde';

  test('derives deterministic Falcon-512 keypairs for hybrid and pure PQ modes', () => {
    const hyb0a = derivePqKeyPair(masterKey, 0, 'hybrid_slh_dsa');
    const hyb0b = derivePqKeyPair(masterKey, 0, 'hybrid_slh_dsa');
    const hyb1 = derivePqKeyPair(masterKey, 1, 'hybrid_slh_dsa');

    assert.equal(hyb0a.publicKeyHex, hyb0b.publicKeyHex);
    assert.equal(hyb0a.publicKeyHash, hyb0b.publicKeyHash);
    assert.notEqual(hyb0a.publicKeyHex, hyb1.publicKeyHex);
    assert.ok(hyb0a.publicKeyHash.startsWith('0x'));

    const fal0a = derivePqKeyPair(masterKey, 0, 'falcon_512');
    const fal0b = derivePqKeyPair(masterKey, 0, 'falcon_512');
    assert.equal(fal0a.publicKeyHex, fal0b.publicKeyHex);
    assert.notEqual(fal0a.publicKeyHex, hyb0a.publicKeyHex);
    assert.equal(computePqPublicKeyHash(hyb0a.publicKey), hyb0a.publicKeyHash);
  });

  test('signs Starknet message hash in 60-felt Falcon512ShakeDirectVerifier layout', () => {
    for (const mode of ['hybrid_slh_dsa', 'falcon_512'] as const) {
      const keys = derivePqKeyPair(masterKey, 0, mode);
      const felts = signPostQuantumHash(masterKey, 0, mode, sampleTxHash);
      assert.equal(felts.length, 60);
      for (const f of felts) {
        assert.match(f, /^0x[0-9a-f]+$/i);
      }
      const pubKey29 = felts.slice(0, 29);
      assert.equal(BigInt(hash.computePoseidonHashOnElements(pubKey29)), BigInt(keys.publicKeyHash));
    }
  });
});
