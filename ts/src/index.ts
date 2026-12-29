/**
 * Chironte Post-Quantum Signatures — Falcon-512 Client & Packing SDK
 *
 * Copyright (c) 2026 Chironte
 * SPDX-License-Identifier: MIT
 *
 * Implements deterministic HKDF-SHA256 Falcon-512 keypair derivation,
 * forward negacyclic NTT over Z_12289[x]/(x^512 + 1), and 29-felt / 60-felt
 * signature packing matching OpenZeppelin's `cairo-pq-verifiers`
 * (`Falcon512ShakeDirectVerifier`).
 */

import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { hash } from 'starknet';
import { falcon512 } from '@noble/post-quantum/falcon.js';

export type PqMode = 'hybrid_slh_dsa' | 'falcon_512';

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

const FALCON_Q = 12289;
const FALCON_N = 512;

function modQ(x: number): number {
  const r = x % FALCON_Q;
  return r < 0 ? r + FALCON_Q : r;
}

function bitReverse(val: number, bits: number): number {
  let out = 0;
  let v = val;
  for (let i = 0; i < bits; i++) {
    out = (out << 1) | (v & 1);
    v >>= 1;
  }
  return out;
}

/**
 * Packs 512 coefficients in [0, 12289) into the canonical 29-felt layout
 * consumed by OpenZeppelin's `cairo-pq-verifiers` (`crates/falcon_512/src/packing.cairo`).
 */
export function packFalcon512CoeffsTo29Felts(coeffs: number[]): string[] {
  if (coeffs.length !== FALCON_N) {
    throw new Error(`Expected 512 Falcon coefficients, got ${coeffs.length}`);
  }
  const qBig = BigInt(FALCON_Q);
  const packHalf = (chunk: number[]): bigint => {
    let acc = 0n;
    for (let i = chunk.length - 1; i >= 0; i--) {
      const c = chunk[i];
      if (!Number.isInteger(c) || c < 0 || c >= FALCON_Q) {
        throw new Error(`Falcon coefficient out of [0, Q): ${c}`);
      }
      acc = acc * qBig + BigInt(c);
    }
    return acc;
  };

  const felts: string[] = [];
  for (let j = 0; j < 28; j++) {
    const lo = packHalf(coeffs.slice(18 * j, 18 * j + 9));
    const hi = packHalf(coeffs.slice(18 * j + 9, 18 * j + 18));
    felts.push(`0x${(lo + (hi << 128n)).toString(16)}`);
  }
  felts.push(`0x${packHalf(coeffs.slice(504, 512)).toString(16)}`);
  return felts;
}

function sqrtModQ(a: number): number {
  const target = modQ(a);
  for (let x = 1; x <= (FALCON_Q - 1) / 2; x++) {
    if ((x * x) % FALCON_Q === target) return x;
  }
  throw new Error(`No square root mod ${FALCON_Q} for ${target}`);
}

const FALCON_MERGE_ROOTS: number[][] = (() => {
  const tables: number[][] = [[1479]];
  for (let level = 1; level < 9; level++) {
    const prev = tables[level - 1];
    const next: number[] = [];
    for (let i = 0; i < prev.length; i++) {
      next.push(sqrtModQ(prev[i]));
      next.push(sqrtModQ(FALCON_Q - prev[i]));
    }
    tables.push(next);
  }
  return tables;
})();

/**
 * Forward negacyclic NTT over Z_12289[x]/(x^512 + 1) matching `pqbench_ntt::falcon512`.
 */
export function nttFalcon512(coeffs: number[]): number[] {
  if (coeffs.length !== FALCON_N) {
    throw new Error(`Expected 512 coefficients for NTT, got ${coeffs.length}`);
  }
  const r0 = FALCON_MERGE_ROOTS[0][0];
  let cur = new Array<number>(FALCON_N);
  for (let i = 0; i < FALCON_N; i += 2) {
    const x0 = modQ(coeffs[bitReverse(i, 9)]);
    const x1 = modQ(coeffs[bitReverse(i + 1, 9)]);
    const t = (r0 * x1) % FALCON_Q;
    cur[i] = modQ(x0 + t);
    cur[i + 1] = modQ(x0 - t);
  }
  for (let level = 1; level < 9; level++) {
    const h = 1 << level;
    const size = 2 * h;
    const roots = FALCON_MERGE_ROOTS[level];
    const next = new Array<number>(FALCON_N);
    for (let b = 0; b < FALCON_N; b += size) {
      for (let j = 0; j < h; j++) {
        const x0 = cur[b + j];
        const x1 = cur[b + h + j];
        const t = (roots[j] * x1) % FALCON_Q;
        next[b + 2 * j] = modQ(x0 + t);
        next[b + 2 * j + 1] = modQ(x0 - t);
      }
    }
    cur = next;
  }
  return cur;
}

/**
 * Decodes `@noble/post-quantum` Falcon-512 public key (1B header 0x09 + 896B 14-bit MSB coeffs)
 * into 512 coefficients in [0, 12289).
 */
export function decodeNobleFalconPublicKey(publicKey: Uint8Array): number[] {
  if (publicKey.length !== 897 || publicKey[0] !== 0x09) {
    throw new Error(`Invalid Falcon-512 public key format (len=${publicKey.length}, hdr=0x${(publicKey[0] ?? 0).toString(16)})`);
  }
  const coeffs = new Array<number>(FALCON_N);
  let buf = 0;
  let bufLen = 0;
  let pos = 1;
  for (let i = 0; i < FALCON_N; i++) {
    while (bufLen < 14) {
      buf = (buf << 8) | publicKey[pos++];
      bufLen += 8;
    }
    bufLen -= 14;
    const c = (buf >>> bufLen) & 0x3fff;
    buf &= (1 << bufLen) - 1;
    if (c >= FALCON_Q) {
      throw new Error(`Falcon public key coeff out of range: ${c}`);
    }
    coeffs[i] = c;
  }
  return coeffs;
}

/**
 * Decodes `@noble/post-quantum` detached Falcon-512 signature (`0x39 || 40B salt || compressed s1`)
 * into `{ salt, s1ModQ }` with 512 coefficients in [0, 12289).
 */
export function decodeNobleFalconSignature(sig: Uint8Array): {
  salt: Uint8Array;
  s1ModQ: number[];
} {
  if (sig.length < 43 || sig[0] !== 0x39) {
    throw new Error(`Invalid Falcon-512 signature format (len=${sig.length}, hdr=0x${(sig[0] ?? 0).toString(16)})`);
  }
  const salt = sig.slice(1, 41);
  const comp = sig.subarray(41);
  const s1ModQ = new Array<number>(FALCON_N);
  let buf = 0;
  let bufLen = 0;
  let pos = 0;
  const readBits = (n: number): number => {
    while (bufLen < n && pos < comp.length) {
      buf = (buf << 8) | comp[pos++];
      bufLen += 8;
    }
    if (bufLen < n) {
      throw new Error('Truncated Falcon compressed signature');
    }
    bufLen -= n;
    const val = (buf >>> bufLen) & ((1 << n) - 1);
    buf &= (1 << bufLen) - 1;
    return val;
  };
  for (let i = 0; i < FALCON_N; i++) {
    const sign = readBits(1);
    const low = readBits(7);
    let high = 0;
    while (readBits(1) === 0) {
      high++;
    }
    const mag = low | (high << 7);
    const signed = sign ? -mag : mag;
    s1ModQ[i] = modQ(signed);
  }
  return { salt, s1ModQ };
}

function bytes20LeToFeltHex(bytes20: Uint8Array): string {
  let acc = 0n;
  for (let i = 19; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(bytes20[i]);
  }
  return `0x${acc.toString(16)}`;
}

/**
 * Computes the on-chain Poseidon hash of the 29-felt packed NTT Falcon-512 public key,
 * matching `poseidon_hash_span(pub_key)` in `ChirontePqVerifier`.
 */
export function computePqPublicKeyHash(publicKey: Uint8Array): string {
  const h = decodeNobleFalconPublicKey(publicKey);
  const hNtt = nttFalcon512(h);
  const pubKey29Felts = packFalcon512CoeffsTo29Felts(hNtt);
  return hash.computePoseidonHashOnElements(pubKey29Felts);
}

/**
 * Deterministically derives a Falcon-512 Post-Quantum keypair from a master key
 * using HKDF-SHA256 with domain separation.
 * Both `hybrid_slh_dsa` (legacy ABI identifier for ECDSA + Falcon-512) and `falcon_512`
 * derive Falcon-512 keys matching `ChirontePqAccount`'s in-contract verifier.
 */
export function derivePqKeyPair(
  masterPrivateKey: string,
  accountIndex: number,
  mode: PqMode
): {
  mode: PqMode;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyHex: string;
  publicKeyHash: string;
} {
  const cleanHex = masterPrivateKey.startsWith('0x') ? masterPrivateKey.slice(2) : masterPrivateKey;
  const masterBytes = hexToBytes(cleanHex.padStart(64, '0'));
  const domain = mode === 'hybrid_slh_dsa' ? 'chironte:pq:hybrid-falcon512:v1' : 'chironte:pq:falcon512:v1';
  const info = new TextEncoder().encode(`${domain}:${accountIndex}`);
  const seed = hkdf(sha256, masterBytes, undefined, info, 48);
  const keys = falcon512.keygen(seed);
  return {
    mode,
    publicKey: keys.publicKey,
    secretKey: keys.secretKey,
    publicKeyHex: bytesToHex(keys.publicKey),
    publicKeyHash: computePqPublicKeyHash(keys.publicKey),
  };
}

/**
 * Signs a Starknet transaction/message hash with the derived Falcon-512 secret key
 * and returns the 60-felt layout expected by `verify_falcon_512_direct`:
 * `[29 packed NTT public_key felts || 29 packed s1 felts || salt_a (20B LE) || salt_b (20B LE)]`.
 */
export function signPostQuantumHash(
  masterPrivateKey: string,
  accountIndex: number,
  mode: PqMode,
  messageHashHex: string
): string[] {
  const { publicKey, secretKey } = derivePqKeyPair(masterPrivateKey, accountIndex, mode);
  const cleanMsg = messageHashHex.startsWith('0x') ? messageHashHex.slice(2) : messageHashHex;
  const msgBe32 = hexToBytes(cleanMsg.padStart(64, '0'));
  // `hash_to_point_shake_512` in Cairo absorbs `salt || message_hash.to_bytes(32, "little")`
  const msgLe32 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    msgLe32[i] = msgBe32[31 - i];
  }
  const sigBytes = falcon512.sign(msgLe32, secretKey);
  const { salt, s1ModQ } = decodeNobleFalconSignature(sigBytes);
  const pubKey29Felts = packFalcon512CoeffsTo29Felts(nttFalcon512(decodeNobleFalconPublicKey(publicKey)));
  const s1_29Felts = packFalcon512CoeffsTo29Felts(s1ModQ);
  const saltA = bytes20LeToFeltHex(salt.subarray(0, 20));
  const saltB = bytes20LeToFeltHex(salt.subarray(20, 40));
  return [...pubKey29Felts, ...s1_29Felts, saltA, saltB];
}
