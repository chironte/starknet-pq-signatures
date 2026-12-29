# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Starknet Post-Quantum Signatures** (`ChirontePqAccount`, `ChirontePqVerifier`, or `@chironte/starknet-pq-signatures`), especially any issue affecting Falcon-512 signature validation, ECDSA/PQ hybrid bypass, key derivation, or account upgrade/rotation controls:

- **Do not** open a public GitHub issue with exploit details.
- Report privately to **security@chironte.com** with reproduction steps or a minimal test vector.

## Audit Status

- Static/skill-based Cairo security checks were run during development, alongside end-to-end TypeScript-to-Cairo cryptographic verification tests.
- **No formal third-party human security audit has been completed.** Treat this implementation as experimental before securing high-value Mainnet accounts.
