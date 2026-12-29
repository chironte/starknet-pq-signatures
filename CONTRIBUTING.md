# Contributing

Thank you for your interest in **Starknet Post-Quantum Signatures**.

## Development Requirements

- **Cairo (`contracts/`):** `scarb 2.22.0`, `snforge 0.65.0`
- **TypeScript (`ts/`):** Node.js `>= 22`

## Running Tests

```bash
# Cairo contracts & E2E cryptographic verification
cd contracts && scarb build && snforge test

# TypeScript key derivation & Falcon-512 packing SDK
cd ../ts && npm ci && npm test
```

## Pull Request Guidelines

1. Preserve `MIT` licensing (`Copyright (c) 2026 Chironte`) and third-party attributions in `NOTICE`.
2. Any changes to NTT/packing or signature layout must preserve end-to-end cryptographic test vector verification between `ts/` and `contracts/`.
3. Never commit private keys, mnemonics, or internal infrastructure endpoints.
