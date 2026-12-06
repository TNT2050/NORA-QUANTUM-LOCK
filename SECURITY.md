# Security policy

## Trust boundaries

- Cryptographic operations and key material belong to the security core.
- AI Sentinel is advisory monitoring only. It cannot override cryptographic validation,
  select weaker algorithms, or access plaintext keys.
- Network security should use standard TLS 1.3 implementations and vetted post-quantum
  support. Do not deploy a bespoke cryptographic protocol.

## Current status

This is an early development scaffold, not a certified application. The file encryption
code has not yet been independently audited or penetration-tested.

## Vulnerability reporting

Do not publish exploit details, credentials, private keys, or user data in public issues.
Use GitHub private vulnerability reporting if enabled for this repository.
