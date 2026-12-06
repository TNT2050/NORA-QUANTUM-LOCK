# NORA QUANTUM LOCK (NQL)

A security project with three coordinated products sharing one audited cryptographic core:

1. **NORA Secure Software** — local file encryption and protected storage.
2. **NORA Quantum Network** — secure communications using standardized post-quantum cryptography.
3. **NORA AI Sentinel** — security monitoring, anomaly detection, and audit alerts.

## Security principles

- Use established, reviewed standards; never invent cryptographic primitives.
- Authenticated encryption: AES-256-GCM.
- Password key derivation: scrypt; key derivation for protocol keys: HKDF-SHA-384.
- Post-quantum roadmap: ML-KEM (FIPS 203) and ML-DSA (FIPS 204), through a maintained, audited provider.
- AI Sentinel is outside the cryptographic trust boundary and cannot approve, alter, or weaken cryptographic decisions.
- Missing cryptographic providers must fail closed; never silently downgrade.

## Current milestone

**0.2 — PQC provider adapter scaffold.** This is an early development starting point, not a certified product. Do not use it to protect production or irreplaceable data until independent review and security testing are complete.

## Development

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pytest
```

## Roadmap

- [x] Define product scope and security boundaries.
- [ ] Implement and test authenticated file encryption.
- [ ] Review key lifecycle and secret handling.
- [x] Add guarded ML-KEM-768 / ML-DSA-65 provider adapter (runtime provider setup and tests still required).
- [ ] Build networking on standard TLS 1.3 infrastructure.
- [ ] Add AI Sentinel monitoring without cryptographic authority.
- [ ] Independent security review, fuzzing, and penetration testing.

See [post-quantum provider setup](docs/POST_QUANTUM_PROVIDER.md).\n\nNever publish secrets, private keys, recovery phrases, or customer data in issues.
