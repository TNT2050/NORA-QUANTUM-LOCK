"""Post-quantum adapters for ML-KEM-768 and ML-DSA-65.

Uses the Open Quantum Safe liboqs-python binding. This is an integration
adapter, not a bespoke cryptographic implementation. Deploy only with a
patched, reviewed liboqs/liboqs-python build.
"""
from __future__ import annotations

from dataclasses import dataclass

KEM_ALGORITHM = "ML-KEM-768"
SIGNATURE_ALGORITHM = "ML-DSA-65"

# Sizes from the standardized parameter sets. Validate before calling native
# code: malformed public keys must never be passed through to the provider.
MLKEM768_PUBLIC_KEY_BYTES = 1184
MLKEM768_CIPHERTEXT_BYTES = 1088
SHARED_SECRET_BYTES = 32
MLDSA65_PUBLIC_KEY_BYTES = 1952
MLDSA65_MAX_SIGNATURE_BYTES = 3309


class PQCUnavailableError(RuntimeError):
    """Raised when the optional post-quantum provider is unavailable."""


class PQCInputError(ValueError):
    """Raised when a post-quantum input has an invalid shape."""


@dataclass(frozen=True)
class KEMKeyPair:
    public_key: bytes
    secret_key: bytes


@dataclass(frozen=True)
class KEMEncapsulation:
    ciphertext: bytes
    shared_secret: bytes


@dataclass(frozen=True)
class SignatureKeyPair:
    public_key: bytes
    secret_key: bytes


def _load_oqs():
    try:
        import oqs  # type: ignore[import-not-found]
    except ImportError as exc:
        raise PQCUnavailableError(
            "Post-quantum provider missing. Install and configure a patched "
            "Open Quantum Safe liboqs + liboqs-python build (0.16.0.2 or newer)."
        ) from exc
    return oqs


def generate_kem_keypair() -> KEMKeyPair:
    """Generate an ML-KEM-768 keypair using the configured OQS provider."""
    oqs = _load_oqs()
    if KEM_ALGORITHM not in oqs.get_enabled_kem_mechanisms():
        raise PQCUnavailableError(f"{KEM_ALGORITHM} is not enabled in liboqs.")
    with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()
    if len(public_key) != MLKEM768_PUBLIC_KEY_BYTES or not secret_key:
        raise PQCUnavailableError("Provider returned an invalid ML-KEM-768 keypair.")
    return KEMKeyPair(bytes(public_key), bytes(secret_key))


def encapsulate_kem(public_key: bytes) -> KEMEncapsulation:
    """Encapsulate to a validated ML-KEM-768 public key."""
    if not isinstance(public_key, bytes) or len(public_key) != MLKEM768_PUBLIC_KEY_BYTES:
        raise PQCInputError("ML-KEM-768 public key must be exactly 1184 bytes.")
    oqs = _load_oqs()
    if KEM_ALGORITHM not in oqs.get_enabled_kem_mechanisms():
        raise PQCUnavailableError(f"{KEM_ALGORITHM} is not enabled in liboqs.")
    with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)
    if len(ciphertext) != MLKEM768_CIPHERTEXT_BYTES or len(shared_secret) != SHARED_SECRET_BYTES:
        raise PQCUnavailableError("Provider returned invalid ML-KEM-768 output.")
    return KEMEncapsulation(bytes(ciphertext), bytes(shared_secret))


def decapsulate_kem(ciphertext: bytes, secret_key: bytes) -> bytes:
    """Decapsulate an ML-KEM-768 ciphertext with the supplied secret key."""
    if not isinstance(ciphertext, bytes) or len(ciphertext) != MLKEM768_CIPHERTEXT_BYTES:
        raise PQCInputError("ML-KEM-768 ciphertext must be exactly 1088 bytes.")
    if not isinstance(secret_key, bytes) or not secret_key:
        raise PQCInputError("ML-KEM-768 secret key must be non-empty bytes.")
    oqs = _load_oqs()
    if KEM_ALGORITHM not in oqs.get_enabled_kem_mechanisms():
        raise PQCUnavailableError(f"{KEM_ALGORITHM} is not enabled in liboqs.")
    with oqs.KeyEncapsulation(KEM_ALGORITHM, secret_key=secret_key) as kem:
        shared_secret = kem.decap_secret(ciphertext)
    if len(shared_secret) != SHARED_SECRET_BYTES:
        raise PQCUnavailableError("Provider returned an invalid ML-KEM shared secret.")
    return bytes(shared_secret)


def generate_signature_keypair() -> SignatureKeyPair:
    """Generate an ML-DSA-65 keypair using the configured OQS provider."""
    oqs = _load_oqs()
    if SIGNATURE_ALGORITHM not in oqs.get_enabled_sig_mechanisms():
        raise PQCUnavailableError(f"{SIGNATURE_ALGORITHM} is not enabled in liboqs.")
    with oqs.Signature(SIGNATURE_ALGORITHM) as signer:
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()
    if len(public_key) != MLDSA65_PUBLIC_KEY_BYTES or not secret_key:
        raise PQCUnavailableError("Provider returned an invalid ML-DSA-65 keypair.")
    return SignatureKeyPair(bytes(public_key), bytes(secret_key))


def sign_message(message: bytes, secret_key: bytes) -> bytes:
    """Sign bytes with an ML-DSA-65 secret key."""
    if not isinstance(message, bytes):
        raise PQCInputError("Message must be bytes.")
    if not isinstance(secret_key, bytes) or not secret_key:
        raise PQCInputError("ML-DSA-65 secret key must be non-empty bytes.")
    oqs = _load_oqs()
    if SIGNATURE_ALGORITHM not in oqs.get_enabled_sig_mechanisms():
        raise PQCUnavailableError(f"{SIGNATURE_ALGORITHM} is not enabled in liboqs.")
    with oqs.Signature(SIGNATURE_ALGORITHM, secret_key=secret_key) as signer:
        signature = signer.sign(message)
    if not signature or len(signature) > MLDSA65_MAX_SIGNATURE_BYTES:
        raise PQCUnavailableError("Provider returned an invalid ML-DSA-65 signature.")
    return bytes(signature)


def verify_message(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verify an ML-DSA-65 signature; malformed keys fail closed."""
    if not isinstance(message, bytes):
        raise PQCInputError("Message must be bytes.")
    if not isinstance(public_key, bytes) or len(public_key) != MLDSA65_PUBLIC_KEY_BYTES:
        raise PQCInputError("ML-DSA-65 public key must be exactly 1952 bytes.")
    if not isinstance(signature, bytes) or not 1 <= len(signature) <= MLDSA65_MAX_SIGNATURE_BYTES:
        raise PQCInputError("ML-DSA-65 signature length is invalid.")
    oqs = _load_oqs()
    if SIGNATURE_ALGORITHM not in oqs.get_enabled_sig_mechanisms():
        raise PQCUnavailableError(f"{SIGNATURE_ALGORITHM} is not enabled in liboqs.")
    with oqs.Signature(SIGNATURE_ALGORITHM) as verifier:
        return bool(verifier.verify(message, signature, public_key))
