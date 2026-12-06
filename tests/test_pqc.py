import pytest

from nora_quantum_lock.pqc import (
    MLDSA65_PUBLIC_KEY_BYTES,
    MLKEM768_PUBLIC_KEY_BYTES,
    PQCInputError,
    encapsulate_kem,
    verify_message,
)


def test_kem_rejects_short_public_key_before_provider_load():
    with pytest.raises(PQCInputError):
        encapsulate_kem(b"")


def test_kem_rejects_wrong_length_public_key():
    with pytest.raises(PQCInputError):
        encapsulate_kem(b"\x01" * (MLKEM768_PUBLIC_KEY_BYTES - 1))


def test_signature_verifier_rejects_short_public_key():
    with pytest.raises(PQCInputError):
        verify_message(b"message", b"sig", b"")


def test_signature_verifier_rejects_overlong_signature():
    with pytest.raises(PQCInputError):
        verify_message(
            b"message",
            b"x" * 3310,
            b"\x01" * MLDSA65_PUBLIC_KEY_BYTES,
        )
