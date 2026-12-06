import pytest

from nora_quantum_lock.file_crypto import NQLDecryptionError, decrypt_bytes, encrypt_bytes


def test_round_trip_empty_payload():
    blob = encrypt_bytes(b"", "correct horse battery staple")
    assert decrypt_bytes(blob, "correct horse battery staple") == b""


def test_round_trip_binary_payload():
    original = bytes(range(256)) * 4
    blob = encrypt_bytes(original, "a sufficiently long passphrase")
    assert decrypt_bytes(blob, "a sufficiently long passphrase") == original


def test_wrong_password_is_rejected():
    blob = encrypt_bytes(b"private data", "right password")
    with pytest.raises(NQLDecryptionError):
        decrypt_bytes(blob, "wrong password")


def test_tampering_is_rejected():
    blob = bytearray(encrypt_bytes(b"private data", "right password"))
    blob[-1] ^= 1
    with pytest.raises(NQLDecryptionError):
        decrypt_bytes(bytes(blob), "right password")


def test_truncated_envelope_is_rejected():
    with pytest.raises(NQLDecryptionError):
        decrypt_bytes(b"\x00\x00", "password")
