import pytest
from app import encrypt_bytes, decrypt_bytes

def test_encrypt_decrypt_round_trip():
    original = b"SecureVault test content"
    encrypted = encrypt_bytes(original, "sample.txt", "a-long-test-passphrase")
    recovered, filename = decrypt_bytes(encrypted, "a-long-test-passphrase")
    assert recovered == original
    assert filename == "sample.txt"

def test_wrong_password_fails():
    encrypted = encrypt_bytes(b"secret", "secret.txt", "correct-passphrase")
    with pytest.raises(ValueError):
        decrypt_bytes(encrypted, "incorrect-passphrase")

def test_tampering_fails():
    encrypted = bytearray(encrypt_bytes(b"secret", "secret.txt", "correct-passphrase"))
    encrypted[-1] ^= 1
    with pytest.raises(ValueError):
        decrypt_bytes(bytes(encrypted), "correct-passphrase")

def test_each_encryption_is_unique():
    first = encrypt_bytes(b"same", "same.txt", "correct-passphrase")
    second = encrypt_bytes(b"same", "same.txt", "correct-passphrase")
    assert first != second
