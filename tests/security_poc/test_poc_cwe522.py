import hashlib
import os


def weak_hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def strong_hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)
    return f"{salt.hex()}:{dk.hex()}"


def test_poc_cwe522_unsalted_md5_allows_rainbow_table_lookup():
    h1 = weak_hash_password("senha123")
    h2 = weak_hash_password("senha123")
    assert h1 == h2
    assert h1 == "e7d80ffeefa212b7c5c55700e4f7193e"


def test_poc_cwe522_pbkdf2_produces_unique_salted_hashes():
    h1 = strong_hash_password("senha123")
    h2 = strong_hash_password("senha123")
    assert h1 != h2
