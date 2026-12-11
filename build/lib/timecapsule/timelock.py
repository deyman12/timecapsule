"""Timelock encryption: messages that open later.

Rivest-Shamir-Wagner puzzles encrypt to the future:
the key is hidden behind T sequential squarings in an
RSA group. The encryptor, knowing the factorization,
computes the shortcut exponent 2^T mod phi(N) instantly;
everyone else must grind through T squarings that
cannot be parallelized. drand-based tlock replaces the
puzzle with threshold BLS beacons, but the RSW original
needs no trusted party - only the assumption that
nobody factors N or squares much faster than you.
"""
import hashlib

from timecapsule._chacha import aead_decrypt, aead_encrypt


def timelock_encrypt(p: int, q: int, steps: int,
                     plaintext: bytes, base: int = 2):
    modulus = p * q
    phi = (p - 1) * (q - 1)
    exponent = pow(2, steps, phi)
    secret = pow(base, exponent, modulus)
    key = hashlib.sha256(
        secret.to_bytes((modulus.bit_length() + 7) // 8, "big")).digest()
    ciphertext, tag = aead_encrypt(
        key, b"\x00" * 12, plaintext)
    return {"modulus": modulus, "base": base,
            "steps": steps, "ciphertext": ciphertext,
            "tag": tag}


def timelock_decrypt(puzzle: dict):
    """The slow way: T sequential squarings."""
    value = puzzle["base"]
    for _ in range(puzzle["steps"]):
        value = value * value % puzzle["modulus"]
    key = hashlib.sha256(
        value.to_bytes((puzzle["modulus"].bit_length() + 7) // 8, "big")).digest()
    return aead_decrypt(key, b"\x00" * 12,
                        puzzle["ciphertext"],
                        puzzle["tag"])


def timelock_demo() -> dict:
    p, q = 2 ** 127 - 1, 2 ** 107 - 1
    puzzle = timelock_encrypt(
        p, q, 50000, b"open in the future")
    opened = timelock_decrypt(puzzle)
    # stopping early gives the wrong key
    early = dict(puzzle, steps=49999)
    early_result = timelock_decrypt(early)
    return {
        "steps": 50000,
        "opens_after_work": opened == b"open in the future",
        "early_attempt_fails": early_result is None,
    }
