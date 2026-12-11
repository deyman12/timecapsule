"""TimeCapsule CLI: seal now, open after sequential work.

RSW timelock: the key hides behind T sequential
squarings modulo a fresh RSA modulus whose factors
are destroyed after sealing. Parallel hardware does
not help; only faster squaring does. Calibration is
approximate - treat the delay as an order of
magnitude, not a clock.
"""
import argparse
import base64
import json
import secrets
import sys
import time

from timecapsule.timelock import (timelock_decrypt,
                                  timelock_encrypt)


def _is_probable_prime(n: int, rounds: int = 16) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def calibrate(modulus_bits: int = 1024,
              sample: int = 20000) -> float:
    """Squarings per second on this machine."""
    modulus = _gen_prime(modulus_bits // 2) * \
        _gen_prime(modulus_bits // 2)
    value = 2
    start = time.perf_counter()
    for _ in range(sample):
        value = value * value % modulus
    return sample / (time.perf_counter() - start)


def seal(plaintext: bytes, steps: int,
         modulus_bits: int = 1024) -> dict:
    p = _gen_prime(modulus_bits // 2)
    q = _gen_prime(modulus_bits // 2)
    puzzle = timelock_encrypt(p, q, steps, plaintext)
    return {
        "format": "timecapsule-1",
        "modulus": hex(puzzle["modulus"]),
        "base": puzzle["base"],
        "steps": puzzle["steps"],
        "ciphertext": base64.b64encode(
            puzzle["ciphertext"]).decode(),
        "tag": base64.b64encode(puzzle["tag"]).decode(),
    }


def open_capsule(capsule: dict) -> bytes:
    puzzle = {
        "modulus": int(capsule["modulus"], 16),
        "base": capsule["base"],
        "steps": capsule["steps"],
        "ciphertext": base64.b64decode(
            capsule["ciphertext"]),
        "tag": base64.b64decode(capsule["tag"]),
    }
    result = timelock_decrypt(puzzle)
    if result is None:
        raise ValueError("capsule did not open "
                         "(corrupted?)")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(prog="timecapsule")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seal")
    s.add_argument("input")
    s.add_argument("-o", "--output", required=True)
    group = s.add_mutually_exclusive_group(required=True)
    group.add_argument("--steps", type=int)
    group.add_argument("--seconds", type=float,
                       help="approximate delay; calibrated "
                            "on this machine")
    o = sub.add_parser("open")
    o.add_argument("input")
    o.add_argument("-o", "--output", required=True)
    sub.add_parser("calibrate")
    args = parser.parse_args(argv)

    if args.cmd == "calibrate":
        rate = calibrate()
        print(f"{rate:,.0f} squarings/second "
              "(1024-bit modulus, this machine)")
        return 0
    if args.cmd == "seal":
        steps = args.steps
        if steps is None:
            rate = calibrate()
            steps = int(rate * args.seconds)
            print(f"calibrated {rate:,.0f}/s -> "
                  f"{steps:,} steps", file=sys.stderr)
        with open(args.input, "rb") as f:
            capsule = seal(f.read(), steps)
        with open(args.output, "w") as f:
            json.dump(capsule, f, indent=2)
        print(f"sealed to {args.output} "
              f"({steps:,} sequential squarings)")
        return 0
    with open(args.input) as f:
        capsule = json.load(f)
    print(f"opening: {capsule['steps']:,} sequential "
          "squarings...", file=sys.stderr)
    try:
        plaintext = open_capsule(capsule)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    with open(args.output, "wb") as f:
        f.write(plaintext)
    print(f"opened to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
