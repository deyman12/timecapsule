import sys
sys.path.insert(0, "src")
from timecapsule.cli import open_capsule, seal


def test_seal_open_round_trip():
    capsule = seal(b"open in the future", steps=20000)
    assert open_capsule(capsule) == b"open in the future"


def test_wrong_steps_fail():
    capsule = seal(b"secret", steps=20000)
    capsule["steps"] -= 1
    try:
        open_capsule(capsule)
        assert False
    except ValueError:
        pass


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
