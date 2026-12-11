# TimeCapsule

Encrypt a message to the future. An RSW timelock puzzle hides the key behind T sequential squarings; the factors are destroyed at sealing, so nobody - including you - can open it early without doing the work.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/timecapsule.git
```

## Usage

```bash
timecapsule calibrate
timecapsule seal letter.txt -o letter.capsule --seconds 3600
timecapsule open letter.capsule -o letter.txt
```

## Notes

- Sequential means sequential: a thousand machines do not open it faster, only a faster squaring circuit does. Hardware speedups of 10-100x over this Python implementation are realistic, so treat delays as order-of-magnitude.
- The modulus is a fresh 1024-bit RSA modulus per capsule; factoring it would also open the capsule, so this is for delays, not decades of secrecy.
- For clock-accurate release, threshold beacon networks (drand tlock) are the production design; this tool needs no trusted party.

## License

MIT
