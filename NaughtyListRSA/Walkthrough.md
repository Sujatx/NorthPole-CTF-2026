# Naughty List RSA — Walkthrough

## Challenge Metadata

| Field | Value |
|---|---|
| Event | North Pole CTF — 2026 Winter Edition (HackFury) |
| Challenge | Naughty List RSA |
| Author | tekila |
| Category | Cryptography |
| Difficulty | Intermediate |
| Points | 111 |
| Flag format | `HackFury{...}` |

## Scenario

The workshop IT team ran a "key ceremony" so Santa and the elves could exchange encrypted memos. Two memos were intercepted along with everyone's public keys and the ceremony notes. Every key is a 2048-bit RSA modulus, which should be unbreakable unless someone cut corners.

## Files Provided

* `naughty-list-rsa.7z` → `santa_pub.pem`, `alabaster_pub.pem`, `bushy_pub.pem`, `santa_message.enc`, `bushy_message.enc`, `README_ELVES.txt`

## Reconnaissance

```bash
7z x naughty-list-rsa.7z
cat README_ELVES.txt
for f in santa alabaster bushy; do
  openssl pkey -in ${f}_pub.pem -pubin -text -noout | head -20
done
```

The ceremony notes admit two mistakes directly:

* Santa's key uses `e = 3` and the memo was encrypted without padding because it is short.
* Alabaster and Bushy generated their keys on the same workshop terminal whose RNG is seeded from a frozen clock. Both keys are 2048-bit with `e = 65537`.

Ciphertexts are big-endian integers, hex-encoded, no padding scheme. Key parameters pulled from the PEMs:

| Key | `e` | Modulus size |
|---|---|---|
| Santa | 3 | 2048 bits |
| Alabaster | 65537 | 2048 bits |
| Bushy | 65537 | 2048 bits |

## Attack 1 — Santa: low exponent, no padding

With `e = 3` and no padding, the encryption is `c = m^3 mod n`. If the memo `m` is shorter than `n^(1/3)` (which for a 2048-bit modulus is roughly 85 bytes), then `m^3` never wraps around `n` and the modular exponentiation collapses into a plain cube: `c = m^3`. Recovery is then a straight integer cube root.

```python
def icbrt(x):
    lo, hi = 0, 1 << ((x.bit_length() + 2) // 3 + 2)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** 3 < x:
            lo = mid + 1
        else:
            hi = mid
    return lo

c = int(open('santa_message.enc').read().strip(), 16)
m = icbrt(c)
assert m ** 3 == c      # exact cube — confirms the assumption
print(m.to_bytes((m.bit_length() + 7) // 8, 'big').decode())
# HackFury{cub3_r00t_0f_4_n4ughty_3xp0n3nt}
```

The cube root was exact on the first try, which confirms that `m^3 < n` held and no modular reduction happened during encryption.

## Attack 2 — Alabaster and Bushy: shared prime

A 2048-bit RSA modulus `n` is a product of two distinct 1024-bit primes `p × q`. If two separate moduli happen to share one prime (a classic weak-RNG bug seen in the wild, Heninger et al. 2012), computing `gcd(n_a, n_b)` returns that shared prime in milliseconds, which splits both moduli.

```python
from math import gcd
p = gcd(alabaster_n, bushy_n)
assert 1 < p < bushy_n
q = bushy_n // p
phi = (p - 1) * (q - 1)
d = pow(bushy_e, -1, phi)
m = pow(c_bushy, d, bushy_n)
print(m.to_bytes((m.bit_length() + 7) // 8, 'big').decode())
# HackFury{sh4r3d_pr1m3s_m4k3_gcd_v3ry_n1c3}
```

`gcd(n_alabaster, n_bushy)` returned a 1024-bit value, which is the shared prime. Dividing `n_bushy` by that prime gave the other factor, and standard RSA key reconstruction produced `d` and the plaintext.

## Answers

### Q1 — Santa's public exponent `e` (18 pts)

**`3`**

Read directly from `santa_pub.pem` via `openssl pkey -pubin -text -noout`.

### Q2 — Padding scheme that would have stopped the attack on Santa (19 pts)

**`OAEP`**

The cube-root attack works because encryption reduces to `m^3`. OAEP (Optimal Asymmetric Encryption Padding, RFC 8017) randomises the plaintext so that even short memos fill the entire modulus-width block with high-entropy bytes, which prevents `m^e` from being smaller than `n` and defeats both the cube-root attack and Håstad's broadcast attack. `PKCS#7` is block-cipher padding used in symmetric encryption, not RSA. `ISO 10126` is also a symmetric block padding scheme. "Zero padding" leaves the message short, which is exactly the condition the attack exploits.

### Q3 — Santa's decrypted memo (25 pts)

**`HackFury{cub3_r00t_0f_4_n4ughty_3xp0n3nt}`**

### Q4 — What Alabaster's and Bushy's moduli have in common (21 pts)

**`They share one prime factor`**

The frozen clock seeded the RNG to the same state during both key generations, so one of the two primes drawn by the terminal happened to be identical. The GCD confirms it by returning a 1024-bit factor shared between `n_alabaster` and `n_bushy`.

### Q5 — Bushy's decrypted message (28 pts)

**`HackFury{sh4r3d_pr1m3s_m4k3_gcd_v3ry_n1c3}`**

## Answer Table

| Question | Answer |
|---|---|
| Q1. Santa's `e` | `3` |
| Q2. Padding that would stop the attack | OAEP |
| Q3. Santa's flag | `HackFury{cub3_r00t_0f_4_n4ughty_3xp0n3nt}` |
| Q4. Alabaster vs Bushy moduli | They share one prime factor |
| Q5. Bushy's flag | `HackFury{sh4r3d_pr1m3s_m4k3_gcd_v3ry_n1c3}` |

## Key Commands Used

| Command | Purpose |
|---|---|
| `openssl pkey -in <key>.pem -pubin -text -noout` | Extract modulus and exponent from each PEM |
| `python3 artifacts/solve.py` | Run the cube-root and GCD attacks together |
| `python3 -c 'from math import gcd; print(gcd(n1, n2).bit_length())'` | Confirm the shared prime factor |

## Lessons Learned

* Small public exponents are fine with proper padding and dangerous without it. The classic failure mode is `e = 3` with a short plaintext, where `c = m^e` never reaches the modulus and integer cube root reverses the encryption directly.
* OAEP is the correct padding for RSA encryption. PKCS#7 solves a different problem (it fills the final block of a symmetric cipher) and has no bearing on RSA.
* A weak or deterministic RNG during prime generation can produce different keys that share a prime factor. Across a large enough corpus of public keys this is detectable by pairwise GCDs, and in this challenge the common terminal and frozen clock made the collision near-certain.
* Only the public keys and the ciphertexts are needed to execute both attacks. No interaction with the owner of the private key is required.

## Artifacts

* `artifacts/santa_pub.pem`, `artifacts/alabaster_pub.pem`, `artifacts/bushy_pub.pem` — public keys
* `artifacts/santa_message.enc`, `artifacts/bushy_message.enc` — intercepted ciphertexts (hex)
* `artifacts/README_ELVES.txt` — ceremony notes
* `artifacts/keys.py` — parsed `(n, e)` pairs
* `artifacts/solve.py` — combined cube-root and GCD solver
* `naughty-list-rsa.7z` — original archive
