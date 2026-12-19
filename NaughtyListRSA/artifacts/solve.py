#!/usr/bin/env python3
"""Recover the two intercepted memos from the Naughty List RSA challenge.

Attacks:
  * Santa: e=3, no padding, short message. Plain cube-root attack.
  * Bushy : modulus shares a prime with Alabaster's modulus. gcd factors it.

`keys.py` holds the three (n, e) pairs extracted from the public PEMs with
`openssl pkey -pubin -text -noout`.
"""
from math import gcd
import sys

exec(open('keys.py').read())
c_santa = int(open('santa_message.enc').read().strip(), 16)
c_bushy = int(open('bushy_message.enc').read().strip(), 16)


def icbrt(x):
    lo, hi = 0, 1 << ((x.bit_length() + 2) // 3 + 2)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** 3 < x:
            lo = mid + 1
        else:
            hi = mid
    return lo


m_santa = icbrt(c_santa)
assert m_santa ** 3 == c_santa, 'cube root not exact — message does not fit under n^(1/3)'
msg_santa = m_santa.to_bytes((m_santa.bit_length() + 7) // 8, 'big')
print('Santa :', msg_santa.decode())

p = gcd(alabaster_n, bushy_n)
assert 1 < p < bushy_n, 'no shared prime'
q = bushy_n // p
phi = (p - 1) * (q - 1)
d = pow(bushy_e, -1, phi)
m_bushy = pow(c_bushy, d, bushy_n)
msg_bushy = m_bushy.to_bytes((m_bushy.bit_length() + 7) // 8, 'big')
print('Bushy :', msg_bushy.decode())
