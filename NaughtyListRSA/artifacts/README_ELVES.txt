WORKSHOP IT - KEY CEREMONY NOTES (Dec 2026)
============================================

* Santa insisted on "the fastest possible encryption" for his naughty list
  memo, so we set his public exponent to 3. Faster is better, right?
  We skipped the padding step too - the memo is short anyway.

* Alabaster and Bushy both generated their keys on the old workshop
  terminal (the one with the frozen clock). The RNG seed comes from the
  clock... it was very cold that day. Both keys passed our checks
  (2048-bit modulus, e = 65537), so it's fine.

Intercepted traffic:
  - santa_message.enc  : Santa -> Head Elf, encrypted with santa_pub.pem
  - bushy_message.enc  : Someone -> Bushy, encrypted with bushy_pub.pem

Ciphertexts are big-endian integers, hex-encoded, no padding scheme.
