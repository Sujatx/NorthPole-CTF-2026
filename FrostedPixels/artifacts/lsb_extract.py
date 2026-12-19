#!/usr/bin/env python3
"""Extract LSB-interleaved RGB payload from frosted_card.png."""
from PIL import Image
import sys, re

img = Image.open(sys.argv[1] if len(sys.argv) > 1 else 'frosted_card.png').convert('RGB')
bits = []
for p in img.getdata():
    bits.extend([p[0] & 1, p[1] & 1, p[2] & 1])

out = bytearray()
for i in range(0, len(bits) - 7, 8):
    b = 0
    for j in range(8):
        b = (b << 1) | bits[i + j]
    out.append(b)

raw = bytes(out).rstrip(b'\x00')
print(raw.decode('latin1', errors='replace'))
m = re.search(rb'HackFury\{[^}]+\}', raw)
if m:
    print('FLAG:', m.group(0).decode())
