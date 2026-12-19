#!/usr/bin/env python3
"""Recover the license key accepted by toy_validator.js.

Validator logic (after deobfuscation):
  * XOR key is "SNOW" (base64 'U05PVw==')
  * Target bytes are bytes.fromhex(reversed_hex_string)
  * Accepted iff for every i: ((key[i] XOR "SNOW"[i%4]) + 7*i) & 0xff == target[i]

Inverting:  key[i] = ((target[i] - 7*i) & 0xff) XOR "SNOW"[i%4]
"""
HEX_BLOB = "645368b3b395ef46b1cf2e90720e2f0cfcad510c898b9a1fc7c9385d06275c5706f576e51315a363b1"
XOR_KEY = b"SNOW"

target = bytes.fromhex(HEX_BLOB[::-1])
key = bytearray()
for i, t in enumerate(target):
    key.append(((t - 7 * i) & 0xff) ^ XOR_KEY[i % 4])
print(bytes(key).decode())
