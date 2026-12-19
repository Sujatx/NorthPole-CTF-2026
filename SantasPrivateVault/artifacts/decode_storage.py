#!/usr/bin/env python3
"""Decode the SantaVault storage snapshot per Solidity 0.8.x layout rules."""
import json
import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'chain_export.json'
j = json.load(open(path))
slots = j['storageSnapshot']['slots']

s0 = bytes.fromhex(slots['0x0'][2:])
owner = '0x' + s0[-20:].hex()
locked = bool(s0[-21])
print(f'slot 0 -> owner={owner}  locked={locked}')

attempts = int(slots['0x1'], 16)
print(f'slot 1 -> unlockAttempts={attempts}')

s2 = bytes.fromhex(slots['0x2'][2:])
length_byte = s2[-1]
if length_byte & 1:
    print('slot 2 -> long string (data at keccak256(2))')
else:
    length = length_byte // 2
    print(f'slot 2 -> secret (len={length}): {s2[:length].decode()!r}')

print(f'slot 3 -> trustedElves placeholder = {slots["0x3"]}')
