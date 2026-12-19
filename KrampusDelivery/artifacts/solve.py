#!/usr/bin/env python3
"""Statically unpack the Krampus Delivery phishing attachment.

Pipeline:
  Elf_Bonus_Notice.eml  →  Elf_Bonus_2026.pdf.hta (base64 in MIME)
                     →  VBScript HTA wrapper
                     →  PowerShell -EncodedCommand payload (UTF-16LE base64)
                     →  JSON loader config (base64 + single-byte XOR with 0x4b)
"""
import base64
import email
import re

msg = email.message_from_file(open('Elf_Bonus_Notice.eml'))
for part in msg.walk():
    if part.get_filename() == 'Elf_Bonus_2026.pdf.hta':
        hta_bytes = part.get_payload(decode=True)
        break
else:
    raise SystemExit('attachment not found')

hta = hta_bytes.decode('utf-8', errors='replace')
b64_parts = re.findall(r'x = x & "([A-Za-z0-9+/=]+)"', hta)
ps_script = base64.b64decode(''.join(b64_parts)).decode('utf-16-le')

cfg_b64 = re.search(r"\$b\s*=\s*'([A-Za-z0-9+/=]+)'", ps_script).group(1)
xor_blob = base64.b64decode(cfg_b64)
cfg = bytes(b ^ 0x4b for b in xor_blob).decode()
print(cfg)
