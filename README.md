# North Pole CTF 2026 — Writeups

HackFury North Pole CTF 2026 Winter Edition. Six challenges, all solved. One Markdown writeup per challenge under its own folder, with original files and solver scripts under each `artifacts/` directory.

## Challenges

| Challenge | Category | Difficulty | Points | Writeup |
|---|---|---|---|---|
| Frosted Pixels | Steganography | Beginner | 29 | [FrostedPixels/Walkthrough.md](FrostedPixels/Walkthrough.md) |
| Santa's Private Vault | Blockchain | Beginner | 47 | [SantasPrivateVault/Walkthrough.md](SantasPrivateVault/Walkthrough.md) |
| Grinch in the Logs | DFIR | Beginner | 66 | [GrinchInTheLogs/Walkthrough.md](GrinchInTheLogs/Walkthrough.md) |
| Elf License Check | Reverse Engineering | Intermediate | 86 | [ElfLicenseCheck/Walkthrough.md](ElfLicenseCheck/Walkthrough.md) |
| Naughty List RSA | Cryptography | Intermediate | 111 | [NaughtyListRSA/Walkthrough.md](NaughtyListRSA/Walkthrough.md) |
| Krampus Delivery | Malware Analysis | Intermediate | 163 | [KrampusDelivery/Walkthrough.md](KrampusDelivery/Walkthrough.md) |

Total: 502 points across six challenges.

## Layout

```
NorthPoleCTF/
├── <Challenge>/
│   ├── Walkthrough.md       # answers + method + lessons
│   ├── <challenge>.7z       # original archive from HackFury
│   └── artifacts/
│       ├── <original files>
│       └── solve.py / decode_storage.py / ...
```

## Attack techniques used

* LSB steganography across interleaved RGB channels (Frosted Pixels)
* Reading "private" Solidity storage via `eth_getStorageAt` and the short-string layout (Santa's Private Vault)
* Correlating web and application logs to rebuild an attacker timeline (Grinch in the Logs)
* Deobfuscating a `javascript-obfuscator`-style rotated string array and inverting a per-byte XOR+add (Elf License Check)
* Håstad-style low-exponent cube root with `e=3` and no padding, plus shared-prime GCD factoring (Naughty List RSA)
* Static analysis of a four-stage phishing chain: `.eml` → `.hta` → PowerShell `-EncodedCommand` → XOR'd JSON loader config (Krampus Delivery)
