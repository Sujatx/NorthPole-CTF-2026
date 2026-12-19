# Frosted Pixels — Walkthrough

## Challenge Metadata

| Field | Value |
|---|---|
| Event | North Pole CTF — 2026 Winter Edition (HackFury) |
| Challenge | Frosted Pixels |
| Author | tekila |
| Category | Steganography |
| Difficulty | Beginner |
| Points | 29 |
| Flag format | `HackFury{...}` |

## Scenario

Every year the North Pole design team sends out an official holiday card. This year the workshop security elves noticed that the card file was passed between two elves who never talk to each other and was then deleted from the mail server. The card looks innocent on the surface. The task is to inspect it beyond what an image viewer shows, follow the clue it carries, and recover the hidden message.

## Files Provided

* `frosted-pixels.7z` → `frosted_card.png` (480×320, 8-bit RGB, non-interlaced)

## Reconnaissance

The archive was extracted into a dedicated artifacts directory to keep the challenge files isolated from workspace scripts.

```bash
7z x frosted-pixels.7z
file frosted_card.png
# frosted_card.png: PNG image data, 480 x 320, 8-bit/color RGB, non-interlaced
```

A quick exiftool run surfaced three metadata fields written into the PNG itself.

```bash
exiftool frosted_card.png
```

Relevant output:

```
Title   : North Pole Holiday Card 2026
Author  : Elf Pixelina
Comment : Season's greetings! Some secrets are only visible to those who look at the least of things.
```

The phrase "look at the least of things" points directly at least-significant-bit (LSB) steganography.

## Enumeration — PNG Chunk Layout

To confirm which chunk type actually carries these textual fields, the PNG was parsed chunk by chunk with a short Python script.

```python
import struct
data = open('frosted_card.png','rb').read()
off = 8  # skip PNG signature
while off < len(data):
    length = struct.unpack('>I', data[off:off+4])[0]
    ctype = data[off+4:off+8].decode('latin1')
    payload = data[off+8:off+8+length]
    print(ctype, length)
    if ctype == 'tEXt':
        key,_,val = payload.partition(b'\x00')
        print(' ', key.decode(), '=', val.decode())
    off += 8 + length + 4
    if ctype == 'IEND': break
```

Output:

```
IHDR 13
tEXt 34
  Title = North Pole Holiday Card 2026
tEXt 19
  Author = Elf Pixelina
tEXt 99
  Comment = Season's greetings! Some secrets are only visible to those who look at the least of things.
IDAT 53443
IEND 0
```

All three human-readable fields live in `tEXt` ancillary chunks, which is where the PNG specification places uncompressed Latin-1 key/value text.

## Exploitation — LSB Extraction

The comment clue led straight to the pixel data. The payload turned out to sit in the LSBs of the R, G, B channels, interleaved in that order, reading pixels in natural row-major scan order, with the resulting bit stream packed MSB-first into bytes.

The following script walks every pixel, collects one bit per channel, packs them into bytes, and searches the result for the flag pattern.

```python
from PIL import Image
import re
img = Image.open('frosted_card.png').convert('RGB')
bits = []
for p in img.getdata():
    bits.extend([p[0]&1, p[1]&1, p[2]&1])
out = bytearray()
for i in range(0, len(bits)-7, 8):
    b = 0
    for j in range(8):
        b = (b << 1) | bits[i+j]
    out.append(b)
raw = bytes(out).rstrip(b'\x00')
print(raw[:80])
print(re.search(rb'HackFury\{[^}]+\}', raw).group(0))
```

Output:

```
b'workshop-note: HackFury{fr0st3d_l34st_s1gn1f1c4nt_b1ts}'
HackFury{fr0st3d_l34st_s1gn1f1c4nt_b1ts}
```

The payload is prefixed with the label `workshop-note:` and terminates after the closing brace, followed by zero padding from the untouched tail of the image.

## Answers

### Q1 — PNG chunk type holding comment and author fields (8 pts)

**`tEXt`**

PNG stores uncompressed textual key/value metadata such as Title, Author, and Comment inside `tEXt` ancillary chunks. The chunk parse confirmed three `tEXt` chunks carrying exactly those fields. `IHDR` holds image dimensions and colour type, `IDAT` carries the compressed pixel stream, and `PLTE` is the colour palette used for indexed images.

### Q2 — Author of the card (9 pts)

**`Elf Pixelina`**

Read directly from the `Author` `tEXt` chunk.

### Q3 — Hidden flag (12 pts)

**`HackFury{fr0st3d_l34st_s1gn1f1c4nt_b1ts}`**

Recovered by reading one LSB from each of the R, G, B channels of every pixel in row-major order and packing the bit stream into bytes.

## Answer Table

| Question | Answer |
|---|---|
| Q1. PNG chunk type with comment/author | `tEXt` |
| Q2. Author of the card | `Elf Pixelina` |
| Q3. Flag | `HackFury{fr0st3d_l34st_s1gn1f1c4nt_b1ts}` |

## Key Commands Used

| Command | Purpose |
|---|---|
| `7z x frosted-pixels.7z` | Extract the challenge archive |
| `file frosted_card.png` | Confirm image type, dimensions, colour depth |
| `exiftool frosted_card.png` | Read PNG textual metadata |
| Python PNG chunk walker | Verify which chunk type stored the metadata |
| Python LSB extractor (`artifacts/lsb_extract.py`) | Decode the hidden payload from pixel LSBs |

## Lessons Learned

* PNG textual metadata lives in `tEXt`, `zTXt` (compressed), and `iTXt` (international) chunks. Steg challenges often plant clues in exactly those chunks.
* "Least" in a steg hint almost always maps to least-significant-bit encoding. Confirming the channel order (R, G, B interleaved vs single-channel vs RGBA) and the within-byte bit order (MSB-first vs LSB-first) is usually the only remaining variable.
* A payload that starts with human-readable framing such as `workshop-note:` is a strong signal that the correct configuration was chosen, so the extractor does not need to keep guessing.

## Artifacts

* `artifacts/frosted_card.png` — original challenge image
* `artifacts/lsb_extract.py` — LSB extractor used to recover the flag
* `frosted-pixels.7z` — original archive
