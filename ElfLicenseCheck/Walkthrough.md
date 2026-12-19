# Elf License Check — Walkthrough

## Challenge Metadata

| Field | Value |
|---|---|
| Event | North Pole CTF — 2026 Winter Edition (HackFury) |
| Challenge | Elf License Check |
| Author | tekila |
| Category | Reverse Engineering |
| Difficulty | Intermediate |
| Points | 86 |
| Flag format | `HackFury{...}` |

## Scenario

Every elf needs a valid license key to run the Toy Factory machines. The workshop IT team shipped the validator as an obfuscated Node.js script. The elf badge was lost in the snow and the machine will not start without a license. The task is to reverse the validator and work out a key it accepts.

## Files Provided

* `elf-license-check.7z` → `toy_validator.js`

## Reconnaissance

The validator is a single-line obfuscated script in the `javascript-obfuscator` style. It builds a string array, rotates it at load time, and refers to every literal through a decoder function.

```js
var _0x4e1a = [
  'aGV4', 'G1szMm1b...', 'G1szMW1b...', 'VXNhZ2U6...',
  'SGFja0Z1cnl7bjB0X3RoM19mbDRnX2szM3BfcjN2M3JzMW5nfQ==',
  'YXJndg==', 'YmFzZTY0', 'bG9n', 'ZXhpdA==', 'bGVuZ3Ro',
  'Y2hhckNvZGVBdA==', 'U05PVw==',
  '645368b3b395ef46b1cf2e90720e2f0cfcad510c898b9a1fc7c9385d06275c5706f576e51315a363b1',
  'ZnJvbQ=='
];
(function(a, n){ var r = function(c){ while(--c){ a.unshift(a.pop()); } }; r(++n); }(_0x4e1a, 0x5));
```

A small decoy string, `SGFja0Z1cnl7bjB0X3RoM19mbDRnX2szM3BfcjN2M3JzMW5nfQ==`, decodes to `HackFury{n0t_th3_fl4g_k33p_r3v3rs1ng}` and is there to distract anyone who runs `strings | base64 -d` and stops.

## Enumeration

### Array rotation count

The IIFE calls `r(++n)` with `n = 0x5`, so `r(6)` runs. The loop is `while(--c)` with the body `a.unshift(a.pop())`. Counting iterations:

| `c` before test | Decremented value | Body runs? |
|---|---|---|
| 6 | 5 | yes |
| 5 | 4 | yes |
| 4 | 3 | yes |
| 3 | 2 | yes |
| 2 | 1 | yes |
| 1 | 0 | no |

The rotation `unshift(pop)` moves the final element of the array to the front. The loop runs it five times, so **the array is rotated 5 times**.

After the rotation, the lookup table resolves to (showing only the indices the validator actually uses):

| New index | Decoded meaning |
|---|---|
| 0x0 | `length` |
| 0x1 | `charCodeAt` |
| 0x2 | `SNOW` |
| 0x3 | `6453...63b1` (raw hex string, flag not set) |
| 0x4 | `from` |
| 0x5 | `hex` |
| 0x6 | accepted banner string |
| 0x7 | rejected banner string |
| 0x8 | `Usage: node toy_validator.js <LICENSE-KEY>` |
| 0x9 | decoy `HackFury{n0t_th3_fl4g_...}` |
| 0xA | `argv` |
| 0xB | `base64` |
| 0xC | `log` |
| 0xD | `exit` |

### Check function (deobfuscated)

```js
function check(input) {
  const xorKey = "SNOW";                                // _0x5d(0x2)
  const target = Buffer.from(
    "6453...63b1".split("").reverse().join(""),         // _0x5d(0x3, true)
    "hex"                                               // _0x5d(0x5)
  );
  if (input.length !== target.length) return false;
  for (let i = 0; i < input.length; i++) {
    const v = input.charCodeAt(i) ^ xorKey.charCodeAt(i % 4);
    if (((v + i * 7) & 0xff) !== target[i]) return false;
  }
  return true;
}
```

Three facts fall out of this:

* The XOR key is **`SNOW`**.
* After the XOR, the validator adds `i * 7` (the character index × 7) before masking to a byte.
* The target bytes come from decoding `reverse(hex_blob)` as hex, which is 41 bytes.

## Exploitation — Recovering a valid key

The check `((input[i] ^ "SNOW"[i%4]) + 7*i) & 0xff == target[i]` inverts cleanly for each character:

```
input[i] = ((target[i] - 7*i) & 0xff) ^ "SNOW"[i%4]
```

A 20-line Python script (`artifacts/solve.py`) does this directly:

```python
HEX_BLOB = "645368b3b395ef46b1cf2e90720e2f0cfcad510c898b9a1fc7c9385d06275c5706f576e51315a363b1"
XOR_KEY = b"SNOW"
target = bytes.fromhex(HEX_BLOB[::-1])
key = bytearray()
for i, t in enumerate(target):
    key.append(((t - 7 * i) & 0xff) ^ XOR_KEY[i % 4])
print(bytes(key).decode())
```

Output:

```
HackFury{x0r_4nd_4dd_c4nt_st0p_th3_3lv3s}
```

A Python re-implementation of the full check function confirmed the key is accepted.

## Answers

### Q1 — Array rotation count (18 pts)

**`5`**

The IIFE calls the rotator with `0x5 + 1 = 6` and `while(--c)` stops when `c` reaches `0`, so the `unshift(pop)` body runs five times.

### Q2 — XOR key (20 pts)

**`SNOW`**

Index `0x2` of the rotated array decodes from base64 `U05PVw==` to `SNOW` and is used as the 4-byte repeating XOR key against each character of the candidate license.

### Q3 — Value added after the XOR (20 pts)

**`The character index × 7`**

The check computes `((v + i * 7) & 0xff)`, where `i` is the position inside the input string.

### Q4 — Valid license key / flag (28 pts)

**`HackFury{x0r_4nd_4dd_c4nt_st0p_th3_3lv3s}`**

Recovered by inverting the per-character transform and confirmed by re-running the validator logic in Python.

## Answer Table

| Question | Answer |
|---|---|
| Q1. Array rotation count | `5` |
| Q2. XOR key | `SNOW` |
| Q3. Value added after XOR | character index × 7 |
| Q4. Flag | `HackFury{x0r_4nd_4dd_c4nt_st0p_th3_3lv3s}` |

## Key Commands Used

| Command | Purpose |
|---|---|
| `cat toy_validator.js` | Read the obfuscated source |
| Manual deobfuscation + `artifacts/solve.py` | Invert the XOR+add transform and derive the key |

## Lessons Learned

* `javascript-obfuscator`-style string-array rotation is deterministic. Tracing the rotation count and remapping indices to literals turns the whole program back into readable code without any runtime instrumentation.
* Byte-level transforms that chain a position-dependent arithmetic step (`+ i * 7`) with a key-dependent XOR are still invertible one byte at a time, provided the transform is a bijection on `uint8` and the position is known.
* A base64 blob that decodes to a `HackFury{...}` string is not automatically the flag. This challenge planted exactly such a decoy at index `0x4` to waste time.

## Artifacts

* `artifacts/toy_validator.js` — original obfuscated validator
* `artifacts/solve.py` — key recovery script
* `elf-license-check.7z` — original archive
