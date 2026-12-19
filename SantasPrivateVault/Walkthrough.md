# Santa's Private Vault — Walkthrough

## Challenge Metadata

| Field | Value |
|---|---|
| Event | North Pole CTF — 2026 Winter Edition (HackFury) |
| Challenge | Santa's Private Vault |
| Author | tekila |
| Category | Blockchain |
| Difficulty | Beginner |
| Points | 47 |
| Flag format | `HackFury{...}` |

## Scenario

Santa's tech elves moved the master key of the Gift Distribution System on-chain. The key phrase is stored in a smart contract as a `private` variable, and the lead elf promised that "private means nobody can read it". Three elves have already tried to guess the phrase and failed. The task is to use the verified contract source and the block-explorer export to recover the vault's secret phrase without guessing.

## Files Provided

* `santas-private-vault.7z` → `SantaVault.sol` (verified source) and `chain_export.json` (transactions + storage snapshot)

## Reconnaissance

```bash
7z x santas-private-vault.7z
cat SantaVault.sol
jq '.contract.address,.storageSnapshot' chain_export.json
```

`SantaVault.sol` defines five state variables in this order:

```solidity
address public owner;             // slot 0 (packs with locked)
bool    public locked = true;     // slot 0, byte 20
uint256 public unlockAttempts;    // slot 1
string  private secret;           // slot 2
mapping(address => bool) public trustedElves;  // slot 3 placeholder
```

The `unlock` function compares `keccak256(bytes(guess))` with `keccak256(bytes(secret))`, which means the on-chain comparison cannot leak the preimage through revert strings, so guessing is pointless. The three past `unlock` calls all reverted with `Naughty!`, matching three failed guesses.

`chain_export.json` already contains the storage slots retrieved by `eth_getStorageAt` for the contract at block 21487482.

```json
"storageSnapshot": {
  "method": "eth_getStorageAt",
  "block": 21487482,
  "slots": {
    "0x0": "0x000000000000000000000001e1678bbe72289e21c5b25079ff0fc934e8f0edcf",
    "0x1": "0x0000000000000000000000000000000000000000000000000000000000000003",
    "0x2": "0x4861636b467572797b707231763474335f31735f6e30745f7333637233747d3e",
    "0x3": "0x0000000000000000000000000000000000000000000000000000000000000000"
  }
}
```

## Storage Layout Analysis

Solidity 0.8.x packs values that fit into one 32-byte slot starting from the low-order end. For the SantaVault contract this yields:

| Slot | Bytes 31..21 | Byte 20 | Bytes 19..0 | Meaning |
|---|---|---|---|---|
| 0 | zero padding | `0x01` (locked = true) | 20-byte address | `owner`, `locked` |
| 1 | — | — | `0x...03` | `unlockAttempts` = 3 |
| 2 | 31 bytes of string data | `0x3e` (length × 2) | — | `secret` short-string |
| 3 | — | — | `0x00` | mapping placeholder |

For a string shorter than 32 bytes, Solidity uses the short-string optimization: the string bytes are stored left-aligned in the slot and the lowest byte stores `length × 2`. For strings of 32 bytes or more, the lowest slot byte stores `length × 2 + 1` and the actual bytes live at `keccak256(slot)`.

The low byte of slot 2 is `0x3e` = 62. The parity bit is 0, so the string is short and its length is `62 / 2 = 31` bytes.

## Decoding the Secret

```python
import json
j = json.load(open('chain_export.json'))
slots = j['storageSnapshot']['slots']

# owner + locked
s0 = bytes.fromhex(slots['0x0'][2:])
owner  = '0x' + s0[-20:].hex()
locked = bool(s0[-21])

# unlockAttempts
attempts = int(slots['0x1'], 16)

# secret (short string)
s2 = bytes.fromhex(slots['0x2'][2:])
length = s2[-1] // 2
secret = s2[:length].decode()

print(owner, locked, attempts, secret)
```

Output:

```
0xe1678bbe72289e21c5b25079ff0fc934e8f0edcf True 3 HackFury{pr1v4t3_1s_n0t_s3cr3t}
```

The recovered owner address matches the `from` address on the contract-creation transaction at block 21487310, which is the expected `owner = msg.sender` assignment in the constructor. The three recorded unlock attempts match `unlockAttempts = 3`.

## Answers

### Q1 — Effect of marking a Solidity variable `private` (8 pts)

**`Only restricts access from other contracts; the value is still public`**

The `private` keyword only prevents other contracts from calling a generated getter and from reading the value through inheritance. Contract storage lives on a public blockchain and any client can fetch any slot, which is exactly what this challenge demonstrates.

### Q2 — JSON-RPC method that reads raw storage (8 pts)

**`eth_getStorageAt`**

`eth_getCode` returns the deployed runtime bytecode, `eth_getTransactionReceipt` returns logs and status for a transaction, and `eth_call` executes a view function through the EVM. Only `eth_getStorageAt(address, slot, blockTag)` returns the raw 32-byte value stored at a given slot, which is the method named in the challenge export.

### Q3 — Vault owner address (8 pts)

**`0xe1678bbe72289e21c5b25079ff0fc934e8f0edcf`**

Taken from the lowest 20 bytes of storage slot 0 and confirmed against the `from` address on the contract-creation transaction.

### Q4 — Storage slot holding `secret` (11 pts)

**`2`**

Declaration order in the contract gives `owner`+`locked` in slot 0, `unlockAttempts` in slot 1, and `secret` in slot 2. The mapping `trustedElves` consumes slot 3 as a placeholder.

### Q5 — The secret phrase / flag (12 pts)

**`HackFury{pr1v4t3_1s_n0t_s3cr3t}`**

Decoded from the 31 high-order bytes of slot 2 using the Solidity short-string layout. The low byte `0x3e` encodes the length (`62 / 2 = 31`), and the remaining bytes decode directly as ASCII.

## Answer Table

| Question | Answer |
|---|---|
| Q1. What `private` actually does | Only restricts access from other contracts; the value is still public |
| Q2. JSON-RPC method for raw storage | `eth_getStorageAt` |
| Q3. Vault owner address | `0xe1678bbe72289e21c5b25079ff0fc934e8f0edcf` |
| Q4. Slot number holding `secret` | `2` |
| Q5. Flag | `HackFury{pr1v4t3_1s_n0t_s3cr3t}` |

## Key Commands Used

| Command | Purpose |
|---|---|
| `7z x santas-private-vault.7z` | Extract challenge files |
| `cat SantaVault.sol` | Read contract source and variable declaration order |
| `jq '.storageSnapshot' chain_export.json` | Pull the slot snapshot provided by the explorer |
| `python3 artifacts/decode_storage.py` | Decode owner, counters, and the short-string secret |

## Lessons Learned

* The `private` access modifier in Solidity is an API-level visibility rule, not an encryption or confidentiality mechanism. Anybody can read any storage slot of any deployed contract directly from an RPC node.
* `eth_getStorageAt(address, slot, block)` is the canonical way to read raw contract storage. Together with a copy of the Solidity source it is enough to reconstruct any variable without replaying transactions.
* Solidity packs multiple small values into a single 32-byte slot in the order they are declared, starting from the low end of the slot. Accounting for this packing is required when mapping declarations to slot numbers.
* Short strings (under 32 bytes) live inside their slot, with the lowest byte storing `length × 2`. Long strings (32 bytes or more) set the low-bit flag and store their bytes at `keccak256(slot)` instead. Checking the parity of the length byte tells you which case you are in.

## Artifacts

* `artifacts/SantaVault.sol` — verified contract source
* `artifacts/chain_export.json` — transactions and storage snapshot from the block explorer
* `artifacts/decode_storage.py` — storage decoder used to recover owner, attempts, and the secret
* `santas-private-vault.7z` — original archive
