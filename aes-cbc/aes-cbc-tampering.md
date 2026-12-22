# CBC Bit-Flipping: Tampering with an Encrypted Task

## Setup

A dispatcher sends an encrypted task to a worker. The task is encrypted with **AES-CBC**, and the worker decrypts it and executes the result as a command. The ciphertext is printed in the form:

```
TASK: <hex>
```

The ciphertext layout is:

```
IV (16 bytes) || C_1 (16 bytes)
```

The plaintext of `C_1` is `b"sleep"` padded with PKCS#7 to 16 bytes (`sleep` + `\x0b` * 11).

## Goal

Make the worker execute something other than `sleep` — specifically, a command that reveals the flag (e.g. `flag!`).

## Why CBC bit-flipping works

In CBC mode the first plaintext block is:

```
P_1 = Dec(C_1) XOR IV
```

The IV is **not encrypted** — it is simply XORed with the decrypted block. If we change the IV by a delta `Δ`, the plaintext changes by the same delta:

```
P_1' = Dec(C_1) XOR (IV XOR Δ) = P_1 XOR Δ
```

So to turn `sleep` into `flag!`, we need:

```
Δ = b"sleep" XOR b"flag!"
```

and then:

```
IV' = IV XOR Δ
```

`C_1` is left untouched, so `Dec(C_1)` stays the same. We only modify the IV by `Δ = sleep XOR flag!`. During decryption the worker computes `P_1' = Dec(C_1) XOR IV' = P_1 XOR Δ`, which turns sleep into flag!. Since `C_1` is unchanged, the PKCS#7 padding remains valid — only the first 5 bytes of the decrypted plaintext change.

## Exploit

```python
import subprocess, re

# 1. Capture ciphertext from the dispatcher
out = subprocess.check_output(["./dispatcher"], text=True)
hex_ct = re.search(r"TASK:\s*([0-9a-fA-F]+)", out).group(1)

# 2. Split IV and C_1
ct = bytearray(bytes.fromhex(hex_ct))
iv = bytearray(ct[:16])

# 3. Compute delta: sleep -> flag!
old = b"sleep"
new = b"flag!"
for i in range(len(old)):
    iv[i] ^= old[i] ^ new[i]

# 4. Rebuild ciphertext with modified IV
new_ct = bytes(iv) + bytes(ct[16:])
new_hex = new_ct.hex()

# 5. Feed the tampered ciphertext to the worker
p = subprocess.run(
    ["./worker"],
    input=f"TASK: {new_hex}\n",
    text=True,
    capture_output=True,
)
print(p.stdout)
```

## Result

```
Hex of plaintext: 666c616721
Received command: flag!
Victory! Your flag:
<flag>
```

`666c616721` is `flag!` in hex — the worker decrypted the tampered ciphertext to the command we chose and executed it.

## Notes

- **Length must match.** `sleep` is 5 bytes, so the replacement must also be 5 bytes (`flag!`). Otherwise the padding breaks and the worker rejects the block.
- **Only the IV is modified.** `C_1` is untouched, so no padding corruption occurs. If the target block were not the first one, we would have to modify `C_{N-1}`, which would corrupt `P_{N-1}` — acceptable only if that block is not validated.
- **XOR in Python is bytewise.** `bytes ^ bytes` is not supported; use `bytearray` and `^=` per byte, or a generator with `zip`.
