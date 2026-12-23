# CBC Resizing: Changing Plaintext Length via Bit-Flipping

## Setup

A dispatcher sends an encrypted task to a worker. The task is encrypted with **AES-CBC**, and the worker decrypts it and executes the result as a command. The ciphertext is printed as:

```
TASK: <hex>
```

The ciphertext layout is:

```
IV (16 bytes) || C_1 (16 bytes)
```

The original plaintext of `C_1` is `b"sleep"` padded with PKCS#7 to 16 bytes:

```
"sleep" + 0x0b * 11
```

(5 bytes of data + 11 bytes of padding, each padding byte = 11.)

## Goal

Turn the decrypted command into `flag` — but `flag` is 4 bytes, while `sleep` is 5 bytes. The padding must change too: for 4 bytes of data, PKCS#7 needs 12 bytes of `0x0c`.

So the target plaintext is:

```
"flag" + 0x0c * 12
```

## Why this works

In CBC mode:

```
P_1 = Dec(C_1) XOR IV
```

`Dec(C_1)` stays the same — we only change the IV. If we XOR the IV with the delta between the old and new plaintext:

```
Δ = old_plain XOR new_plain
IV' = IV XOR Δ
```

then:

```
P_1' = Dec(C_1) XOR IV'
     = Dec(C_1) XOR IV XOR Δ
     = old_plain XOR Δ
     = new_plain
```

The old plaintext cancels out (`old XOR old = 0`), leaving only the new one.

Crucially, `Δ` is computed over the **full 16-byte block**, not just the first 5 bytes — because the padding also changes (`0x0b * 11` → `0x0c * 12`). Otherwise `unpad` would fail.

## Exploit

```python
import subprocess, re

# 1. Get ciphertext from the dispatcher
out = subprocess.check_output(["/challenge/dispatcher"], text=True)
hex_ct = re.search(r"TASK:\s*([0-9a-fA-F]+)", out).group(1)

ct = bytearray(bytes.fromhex(hex_ct))
iv = bytearray(ct[:16])

# 2. Old plaintext: "sleep" + PKCS#7(11)
old = b"sleep" + bytes([11]) * 11

# 3. New plaintext: "flag" + PKCS#7(12)
new = b"flag" + bytes([12]) * 12

# 4. XOR the IV with the full-block delta
for i in range(16):
    iv[i] ^= old[i] ^ new[i]

# 5. Rebuild ciphertext and feed it to the worker
new_ct = bytes(iv) + bytes(ct[16:])
task_line = f"TASK: {new_ct.hex()}"

p = subprocess.run(
    ["/challenge/worker"],
    input=task_line + "\n",
    text=True,
    capture_output=True,
)
print(p.stdout)
```

## Result

The worker decrypts `P_1'` to `b"flag" + b"\x0c"*12`, strips the padding, gets `flag`, and executes it — revealing the flag.

## Notes

- **Length must still be a multiple of the block size.** Here both old and new are 16 bytes; only the split between data and padding changes.
- **XOR the whole block when padding changes.** If only the data changed and padding stayed the same, XORing just the data bytes would suffice. Here the padding changes (`0x0b*11` → `0x0c*12`), so the delta spans all 16 bytes.
- **`bytes([n]) * n` avoids encoding pitfalls.** Using `bytes([12]) * 12` instead of `b"\x0c"` avoids issues with non-ASCII characters sneaking into the literal.
- **In Python, XOR is bytewise.** `bytes ^ bytes` is not supported; iterate with `bytearray` or use `zip`.
- **`capture_output=True` is required** if you want to read the worker's stdout programmatically. Add `\n` to the input if the worker reads line-by-line.
