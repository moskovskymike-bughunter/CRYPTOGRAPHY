# AES-CBC Padding Oracle (Partial Block)

Recovering an 8-byte password via a padding oracle.

## Overview

We're given a padding oracle `/challenge/worker` that accepts `TASK: <hex>`
(IV || ciphertext) and reports whether the PKCS#7 padding is valid
(`padding is incorrect` vs. success). `/challenge/dispatcher pw` returns
`TASK: <hex>` containing an IV and a ciphertext block. The password is
8 bytes, encrypted with AES-CBC and PKCS#7 padded to a 16-byte block.
Goal: recover the password and feed it to `/challenge/redeem`.

## Vulnerability

Classic **padding oracle** (Vaudenay, 2002): the application distinguishes
valid from invalid padding. In CBC:

    P_i = D(C_i) XOR C_{i-1}

By modifying `C_{i-1}` (the IV for the first block), we can force `P_i`
to take chosen values and, from the oracle's response, recover the
plaintext byte by byte without knowing the key.

## Data layout

- `dispatcher pw` → `IV (16 bytes) || C1 (16 bytes)`.
- `C1` decrypts to `P = password (8 bytes) || 0x08 × 8` (PKCS#7 padding
  of length 8).
- We attack `C1` by modifying `IV`.

## Attack

We walk from the end of the block backwards. On step `k`, the target
padding is `pad = 8 + k` (9, 10, …, 16) and the attacked index is
`pos = 16 - pad` (7, 6, …, 0).

For the known bytes to the right (indices `pos+1..15`), set:

    IV'[i] = D(C)[i] XOR pad

where `D(C)[i]` is the intermediate state, recovered as the attack
progresses:

    D(C)[i] = P[i] XOR IV[i]

For the attacked byte, brute-force `ch`:

    IV'[pos] = IV[pos] XOR ch XOR pad

The padding is valid exactly when `ch == P[pos]`. The oracle then answers
"ok" (not `padding is incorrect`), and the byte is found. After each
success, `suffix` grows to the left and `dec_all` (the array of
`D(C)[pos..15]`) is updated.

### Key formulas

    P'[i] = D(C)[i] XOR IV'[i]
          = (P[i] XOR IV[i]) XOR (IV[i] XOR P[i] XOR pad)
          = pad

for known bytes, and

    P'[pos] = P[pos] XOR ch XOR pad = pad  ⟺  ch = P[pos]

for the attacked byte.

## Implementation (Python)

```python
import subprocess, re

def run_worker(task_hex):
    p = subprocess.run(
        ["/challenge/worker"],
        input=f"TASK: {task_hex}\n",
        text=True, capture_output=True, timeout=5,
    )
    return ((p.stdout or "") + (p.stderr or "")).lower()

# 1) password length
out = run_worker("00" * 16)
psw_length = int(re.search(r'\d+', out).group())   # 8

# 2) get IV || C1 from dispatcher
out_pw = subprocess.check_output(["/challenge/dispatcher", "pw"], text=True)
hex_pw = re.search(r"TASK:\s*([0-9a-fA-F]+)", out_pw).group(1)
data = bytes.fromhex(hex_pw)
iv_pw = data[:16]
C1 = data[16:32]

# 3) padding oracle attack
pad_byte = 16 - psw_length                     # 8 — original padding length
dec_all = bytes(iv_pw[i] ^ pad_byte for i in range(pad_byte, 16))  # D(C)[8:16]
suffix = b""

for k in range(1, psw_length + 1):             # 1..8
    pad = pad_byte + k                         # 9..16
    pos = 16 - pad                             # 7..0

    for ch in range(256):
        iv_prime = bytearray(iv_pw)
        # known bytes to the right → P' = pad
        iv_prime[pos+1:16] = bytes(x ^ pad for x in dec_all)
        # attacked byte
        iv_prime[pos] = iv_pw[pos] ^ ch ^ pad

        out = run_worker((bytes(iv_prime) + bytes(C1)).hex())
        if "padding is incorrect" not in out and "unknown command" not in out:
            print(f"P[{pos}] = {ch:#x}")
            suffix = bytes([ch]) + suffix
            # update D(C): D(C)[pos] = P[pos] XOR IV[pos]
            dec_all = bytes([ch ^ iv_pw[pos]]) + dec_all
            break

print("PASSWORD:", suffix)

# 4) redeem
r = subprocess.run(["/challenge/redeem", suffix.decode()],
                   capture_output=True, text=True)
print(r.stdout, r.stderr)
