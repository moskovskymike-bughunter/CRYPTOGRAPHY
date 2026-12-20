# AES-ECB CPA with Prefix (`prefix boss`)

## Setup

Flask server:

- On start, creates SQLite table `posts` and inserts the flag (`ROWID=1`).
- `POST /` — appends your post (new `ROWID`).
- `POST /reset` — deletes all posts with `ROWID > 1` (keeps only the flag).
- `GET /` — joins all posts with `|` in `ROWID DESC` order (newest first, flag last), pads with PKCS#7, encrypts with **AES-ECB** under a random key, returns base64 ciphertext.

The key is random, but **ECB is deterministic**: equal 16-byte plaintext blocks produce equal ciphertext blocks. That's the attack surface.

## Idea

Plaintext on GET:

```
[your_post] | [flag]
```

If you tune the post length so the last byte of the flag (`}`) lands at the **start of a block**, that block becomes:

```
[}] + [PKCS#7 padding]
```

Meanwhile block 0 (start of plaintext) is the start of your post. If you make the post start with `[guessed_byte] + [same padding]`, then:

- block 0 = `[guessed_byte] + pad`
- target block = `[real_flag_byte] + pad`

Blocks match ⇔ guessed byte = real byte. Classic ECB probe.

## Alignment

Flag is 59 bytes. Post = `[guessed_byte] + [known_suffix] + [padding a] + "AAAA" + "A"*i`, where `i` is how many flag bytes are already known (suffix grows right-to-left).

Plaintext length = `len(post) + 1 + 59`. By choosing `a` and `i`, keep `}` at the start of the target block. The target block shifts by 16 every 16 steps (as the suffix outgrows a block).

## Byte-by-byte recovery

```python
flag = ""              # known suffix, grows leftward
for i in range(1, 60):
    for j in CHARSET:
        reset()                     # clean DB before each candidate
        payload = j + flag + pad(a) + "AAAA" + "A"*i
        POST payload
        ct = GET -> base64 -> bytes
        if ct[0:16] == ct[b:c]:
            flag = j + flag
            break
```

`CHARSET` — printable ASCII (`a-z A-Z 0-9 _{}-...`), up to 95 candidates per byte. ~59 × 95 ≈ 5600 requests worst case, fewer with early exit.

## Pitfalls

### 1. `reset` after `break` never executes

```python
if match:
    flag = j + flag
    break
    reset()          # unreachable
else:
    reset()
```

On success the DB is not cleared — the post stays. On the next step the first candidate can **accidentally** match because the alignment is off (two posts in DB now), and a wrong byte gets appended to `flag`.

**Fix:** move `reset` to the top of the `for j` loop — before every POST.

### 2. `a = 0` at the 16-step boundary

The reset condition `i % 16 == 1` fires at `i=17`, so at `i=16` the padding becomes `bytes([0])*0` — empty, invalid PKCS#7, and the step is skipped.

**Fix:** reset `a` and shift the target block on `i % 16 == 0` (with special handling for `i=1`), or compute `a`, `b`, `c` from `i` instead of incrementally.

### 3. Initial `b, c`

At `i=1` the `}` lands at position 80, so the target block is `ct[80:96]`, not `ct[64:80]`.

**Fix:** verify empirically — after the first POST, check which block matches the probe block.

## Summary

The flag was recovered byte-by-byte from the end. The attack works because ECB encrypts equal blocks identically, and the server lets you **control the plaintext prefix** (posts come before the flag in `ROWID DESC` order) and **reset** the DB down to just the flag. Post alignment is the crux — without it `}` doesn't land in the right block and there's nothing to compare the probe against.
