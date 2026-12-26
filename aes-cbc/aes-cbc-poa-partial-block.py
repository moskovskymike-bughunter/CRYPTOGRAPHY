import subprocess, re


p = subprocess.run(
    ["/challenge/worker"],
    input="TASK: " + "00"*16 + "\n",
    text=True,
    capture_output=True,
    timeout=5,
)

out = (p.stdout or "" )+ (p.stderr or "")
print(out)
m = re.search(r'\d+', out)
psw_length=int(m.group())

out_pw = subprocess.check_output(["/challenge/dispatcher", "pw"], text=True)

pw=re.search(r"TASK:\s*([0-9a-fA-F]+)", out_pw)

hex_pw = pw.group(1)

ct_pw=bytearray(bytes.fromhex(hex_pw))



suffix=b""
iv_pw = ct_pw[:16]
C1 = ct_pw[16:32]
print(len(iv_pw))


pad_byte = 16 - psw_length


dec_pad = bytes(x ^ pad_byte for x in iv_pw[pad_byte:16])


for k in range(1, 9):
    pad_byte_=pad_byte+k
    iv_pad = bytes(x ^ pad_byte_ for x in dec_pad)
    for ch in range(256):
        iv_prime = bytearray(iv_pw)
        iv_prime[pad_byte:16] = iv_pad
        iv_prime[pad_byte-len(suffix):pad_byte] = bytes([
            iv_pw[pad_byte - len(suffix) + j] ^ suffix[j] ^ pad_byte_
            for j in range(len(suffix))
        ])
        iv_prime[pad_byte-len(suffix)-1] = iv_pw[pad_byte-len(suffix)-1] ^ ch ^ pad_byte_
    #print(iv_pw[pad_byte-1])

        mod_hex = (bytes(iv_prime) + C1).hex()
        p = subprocess.run(
            ["/challenge/worker"],
            input=f"TASK: {mod_hex}\n",
            text=True,
            capture_output=True,
        )
        out = (p.stdout + p.stderr).lower()

        if "padding is incorrect" not in out:
            p_p= ch
            print("P_1[int(pad_byte-1)] =", ch, hex(ch))
            print(out)
            suffix = bytes([ch]) + suffix
            print("Suffix: " + str(ch))
            break

print(suffix)
