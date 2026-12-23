import subprocess, re

out = subprocess.check_output(["/challenge/dispatcher"], text=True)
m = re.search(r"TASK:\s*([0-9a-fA-F]+)", out)
hex_ct = m.group(1)
ct = bytearray(bytes.fromhex(hex_ct))

iv=ct[:16]
old = b"sleep" + bytes([11]) * 11
new = b"flag" + bytes([12]) * 12

iv = bytearray(iv)
for i in range(len(old)):
    iv[i] ^= old[i] ^ new[i]


new_ct = bytes(iv) + bytes(ct[16:])
#print(new_ct.hex())
task_line = f"TASK: {new_ct.hex()}"
p = subprocess.run(["/challenge/worker"], input=task_line + "\n", text=True, capture_output=False)
#print(p.stdout)
