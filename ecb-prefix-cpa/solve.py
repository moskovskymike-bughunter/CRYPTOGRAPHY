import requests, base64, re

CHARSET = (
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789"
    "_{}-!@#$%^&*()+=:;,.<>?/\\|~`'\"[]"
)

flag = ""

b = 64
c = 80

for i in range(1, 60):
    if i % 16 == 1:
        a = 16
        b += 16
        c += 16

    a -= 1

    for j in CHARSET:

        payload = (
            j.encode("latin")
            + flag.encode("latin")
            + bytes([a]) * a
            + b"AAAA"
            + b"A" * i
        )
        r = requests.post(
            "http://challenge.localhost/",
            data={"content": payload.decode("latin1")},
            allow_redirects=False,
        )
        # print(r.status_code)

        r = requests.get("http://challenge.localhost/")
        b64 = re.search(r"<pre>([^<]+)</pre>", r.text).group(1)
        ct = base64.b64decode(b64)

        if ct[0:16] == ct[b:c]:
            flag = j + flag
            requests.post("http://challenge.localhost/reset", allow_redirects=False)
            break
        else:
            requests.post("http://challenge.localhost/reset", allow_redirects=False)

print(flag)
