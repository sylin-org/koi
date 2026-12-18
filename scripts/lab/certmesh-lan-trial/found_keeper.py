#!/usr/bin/env python3
# Run as root on the keeper: found a mesh with the type-back and print the
# pin and this machine's key as JSON. The words stay in memory only.
import json, re, subprocess, sys

def read_until(stream, end):
    seen = b""
    while not seen.endswith(end):
        b = stream.read(1)
        if not b:
            raise SystemExit(f"FAILED: ended before {end!r}")
        seen += b
    return seen.decode()

p = subprocess.Popen(["koi", "certmesh", "found", "--name", "keeper"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
sheet = read_until(p.stdout, b"can take over the mesh.\n")
words = re.findall(r"\d+\. (\S+)", sheet.split("Words:")[1])
pin = re.search(r"Pin:\s+(\S+)", sheet).group(1)
sheet = None
for _ in range(3):
    prompt = read_until(p.stderr, b": ")
    n = int(re.search(r"Type word (\d+)", prompt).group(1))
    p.stdin.write((words[n - 1] + "\n").encode()); p.stdin.flush()
p.stdin.close()
p.stdout.read(); err = p.stderr.read().decode()
if p.wait() != 0:
    raise SystemExit("FAILED: found: " + err)
words.clear()
status = subprocess.run(["koi", "certmesh", "status"], capture_output=True, text=True).stdout
key = re.search(r'"key": "([0-9a-f]{64})"', status).group(1)
print(json.dumps({"pin": pin, "key": key}))
