#!/usr/bin/env python3
# Run as root on a machine with Koi installed for the whole machine: gives
# its Koi a mesh's pin and addresses to call, on the local authority socket.
# No token may give a pin (plan Gate 9); this is the hand-built stand-in
# for joining that the LAN kits use. Prints the answer.
#
#   sudo python3 give_pin.py PIN [ADDRESS:PORT ...]
import json, socket, sys

SOCKET = "/run/koi/certmesh.sock"

if len(sys.argv) < 2:
    raise SystemExit("usage: give_pin.py PIN [ADDRESS:PORT ...]")
request = {"op": "pin", "pin": sys.argv[1], "hints": sys.argv[2:]}
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(60)
    s.connect(SOCKET)
    s.sendall(json.dumps(request).encode() + b"\n")
    answer = b""
    while not answer.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        answer += chunk
reply = json.loads(answer)
if "error" in reply:
    raise SystemExit("FAILED: pin: " + reply["error"])
print(json.dumps(reply, indent=2))
