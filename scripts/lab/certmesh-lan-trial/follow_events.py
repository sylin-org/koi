#!/usr/bin/env python3
# On the follower: follow /v1/events; on the first certmesh.peers_changed
# event whose peers no longer name the keeper, send one UDP datagram to the
# keeper (so the keeper times both ends on its own clock) and write a file.
# Usage: follow_events.py <http-port> <token> <keeper-key> <out-file> <keeper-ip> <udp-port>
import socket, sys, time, urllib.request

port, token, key, out, kip, kport = sys.argv[1:7]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/events",
                             headers={"x-koi-token": token})
with urllib.request.urlopen(req, timeout=120) as r:
    open(out + ".ready", "w").write("ready")
    for raw in r:
        line = raw.decode(errors="replace")
        if "certmesh.peers_changed" in line and key not in line and "\"keeper\"" not in line:
            sock.sendto(b"heard", (kip, int(kport)))
            open(out, "w").write(str(time.time_ns()))
            break
