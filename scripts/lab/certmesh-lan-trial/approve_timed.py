#!/usr/bin/env python3
# On the keeper, as root: wait for the follower's UDP datagram while
# approving a prepared change, and print milliseconds from the approval's
# start to the datagram's arrival, both on this machine's clock.
# Usage: approve_timed.py <prepared-id> <udp-port>
import socket, subprocess, sys, time

prepared, port = sys.argv[1], int(sys.argv[2])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", port))
sock.settimeout(30)
start = time.monotonic_ns()
p = subprocess.Popen(["koi", "certmesh", "approve", prepared], stdin=subprocess.PIPE,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
p.stdin.write(b"yes\n"); p.stdin.close()
data, _ = sock.recvfrom(64)
heard = time.monotonic_ns()
p.wait(timeout=30); out = p.stdout.read()
print(f"{(heard - start) / 1e6:.1f} {p.returncode} {out.decode()[:200].strip()!r}")
