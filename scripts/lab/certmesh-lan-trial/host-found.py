#!/usr/bin/env python3
# Gate 3 on a real Linux host: install for the whole machine, found with
# the type-back, account checks, sealing, no-words scan, mDNS advertisement
# check; then uninstall, remove every trace and restart the paused service.
# Run as root: sudo python3 host-found.py <dir-with-koi> <paused-unit> <lan-if>
import os, re, subprocess, sys, time, glob, json, shutil

BIN_DIR, PAUSED, LAN_IF = sys.argv[1], sys.argv[2], sys.argv[3]
WORK = os.path.join(BIN_DIR, "work")
os.makedirs(WORK, exist_ok=True)
results = []

def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if check and r.returncode != 0:
        raise SystemExit(f"FAILED: {cmd}\n{r.stdout}{r.stderr}")
    return r

def line(label, value):
    results.append((label, value))
    print(f"{label}: {value}", flush=True)

def read_until(stream, end):
    seen = b""
    while not seen.endswith(end):
        b = stream.read(1)
        if not b:
            raise SystemExit(f"FAILED: ended before {end!r}: {seen[-400:]!r}")
        seen += b
    return seen.decode()

started = time.strftime("%Y-%m-%d %H:%M:%S")
had_koi_bin = os.path.exists("/usr/local/bin/koi")
was_active = sh(f"systemctl is-active {PAUSED}", check=False).stdout.strip()
line("paused unit before", was_active)
cap = None
try:
    sh(f"systemctl stop {PAUSED}")
    line("paused unit", sh(f"systemctl is-active {PAUSED}", check=False).stdout.strip())
    line("host", f"{sh('hostname').stdout.strip()}; {sh('systemctl --version').stdout.splitlines()[0]}")

    os.makedirs("/etc/koi", exist_ok=True)
    with open("/etc/koi/config.toml", "w") as f:
        f.write("version = 1\nport = 5651\npeer_port = 5652\nacme_port = 5653\n"
                "no_dns = true\nno_runtime = true\nno_proxy = true\n")
    sh(f"install -m 0755 {BIN_DIR}/koi /usr/local/bin/koi-build")
    inst = sh("/usr/local/bin/koi-build install --machine", check=False)
    if inst.returncode != 0:
        print(inst.stdout[-1500:], inst.stderr[-1500:])
        print(sh("journalctl -u koi --no-pager | tail -40", check=False).stdout)
        raise SystemExit("FAILED: koi install")
    koi = shutil.which("koi") or "/usr/local/bin/koi-build"
    line("koi on PATH", koi)
    line("account", sh("id koi").stdout.strip())
    pid = sh("systemctl show -p MainPID --value koi").stdout.strip()
    line("process runs as", sh(f"ps -o user= -p {pid}").stdout.strip())
    line("state folder", sh("stat -c '%U %a %n' /var/lib/koi").stdout.strip())
    line("listening", " | ".join(l.split()[4] for l in sh("ss -ltnH").stdout.splitlines()
                                  if ":565" in l))

    cap = subprocess.Popen(["tcpdump", "-i", LAN_IF, "-U", "-w", f"{WORK}/found.pcap",
                            "udp port 5353 or tcp port 5652"], stderr=subprocess.DEVNULL)
    time.sleep(1)

    p = subprocess.Popen([koi, "certmesh", "found", "--name", "a", "--manual"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sheet = read_until(p.stdout, b"can take over the mesh.\n")
    words = re.findall(r"\d+\. (\S+)", sheet.split("Words:")[1])
    assert len(words) == 24, "sheet has no 24 words"
    pin = re.search(r"Pin:\s+(\S+)", sheet).group(1)
    sheet = None
    for _ in range(3):
        prompt = read_until(p.stderr, b": ")
        n = int(re.search(r"Type word (\d+)", prompt).group(1))
        p.stdin.write((words[n - 1] + "\n").encode()); p.stdin.flush()
    p.stdin.close()
    rest_out = p.stdout.read().decode(); rest_err = p.stderr.read().decode()
    if p.wait() != 0:
        raise SystemExit("FAILED: found: " + rest_err)
    line("Gate 3 founded", "one command and the type-back of 3 words")

    status = sh(f"{koi} certmesh status").stdout
    st = json.loads(status) if status.strip().startswith("{") else {}
    assert '"account": "koi (uid' in status, status[:400]
    line("status account", re.search(r'"account": "([^"]+)"', status).group(1))
    reach = re.search(r'"reach": "([^"]*)"', status)
    line("status reach", reach.group(1) if reach else "(none: not an all-powerful account)")
    key = re.search(r'"key": "([0-9a-f]{64})"', status).group(1)

    check = sh(f"{koi} certmesh check-sheet", input=f"{pin}\n{' '.join(words)}\n")
    line("Gate 3 sheet check, right words", check.stdout.strip().replace("\n", " ")[:160])
    wrong = list(words); wrong[5] = words[6] if words[6] != words[5] else words[7]
    bad = sh(f"{koi} certmesh check-sheet", check=False, input=f"{pin}\n{' '.join(wrong)}\n")
    line("Gate 3 sheet check, one wrong word", f"exit {bad.returncode}: {(bad.stdout + bad.stderr).strip()[:160]}")
    assert bad.returncode != 0
    assert '"number": 0' in sh(f"{koi} certmesh status").stdout

    for who, grp in [("nobody", "nogroup"), ("daemon", "daemon"), ("koi", "koi")]:
        r = sh(f"setpriv --reuid={who} --regid={grp} --clear-groups {koi} certmesh change --mode automatic",
               check=False, input="yes\n")
        line(f"Gate 3 {who} approves", f"exit {r.returncode}: {r.stderr.strip()[:120]}")
        assert r.returncode != 0
        r = sh(f"setpriv --reuid={who} --regid={grp} --clear-groups {koi} certmesh status", check=False)
        line(f"{who} reads status", f"exit {r.returncode}")
    sealed = "/var/lib/koi/sealed/koi-certmesh-operator-key-v1"
    sh(f"cp {sealed} {WORK}/k && chmod 644 {WORK}/k")
    for who, grp in [("nobody", "nogroup"), ("daemon", "daemon"), ("koi", "koi")]:
        r = sh(f"setpriv --reuid={who} --regid={grp} --clear-groups systemd-creds decrypt "
               f"--name=koi_koi-certmesh-operator-key-v1 {WORK}/k - | wc -c", check=False)
        line(f"Gate 3 {who} opens the operator key", f"{r.stdout.strip()} bytes")
        assert r.stdout.strip() == "0"
    os.remove(f"{WORK}/k")
    r = sh(f"{koi} certmesh change --mode automatic", input="yes\n")
    assert '"approved": true' in r.stdout, r.stdout[:400]
    line("Gate 3 root approves", "the mode change is approved")
    sh("systemctl restart koi"); time.sleep(3)
    r = sh(f"{koi} certmesh change --mode manual", input="yes\n")
    assert '"approved": true' in r.stdout, r.stdout[:400]
    line("after a restart, root approves", "approved (the sealed key opened through LoadCredentialEncrypted)")

    time.sleep(20)  # let mDNS announce a few times
    cap.terminate(); cap.wait(); cap = None
    pcap = open(f"{WORK}/found.pcap", "rb").read()
    line("mDNS advertisement on the LAN", "seen" if b"_koi-certmesh" in pcap else "NOT seen")
    keybytes = bytes.fromhex(key)
    for what, needle in [("machine key (raw)", keybytes), ("machine key (hex)", key.encode()),
                         ("machine key (HEX)", key.upper().encode())]:
        assert needle not in pcap, f"{what} in the capture"
    line("capture", f"{len(pcap)} bytes on {LAN_IF}: no machine key")

    needles = {f"words {i+1}-{i+3}": " ".join(words[i:i+3]).encode() for i in range(22)}
    files = [p for root in ["/var/lib/koi", "/run/koi", "/etc/koi", WORK, "/tmp"]
             for p in glob.glob(root + "/**", recursive=True) if os.path.isfile(p)]
    journal = sh(f"journalctl --no-pager -o cat --since '{started}'").stdout.encode()
    blobs = [(f, open(f, "rb").read()) for f in files if os.path.getsize(f) < 50_000_000]
    blobs += [("journal since the start", journal), ("printed after the sheet", (rest_out + rest_err).encode())]
    total = 0
    for name, data in blobs:
        total += len(data)
        for what, needle in needles.items():
            assert needle not in data, f"{what} found in {name}"
    line("Gate 3 scan", f"{len(blobs)} files and streams, {total} bytes, plus the capture: no words")
    words.clear(); pin = None
    print("PASSED")
finally:
    if cap:
        cap.terminate()
    print("== cleanup", flush=True)
    sh("/usr/local/bin/koi-build uninstall", check=False)
    sh("rm -rf /var/lib/koi /etc/koi /run/koi /usr/local/bin/koi-build", check=False)
    if not had_koi_bin:
        sh("rm -f /usr/local/bin/koi", check=False)
    shutil.rmtree(WORK, ignore_errors=True)
    print("koi account:", "removed" if sh("id koi", check=False).returncode else "STILL PRESENT")
    if was_active == "active":
        sh(f"systemctl start {PAUSED}", check=False)
    time.sleep(2)
    print(f"{PAUSED}:", sh(f"systemctl is-active {PAUSED}", check=False).stdout.strip())
    print("listening after:", " | ".join(l.split()[3] for l in sh("ss -ltnH").stdout.splitlines()
                                         if ":564" in l or ":565" in l))
