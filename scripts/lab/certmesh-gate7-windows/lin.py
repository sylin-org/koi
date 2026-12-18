#!/usr/bin/env python3
# Gate 7 line 1 with a Windows client, Linux side (run as root on the host):
#   sudo python3 lin.py setup DIR     install, found NAME, invite all, serve an app
#   sudo python3 lin.py admit DIR     one admit with a yes
#   sudo python3 lin.py teardown DIR  leave, uninstall, undo, restart the paused unit
# Gate 7 lines 2, 7, 9 and 11 add: files, sign7, keep, oldserve, since, remove,
# restore, replace, policy. The words live in DIR/words.txt (0600) for the run
# and are shredded at teardown.
# Every change is written to DIR/changes.log with its undo.
# Environment: LAN, the network clients come from (for UFW, when active);
# PAUSE_UNIT, a unit to stop for the run and start again at teardown;
# NAME, the founder's name (default a).
import json, os, re, subprocess, sys, time

STEP, DIR = sys.argv[1], sys.argv[2]
PAUSED = os.environ.get("PAUSE_UNIT", "")
LAN = os.environ.get("LAN", "")
NAME = os.environ.get("NAME", "a")
UFW = bool(LAN) and subprocess.run("command -v ufw", shell=True, capture_output=True).returncode == 0
RULE = f"allow from {LAN} to any port 443 proto tcp comment koi-gate7-trial"


def sh(cmd, check=True, inp=None):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, input=inp)
    if check and r.returncode != 0:
        raise SystemExit(f"FAILED: {cmd}\n{r.stdout[-1500:]}{r.stderr[-1500:]}")
    return r


def say(*a):
    print(*a, flush=True)


def change(what, undo):
    with open(os.path.join(DIR, "changes.log"), "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {what} | undo: {undo}\n")


def read_until(stream, end):
    seen = b""
    while not seen.endswith(end):
        b = stream.read(1)
        if not b:
            raise SystemExit(f"FAILED: ended before {end!r}: {seen[-400:]!r}")
        seen += b
    return seen.decode()


def set_aside():
    if PAUSED:
        say("paused unit before:", sh(f"systemctl is-active {PAUSED}", check=False).stdout.strip())
        sh(f"systemctl stop {PAUSED}")
        change(f"stopped {PAUSED}", f"systemctl start {PAUSED}")
    if os.path.exists("/usr/local/bin/koi"):
        sh(f"cp -a /usr/local/bin/koi {DIR}/koi.before")
        change("saved /usr/local/bin/koi", f"cp -a {DIR}/koi.before /usr/local/bin/koi")
    if os.path.exists("/var/lib/koi"):
        sh("mv /var/lib/koi /var/lib/koi.before-gate7")
        change("moved /var/lib/koi aside", "rm -rf /var/lib/koi; mv /var/lib/koi.before-gate7 /var/lib/koi")


def serve_app(port):
    with open(os.path.join(DIR, "app.py"), "w") as f:
        f.write(
            "import http.server, sys\n"
            "log = open(sys.argv[2], 'a', buffering=1)\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        log.write(self.headers.get('User-Agent', '-') + '\\n')\n"
            "        self.send_response(200); self.end_headers()\n"
            "        self.wfile.write(b'KOI-APP-OK ' + self.path.encode())\n"
            "    def log_message(self, *a): pass\n"
            "http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\n")
    sh(f"systemd-run --unit koi-gate7-app python3 {DIR}/app.py {port} {DIR}/hits.log")
    change(f"unit koi-gate7-app (backend on 127.0.0.1:{port})", "systemctl stop koi-gate7-app")
    r = sh(f"koi proxy add app --listen 443 --backend 127.0.0.1:{port}", check=False)
    say("proxy add:", (r.stdout + r.stderr).strip().splitlines()[-3:], "exit", r.returncode)
    change("koi proxy add app --listen 443", "koi proxy remove app")
    if UFW:
        sh(f"ufw {RULE}")
        change(f"ufw {RULE}", f"ufw delete {RULE}")


def wait_status():
    for _ in range(60):
        if sh("koi status", check=False).returncode == 0:
            return
        time.sleep(1)


FILES = "/var/lib/koi/state/g7-files"


def words():
    return open(os.path.join(DIR, "words.txt")).read().strip()


def status():
    return json.loads(sh("koi --json certmesh status").stdout)


def resolves(host):
    return sh(f"getent hosts {host}", check=False).returncode == 0


def open_port(port):
    if UFW:
        rule = f"allow from {LAN} to any port {port} proto tcp comment koi-gate7-trial"
        sh(f"ufw {rule}")
        change(f"ufw {rule}", f"ufw delete {rule}")
        with open(os.path.join(DIR, "ufw-rules.txt"), "a") as f:
            f.write(rule + "\n")


def tls_unit(port, chain, key, tag):
    name = f"koi-gate7-tls-{port}"
    sh(f"systemd-run --unit {name} python3 {DIR}/tlsserve.py {chain} {key} - {port} {DIR}/hits-{port}.log {tag}")
    change(f"unit {name}", f"systemctl stop {name}")
    open_port(port)


def first_cert(path):
    text = open(path).read()
    return text.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"


if STEP == "join":
    set_aside()
    with open(os.path.join(DIR, "join.txt")) as f:
        string = f.read()
    inst = sh(f"{DIR}/koi install --machine --join -", check=False, inp=string)
    say("install:", (inst.stdout + inst.stderr).strip().splitlines()[-12:])
    change("koi install --machine --join", "koi uninstall")
    if inst.returncode != 0:
        raise SystemExit("FAILED: install")
    wait_status()
    serve_app(8089)

elif STEP == "setup":
    set_aside()
    inst = sh(f"{DIR}/koi install --machine", check=False)
    say("install:", (inst.stdout + inst.stderr).strip().splitlines()[-6:])
    change("koi install --machine", "koi uninstall")
    if inst.returncode != 0:
        raise SystemExit("FAILED: install")
    for _ in range(60):
        if sh("koi status", check=False).returncode == 0:
            break
        time.sleep(1)
    p = subprocess.Popen(["koi", "certmesh", "found", "--name", NAME], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sheet = read_until(p.stdout, b"can take over the mesh.\n")
    words = re.findall(r"\d+\. (\S+)", sheet.split("Words:")[1])
    fd = os.open(os.path.join(DIR, "words.txt"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, " ".join(words).encode()); os.close(fd)
    change("words.txt (test mesh words)", f"shred -u {DIR}/words.txt")
    for _ in range(3):
        n = int(re.search(r"Type word (\d+)", read_until(p.stderr, b": ")).group(1))
        p.stdin.write((words[n - 1] + "\n").encode())
        p.stdin.flush()
    p.stdin.close()
    p.stdout.read()
    err = p.stderr.read().decode()
    if p.wait() != 0:
        raise SystemExit("FAILED: found: " + err)
    say("founded:", NAME)
    r = sh("koi --json certmesh invite all", inp="yes\n")
    string = json.loads(r.stdout)["join_string"]
    with open(os.path.join(DIR, "join.txt"), "w") as f:
        f.write(string + "\n")
    say("join string written")
    with open(os.path.join(DIR, "app.py"), "w") as f:
        f.write(
            "import http.server, sys\n"
            "log = open(sys.argv[2], 'a', buffering=1)\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        log.write(self.headers.get('User-Agent', '-') + '\\n')\n"
            "        self.send_response(200); self.end_headers()\n"
            "        self.wfile.write(b'KOI-APP-OK ' + self.path.encode())\n"
            "    def log_message(self, *a): pass\n"
            "http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\n")
    sh(f"systemd-run --unit koi-gate7-app python3 {DIR}/app.py 8080 {DIR}/hits.log")
    change("unit koi-gate7-app (backend on 127.0.0.1:8080)", "systemctl stop koi-gate7-app")
    r = sh("koi proxy add app --listen 443 --backend 127.0.0.1:8080", check=False)
    say("proxy add:", (r.stdout + r.stderr).strip().splitlines()[-3:], "exit", r.returncode)
    change("koi proxy add app --listen 443", "koi proxy remove app")
    if UFW:
        say("ufw before the trial rule:", sh("ufw status | grep -c ALLOW", check=False).stdout.strip(), "ALLOW lines")
        sh(f"ufw {RULE}")
        change(f"ufw {RULE}", f"ufw delete {RULE}")
        say("koi rules in ufw:", sh("ufw status | grep -ci koi", check=False).stdout.strip())

elif STEP == "serve":
    serve_app(int(sys.argv[3]))

elif STEP == "admit":
    r = sh("koi certmesh admit", inp="yes\n", check=False)
    say("admit:", (r.stdout + r.stderr).strip().splitlines()[-4:], "exit", r.returncode)

elif STEP == "files":
    r = sh(f"koi certmesh web files {FILES} --reload true", check=False)
    say("web files:", (r.stdout + r.stderr).strip().splitlines()[-2:], "exit", r.returncode)
    for _ in range(60):
        if os.path.exists(f"{FILES}/fullchain.pem"):
            break
        time.sleep(1)
    say("files:", sorted(os.listdir(FILES)))

elif STEP == "sign7":
    base, names = int(sys.argv[3]), sys.argv[4:]
    work = os.path.join(DIR, "sign")
    os.makedirs(work, mode=0o700, exist_ok=True)
    sh(f"openssl pkey -inform DER -in /var/lib/koi/state/certmesh/web/key -out {work}/ma.key")
    open(f"{work}/ma.pem", "w").write(first_cert(f"{FILES}/chain.pem"))
    say("machine authority:", sh(f"openssl x509 -in {work}/ma.pem -noout -subject").stdout.strip())
    for i, n in enumerate(names):
        sh(f"openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {work}/{n}.key "
           f"-subj /CN={n} -out {work}/{n}.csr")
        open(f"{work}/{n}.ext", "w").write(
            f"subjectAltName=DNS:{n}\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:false\n")
        sh(f"openssl x509 -req -in {work}/{n}.csr -CA {work}/ma.pem -CAkey {work}/ma.key -CAcreateserial "
           f"-days 2 -extfile {work}/{n}.ext -out {work}/{n}.leaf")
        open(f"{work}/{n}.chain", "w").write(open(f"{work}/{n}.leaf").read() + open(f"{FILES}/chain.pem").read())
        tls_unit(base + i, f"{work}/{n}.chain", f"{work}/{n}.key", "SIGNED7")
        say(f"port {base + i}: a leaf for {n} under this machine's authority, signed by hand")
    os.remove(f"{work}/ma.key")

elif STEP == "keep":
    old = os.path.join(DIR, "old")
    os.makedirs(old, mode=0o700, exist_ok=True)
    for f in ("fullchain.pem", "key.pem"):
        sh(f"cp {FILES}/{f} {old}/{f}")
    say("kept:", sh(f"openssl x509 -in {old}/fullchain.pem -noout -serial -issuer").stdout.strip())

elif STEP == "oldserve":
    port = int(sys.argv[3])
    tls_unit(port, f"{DIR}/old/fullchain.pem", f"{DIR}/old/key.pem", "OLD")
    say(f"port {port}: the kept chain")

elif STEP == "since":
    time.sleep(61 - time.time() % 60)
    since = time.strftime("%Y-%m-%dT%H:%M", time.gmtime(time.time() - 30))  # the minute that just ended
    open(os.path.join(DIR, "since.txt"), "w").write(since)
    say("since:", since)

elif STEP == "remove":
    name, host = sys.argv[3], sys.argv[4]
    n0 = status()["number"]
    say(f"before: roster {n0}, {host} resolves: {resolves(host)}")
    r = sh(f"koi certmesh remove {name}", inp="yes\n", check=False)
    say("remove: exit", r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:])
    t0 = time.time(); adopted = gone = None
    while time.time() - t0 < 60 and gone is None:
        if adopted is None and status()["number"] > n0:
            adopted = time.time()
        if adopted is not None and not resolves(host):
            gone = time.time()
        time.sleep(0.05)
    say(f"line 8 here: adopted roster {status()['number']}; {host} stopped resolving "
        + (f"{gone - adopted:.2f} s after adopting" if gone else "NOT within 60 s"))

elif STEP == "restore":
    name, at = sys.argv[3], sys.argv[4]
    since = open(os.path.join(DIR, "since.txt")).read().strip()
    r = sh(f"koi --json certmesh recover --since {since} --restore {name} --keep-operators --at {at}",
           inp=words() + "\nyes\n", check=False)
    said = [l for l in r.stderr.splitlines() if l.startswith(("Since", "  ", "Epoch", "The web"))]
    say("recover --restore:", "exit", r.returncode, " | ".join(said)[:900])
    if r.returncode == 0:
        say("delivery:", json.loads(r.stdout).get("delivery", {}).get("summary"))
    else:
        say((r.stdout + r.stderr)[-1200:])

elif STEP == "replace":
    fp = lambda: sh("openssl x509 -in /etc/koi/certmesh-web-root.pem -noout -fingerprint -sha256").stdout.strip()
    anchors = lambda: sorted(a for a in os.listdir("/etc/ca-certificates/trust-source/anchors") if "koi" in a)
    old, before = fp(), anchors()
    r = sh("koi --json certmesh replace-web-root", inp=words() + "\nyes\n", check=False)
    say("replace-web-root: exit", r.returncode, (r.stdout + r.stderr).strip().splitlines()[-3:])
    new = None
    for _ in range(90):
        new = fp()
        if new != old:
            break
        time.sleep(1)
    say(f"line 11 here: root {old.split('=')[1][:23]}... -> {new.split('=')[1][:23]}...; "
        f"anchors before {before}, after {anchors()}")

elif STEP == "policy":
    pol = json.load(open("/etc/chromium/policies/managed/koi-certmesh.json"))
    say("Chromium policy: CACertificates", len(pol["CACertificates"]), "CADistrustedCertificates",
        len(pol["CADistrustedCertificates"]))
    s = status()
    say("roster", s["number"], "epoch", s.get("epoch"))

elif STEP == "teardown":
    extra = []
    if os.path.exists(os.path.join(DIR, "ufw-rules.txt")):
        extra = [f"ufw delete {r}" for r in open(os.path.join(DIR, "ufw-rules.txt")).read().splitlines() if r]
    for cmd in ("koi proxy remove app", "koi certmesh web no-files", "koi certmesh leave --yes", "koi uninstall",
                "systemctl stop koi-gate7-app", "systemctl stop 'koi-gate7-tls-*'",
                *([f"ufw delete {RULE}"] if UFW else []), *extra,
                f"rm -rf {DIR}/sign {DIR}/old", f"test ! -e {DIR}/words.txt || shred -u {DIR}/words.txt",
                f"test ! -e {DIR}/koi.before || cp -a {DIR}/koi.before /usr/local/bin/koi",
                "test ! -e /var/lib/koi.before-gate7 || { rm -rf /var/lib/koi; mv /var/lib/koi.before-gate7 /var/lib/koi; }",
                *([f"systemctl start {PAUSED}"] if PAUSED else [])):
        r = sh(cmd, check=False)
        say(f"{cmd}: exit {r.returncode}")
    if PAUSED:
        say("paused unit after:", sh(f"systemctl is-active {PAUSED}", check=False).stdout.strip())
    say("koi rules left in ufw:", sh("ufw status | grep -ci koi", check=False).stdout.strip())
    say("web root left:", sh("ls /usr/local/share/ca-certificates /etc/ca-certificates/trust-source/anchors 2>/dev/null | grep -ci koi", check=False).stdout.strip())
    say("name link left:", "yes" if os.path.exists("/sys/class/net/koi0") else "no")
    say("koi unit left:", sh("systemctl list-unit-files 'koi.service' | grep -c koi.service", check=False).stdout.strip())
    say("/usr/local/bin/koi:", sh("/usr/local/bin/koi --version 2>&1 | head -1", check=False).stdout.strip())
    say("/var/lib/koi restored:", os.path.isdir("/var/lib/koi/certmesh"))
