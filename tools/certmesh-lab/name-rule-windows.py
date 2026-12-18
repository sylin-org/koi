"""Driver for name-rule-windows.ps1. It runs as Local System, because
Certmesh starts only for Local System or Koi's own account. Its daemons are
private processes with throwaway folders, never the installed service: A,
which founds and holds the name rule, and B, which joins so that A can
remove it (distrust, row 0.2).

    python -I name-rule-windows.py KOI_EXE WORK_FOLDER

It writes PASS or FAIL lines to WORK_FOLDER/driver.log, then a last line of
PASSED or FAILED. The launcher removes whatever is left.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

koi, work = sys.argv[1], sys.argv[2]
SUFFIX = "home.internal"
PROBE, AT = "probe." + SUFFIX, "127.0.0.77"
OUTSIDE = "deb.debian.org"
COMMENT = "Koi Certmesh name rule"
NO_WINDOW = 0x08000000
log = open(os.path.join(work, "driver.log"), "w", buffering=1, encoding="utf-8")
failed = []


def say(line):
    print(line, file=log)


def check(what, ok, saw):
    say(f"{'PASS' if ok else 'FAIL'}  {what}: {saw}")
    if not ok:
        failed.append(what)


def folder(path):
    """A daemon's folder, environment, breadcrumb and configuration."""
    os.makedirs(path, exist_ok=True)
    config = os.path.join(path, "koi.toml")
    with open(config, "w") as f:
        f.write("version = 1\n")
    return {
        "path": path,
        "env": dict(os.environ, KOI_DATA_DIR=os.path.join(path, "data"), ProgramData=path,
                    KOI_NO_CREDENTIAL_STORE="1", KOI_LOG="info"),
        "crumb": os.path.join(path, "koi", "koi.endpoint"),
        "config": config,
    }


A = folder(work)
B = folder(os.path.join(work, "b"))
env = A["env"]


def ps(script):
    r = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=60, creationflags=NO_WINDOW,
    )
    return r.stdout.strip()


def rule():
    """Koi's NRPT rules, as 'name namespace servers' joined by ';'."""
    return ps(
        f"@(Get-DnsClientNrptRule | Where-Object Comment -eq '{COMMENT}' | ForEach-Object "
        "{ $_.Name + ' ' + (@($_.Namespace) -join ',') + ' ' + (@($_.NameServers) -join ',') }) -join ';'"
    )


def root():
    return ps(
        "@(Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object Subject -eq "
        f"'CN=Koi web root {SUFFIX}' | ForEach-Object Thumbprint) -join ';'"
    )


def resolve(name):
    """What the DNS Client, which applies NRPT, answers for `name`."""
    return ps(
        f"Clear-DnsClientCache; (Resolve-DnsName {name} -Type A -DnsOnly -ErrorAction SilentlyContinue"
        " | Where-Object Type -eq A | Select-Object -First 1).IPAddress"
    )


def until(probe, want, seconds):
    deadline = time.time() + seconds
    while True:
        got = probe()
        if want(got) or time.time() > deadline:
            return got
        time.sleep(0.5)


def start(d=A, dns=True):
    """A private daemon on `d`. Only A runs DNS (port 53) and so the name rule."""
    if os.path.exists(d["crumb"]):
        os.remove(d["crumb"])
    p = subprocess.Popen(
        [koi, "--daemon", "--config", d["config"], "--port", "0", "--http-bind", "127.0.0.1",
         "--peer-bind", "127.0.0.1", "--peer-port", "0", "--acme-port", "0",
         "--guest-port", "0", *(["--dns-port", "53"] if dns else ["--no-dns"]), "--no-mdns",
         "--no-ipc", "--no-health", "--no-proxy", "--no-udp", "--no-runtime", "--no-mcp-http",
         "--no-webhooks"],
        env=d["env"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=open(os.path.join(d["path"], "daemon.log"), "a"), creationflags=NO_WINDOW,
    )
    deadline = time.time() + 60
    while not (os.path.exists(d["crumb"]) and "dat:" in open(d["crumb"]).read()):
        if p.poll() is not None or time.time() > deadline:
            sys.exit("daemon did not start; see daemon.log")
        time.sleep(0.2)
    return p


def cli(args, typed="", d=A):
    r = subprocess.run([koi, *args], env=d["env"], input=typed, capture_output=True,
                       text=True, timeout=180, creationflags=NO_WINDOW)
    return r.returncode == 0, r.stdout + r.stderr


def cli_json(args, typed="", d=A):
    """`koi --json ...`: the answer on standard output, or None."""
    r = subprocess.run([koi, "--json", *args], env=d["env"], input=typed, capture_output=True,
                       text=True, timeout=180, creationflags=NO_WINDOW)
    try:
        return json.loads(r.stdout) if r.returncode == 0 else None
    except ValueError:
        return None


def status(d):
    lines = open(d["crumb"]).read().split()
    request = urllib.request.Request(lines[0] + "/v1/certmesh/status",
                                     headers={"x-koi-token": lines[1].removeprefix("dat:")})
    with urllib.request.urlopen(request, timeout=10) as answer:
        return json.load(answer)


def distrusted_here():
    """Mesh authorities in the machine's Untrusted Certificates store."""
    return ps(
        "@(Get-ChildItem Cert:\\LocalMachine\\Disallowed | Where-Object Subject -like "
        f"'CN=Koi * authority *{SUFFIX}*' | ForEach-Object Subject) -join ';'"
    )


def read_until(stream, end):
    seen = b""
    while not seen.endswith(end):
        b = stream.read(1)
        if not b:
            sys.exit(f"found ended before {end!r}: {seen[-400:]!r}")
        seen += b
    return seen.decode(errors="replace")


daemon = b = None
try:
    outside_before = resolve(OUTSIDE)
    say(f"before: {OUTSIDE} -> {outside_before or 'nothing'}; {PROBE} -> {resolve(PROBE) or 'nothing'}; "
        f"Koi rules: {rule() or 'none'}")
    daemon = start()

    # Found, typing back the words the sheet asks for.
    p = subprocess.Popen([koi, "certmesh", "found", "--name", "win", "--suffix", SUFFIX],
                         env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, creationflags=NO_WINDOW)
    sheet = read_until(p.stdout, b"can take over the mesh.\n")
    words = re.findall(r"\d+\. (\S+)", sheet.split("Words:")[1])
    for _ in range(3):
        n = int(re.search(r"Type word (\d+)", read_until(p.stderr, b": ")).group(1))
        p.stdin.write((words[n - 1] + "\n").encode())
        p.stdin.flush()
    p.stdin.close()
    p.stdout.read()
    err = p.stderr.read().decode(errors="replace")
    check("found", p.wait() == 0, "founded" if p.returncode == 0 else err[-300:])

    got = until(rule, lambda r: f".{SUFFIX} 127.0.0.1" in r, 30)
    check("the name rule is set", f".{SUFFIX} 127.0.0.1" in got, got or "none")
    rule_name = got.split(" ")[0] if got else ""
    check("the web root is installed", bool(until(root, bool, 30)), root() or "none")

    ok, said = cli(["certmesh", "guest", "add", "probe", AT], "yes\n")
    check("guest add (a name only Koi knows)", ok, said.strip().splitlines()[-1] if said.strip() else "")
    got = until(lambda: resolve(PROBE), lambda a: a == AT, 30)
    check(f"{PROBE} through the system resolver", got == AT, got or "nothing")
    got = resolve(OUTSIDE)
    check(f"{OUTSIDE} outside the suffix", bool(got) == bool(outside_before), got or "nothing")

    # A restart must not take the rule or the root away, even for a moment:
    # watch both past the empty-at-start grace (60 s).
    daemon.kill()
    daemon.wait()
    thumb = root()
    daemon = start()
    gaps, polls, end = [], 0, time.time() + 75
    while time.time() < end:
        r, t = rule(), root()
        polls += 1
        if not r.startswith(rule_name + " ") or t != thumb:
            gaps.append(f"{time.strftime('%H:%M:%S')} rule={r or 'none'} root={t or 'none'}")
        time.sleep(1)
    check("rule and root kept through a restart", not gaps and bool(rule_name),
          f"{polls} looks over 75 s, {len(gaps)} changed" + (f": {gaps[:3]}" if gaps else ""))
    got = until(lambda: resolve(PROBE), lambda a: a == AT, 30)
    check(f"{PROBE} after the restart", got == AT, got or "nothing")

    # Distrust (row 0.2): B joins through invite all and one admit, stops,
    # and A removes it. B is stopped first so that only A acts on the
    # machine's stores, as on a machine of its own.
    answer = cli_json(["certmesh", "invite", "all"], "yes\n") or {}
    string = answer.get("join_string", "")
    check("invite all", bool(string), "a join string" if string else f"answer {answer}")
    b = start(B, dns=False)
    ok, said = cli(["--json", "certmesh", "join", "--name", "b"], string + "\n", B)
    check("B joins with the string", ok, "asked" if ok else said.strip()[-200:])
    waiting = until(lambda: status(A).get("waiting") or [], lambda w: len(w) == 1, 30)
    ok, said = cli(["certmesh", "admit"], "yes\n")
    check("one admit", ok and len(waiting) == 1, said.strip().splitlines()[-1] if said.strip() else "")
    joined = until(lambda: status(B), lambda st: st.get("joining") is None and
                   st.get("number") == status(A).get("number"), 30)
    check("B is a member", joined.get("joining") is None, f"B at roster {joined.get('number')}")
    b.kill()
    b.wait()
    check("nothing distrusted before the removal", distrusted_here() == "", distrusted_here() or "none")
    ok, said = cli(["certmesh", "remove", "b"], "yes\n")
    check("A removes B", ok, said.strip().splitlines()[-1] if said.strip() else "")
    got = until(distrusted_here, lambda d: f"b.{SUFFIX}" in d, 30)
    check("B's authority is in the machine's Untrusted Certificates", f"b.{SUFFIX}" in got,
          got or "none")

    ok, said = cli(["certmesh", "leave", "--yes"])
    check("leave", ok, said.strip()[-200:])
    got = until(rule, lambda r: r == "", 30)
    check("leaving removes the name rule", got == "", got or "none")
    got = until(root, lambda r: r == "", 30)
    check("leaving removes the web root", got == "", got or "none")
    got = until(distrusted_here, lambda d: d == "", 30)
    check("leaving removes Koi's distrust", got == "", got or "none")
    got = resolve(PROBE)
    check(f"{PROBE} after leaving", not got, got or "nothing")
    got = resolve(OUTSIDE)
    check(f"{OUTSIDE} after leaving", bool(got) == bool(outside_before), got or "nothing")
except SystemExit as e:
    failed.append(str(e))
    say(f"FAIL  {e}")
except Exception as e:  # noqa: BLE001 - the log is the only output
    failed.append(repr(e))
    say(f"FAIL  {e!r}")
finally:
    for p in (daemon, b):
        if p and p.poll() is None:
            p.kill()
            p.wait()
    # Koi's private folders admit Local System alone: removed here, so the
    # launcher can remove the rest.
    for left in os.listdir(work):
        if os.path.isdir(os.path.join(work, left)):
            shutil.rmtree(os.path.join(work, left), ignore_errors=True)
    say("FAILED: " + "; ".join(failed) if failed else "PASSED")
