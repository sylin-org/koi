"""Driver for name-rule-windows.ps1. It runs as Local System, because
Certmesh starts only for Local System or Koi's own account. Its daemon is a
private process with a throwaway folder, and is never the installed service.

    python -I name-rule-windows.py KOI_EXE WORK_FOLDER

It writes PASS or FAIL lines to WORK_FOLDER/driver.log, then a last line of
PASSED or FAILED. The launcher removes whatever is left.
"""

import os
import re
import shutil
import subprocess
import sys
import time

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


env = dict(
    os.environ,
    KOI_DATA_DIR=os.path.join(work, "data"),
    ProgramData=work,
    KOI_NO_CREDENTIAL_STORE="1",
    KOI_LOG="info",
)
crumb = os.path.join(work, "koi", "koi.endpoint")
config = os.path.join(work, "koi.toml")
with open(config, "w") as f:
    f.write("version = 1\n")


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


def start():
    if os.path.exists(crumb):
        os.remove(crumb)
    p = subprocess.Popen(
        [koi, "--daemon", "--config", config, "--port", "0", "--http-bind", "127.0.0.1",
         "--peer-bind", "127.0.0.1", "--peer-port", "0", "--acme-port", "0",
         "--guest-port", "0", "--dns-port", "53", "--no-mdns", "--no-ipc", "--no-health",
         "--no-proxy", "--no-udp", "--no-runtime", "--no-mcp-http", "--no-webhooks"],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=open(os.path.join(work, "daemon.log"), "a"), creationflags=NO_WINDOW,
    )
    deadline = time.time() + 60
    while not (os.path.exists(crumb) and "dat:" in open(crumb).read()):
        if p.poll() is not None or time.time() > deadline:
            sys.exit("daemon did not start; see daemon.log")
        time.sleep(0.2)
    return p


def cli(args, typed=""):
    r = subprocess.run([koi, *args], env=env, input=typed, capture_output=True,
                       text=True, timeout=180, creationflags=NO_WINDOW)
    return r.returncode == 0, r.stdout + r.stderr


def read_until(stream, end):
    seen = b""
    while not seen.endswith(end):
        b = stream.read(1)
        if not b:
            sys.exit(f"found ended before {end!r}: {seen[-400:]!r}")
        seen += b
    return seen.decode(errors="replace")


daemon = None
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

    ok, said = cli(["certmesh", "leave", "--yes"])
    check("leave", ok, said.strip()[-200:])
    got = until(rule, lambda r: r == "", 30)
    check("leaving removes the name rule", got == "", got or "none")
    got = until(root, lambda r: r == "", 30)
    check("leaving removes the web root", got == "", got or "none")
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
    if daemon and daemon.poll() is None:
        daemon.kill()
        daemon.wait()
    # Koi's private folders admit Local System alone: removed here, so the
    # launcher can remove the rest.
    for left in os.listdir(work):
        if os.path.isdir(os.path.join(work, left)):
            shutil.rmtree(os.path.join(work, left), ignore_errors=True)
    say("FAILED: " + "; ".join(failed) if failed else "PASSED")
