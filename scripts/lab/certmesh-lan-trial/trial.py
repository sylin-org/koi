#!/usr/bin/env python3
# Two-machine Certmesh trial on a real LAN, driven from a third computer over SSH.
#
# The keeper K founds a mesh and admits the follower F. Then both machines
# change their peer port at the same moment, CYCLES times; after each change
# they must find each other again through mDNS. Next K removes F, and the time
# until F's application hears of it is measured on K's clock alone. Last, a
# capture of K's LAN interface is searched for either machine key.
#
# Both hosts need sudo without a password, python3 and curl; K needs tcpdump.
# Each host is restored in `finally`: Koi uninstalled, its folders removed,
# any /var/lib/koi and /usr/local/bin/koi that were there before put back, any
# ufw rules this trial added deleted, and an optional unit that was paused
# started again.
#
# Settings, all from the environment:
#   KOI_TRIAL_KEEPER    ssh arguments for K, e.g. "-i ~/.ssh/key user@keeper"
#   KOI_TRIAL_FOLLOWER  ssh arguments for F
#   KOI_TRIAL_KEEPER_ADDR  K's LAN address (F is given it as a hint)
#   KOI_TRIAL_KEEPER_IF    K's LAN interface, for the capture
#   KOI_TRIAL_LAN       the LAN's range, for ufw rules, e.g. 192.0.2.0/24
#   KOI_TRIAL_BIN       a Linux koi binary built from this tree
#   KOI_TRIAL_PAUSE     optional: a systemd unit to stop on both hosts during the trial
#   KOI_TRIAL_CYCLES    optional: how many port changes (default 30)
#   KOI_TRIAL_DEBUG     optional: 1 runs Koi with debug logs for certmesh and mDNS
# A failed rejoin writes rejoin-fail-<cycle>.txt (statuses, mDNS snapshots,
# journals, avahi-browse) beside this script and carries on.
import json, os, re, shlex, subprocess, time

HERE = os.path.dirname(os.path.abspath(__file__))
SSH = ["ssh", "-o", "BatchMode=yes"]
K_ARGS = shlex.split(os.path.expanduser(os.environ["KOI_TRIAL_KEEPER"]))
F_ARGS = shlex.split(os.path.expanduser(os.environ["KOI_TRIAL_FOLLOWER"]))
K, F = SSH + K_ARGS, SSH + F_ARGS
K_ADDR = os.environ["KOI_TRIAL_KEEPER_ADDR"]
K_IF = os.environ["KOI_TRIAL_KEEPER_IF"]
LAN = os.environ["KOI_TRIAL_LAN"]
BIN = os.environ["KOI_TRIAL_BIN"]
PAUSE = os.environ.get("KOI_TRIAL_PAUSE", "")
CYCLES = int(os.environ.get("KOI_TRIAL_CYCLES", "30"))
DEBUG = os.environ.get("KOI_TRIAL_DEBUG") == "1"
HOSTS = [("K", K, K_ARGS), ("F", F, F_ARGS)]
TRIAL = "koi-certmesh-trial"
HTTP, ANSWER = 5651, 5699
PORTS = [5662, 5672, 5682, 5692, 5652]
CONF = ('version = 1\\nport = 5651\\npeer_port = {peer}\\nacme_port = 5653\\n'
        'no_dns = true\\nno_runtime = true\\nno_proxy = true\\n')
log = []


def run(host, cmd, check=True, input=None, timeout=180):
    r = subprocess.run(host + ["bash -c " + shlex.quote(cmd)], capture_output=True, text=True,
                       input=input, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"FAILED on {host[-1]}: {cmd}\n{r.stdout[-1500:]}{r.stderr[-1500:]}")
    return r.stdout.strip()


def line(label, value):
    log.append(f"{label}: {value}")
    print(f"{label}: {value}", flush=True)


def put(args, files):
    # scp takes the same options as ssh; the destination is the last argument.
    *options, dest = args
    subprocess.run(["scp", "-q", "-o", "BatchMode=yes"] + options + files + [f"{dest}:{TRIAL}/"],
                   check=True, capture_output=True)


def write_conf(host, peer):
    run(host, f"sudo mkdir -p /etc/koi && printf '{CONF.format(peer=peer)}' | sudo tee /etc/koi/config.toml >/dev/null")


def status(host):
    return run(host, "sudo koi certmesh status")


def token(host):
    return (run(host, "sudo koi token show --force", check=False).splitlines()[-1:] or [""])[0].strip()


def peers(host, tok):
    return run(host, f"curl -sS -H 'x-koi-token: {tok}' http://127.0.0.1:{HTTP}/v1/certmesh/peers", check=False)


def wait_until(what, test, limit):
    t0 = time.time()
    while time.time() - t0 < limit:
        if test():
            return time.time() - t0
        time.sleep(0.5)
    raise SystemExit(f"FAILED: {what} not within {limit} s")


def save_failure(cycle):
    with open(os.path.join(HERE, f"rejoin-fail-{cycle}.txt"), "w") as f:
        for name, host, _ in HOSTS:
            tok = token(host)
            f.write(f"--- {name} status\n{status(host)}\n")
            f.write(f"--- {name} mdns snapshot\n" + run(host, f"curl -sS -H 'x-koi-token: {tok}' "
                    f"http://127.0.0.1:{HTTP}/v1/mdns/snapshot", check=False) + "\n")
            f.write(f"--- {name} journal\n" + run(host, "sudo journalctl -u koi --no-pager -o cat -n 200 "
                    "| grep -iv token", check=False) + "\n")
            f.write(f"--- {name} avahi-browse\n" + run(host, "timeout 8 avahi-browse -rpt _koi-certmesh._tcp 2>&1",
                    check=False) + "\n")


state = {}
try:
    # ---- prepare both hosts
    for name, host, args in HOSTS:
        if PAUSE:
            state[name + "_paused"] = run(host, f"systemctl is-active {PAUSE}", check=False)
            run(host, f"sudo systemctl stop {PAUSE}", check=False)
        state[name + "_old_state"] = run(host, "sudo test -e /var/lib/koi && echo yes || echo no")
        if state[name + "_old_state"] == "yes":
            run(host, "sudo mv /var/lib/koi /var/lib/koi.pre-certmesh-trial")
        state[name + "_old_bin"] = run(host, "test -e /usr/local/bin/koi && echo yes || echo no")
        if state[name + "_old_bin"] == "yes":
            run(host, "sudo cp -p /usr/local/bin/koi /usr/local/bin/koi.pre-certmesh-trial")
        state[name + "_ufw"] = "active" in run(host, "sudo ufw status 2>/dev/null | head -1", check=False)
        if state[name + "_ufw"]:
            run(host, f"sudo ufw allow from {LAN} to any port 5652:{ANSWER} proto tcp comment {TRIAL}")
            run(host, f"sudo ufw allow from {LAN} to any port {ANSWER} proto udp comment {TRIAL}")
            run(host, f"sudo ufw allow from {LAN} to any port 5353 proto udp comment {TRIAL}")
        state[name + "_prepared"] = True
        run(host, f"mkdir -p ~/{TRIAL}")
        put(args, [BIN] + [os.path.join(HERE, f) for f in
                           ("found_keeper.py", "follow_events.py", "approve_timed.py")])
        write_conf(host, PORTS[-1])
        run(host, f"sudo install -m 0755 ~/{TRIAL}/koi /usr/local/bin/koi-build && sudo /usr/local/bin/koi-build install --machine")
        if DEBUG:
            run(host, "sudo mkdir -p /etc/systemd/system/koi.service.d && printf '[Service]\\n"
                      "Environment=KOI_LOG=info,koi_certmesh=debug,koi_compose=debug,koi_mdns=debug\\n' "
                      "| sudo tee /etc/systemd/system/koi.service.d/90-trial-debug.conf >/dev/null "
                      "&& sudo systemctl daemon-reload && sudo systemctl restart koi")
        line(f"{name} installed", run(host, "systemctl show -p User --value koi") + " / " +
             run(host, "uname -r") + " / " + run(host, "systemctl --version | head -1"))

    # capture on the keeper for the whole trial
    run(K, f"sudo sh -c 'nohup tcpdump -i {K_IF} -U -w /tmp/koi-trial.pcap "
           f"\"udp port 5353 or tcp portrange 5652-{ANSWER} or udp port {ANSWER}\" >/dev/null 2>&1 & "
           f"echo $! > /tmp/koi-trial.tcpdump.pid'")

    # ---- found on K, give F the pin and K's address, admit F
    founded = json.loads(run(K, f"sudo python3 ~/{TRIAL}/found_keeper.py"))
    pin, kkey = founded["pin"], founded["key"]
    line("keeper founded", f"key {kkey[:12]}…")
    ftoken = token(F)
    run(F, f"curl -sS -X POST -H 'x-koi-token: {ftoken}' -H 'content-type: application/json' "
           f"--data '{json.dumps({'pin': pin, 'hints': [f'{K_ADDR}:{PORTS[-1]}']})}' "
           f"http://127.0.0.1:{HTTP}/v1/certmesh/pin")
    fkey = re.search(r'"key": "([0-9a-f]{64})"', status(F)).group(1)
    line("follower key", fkey[:12] + "…")
    joined = lambda: kkey in peers(F, ftoken) or "keeper" in peers(F, ftoken)
    run(K, f"sudo koi certmesh change --admit follower={fkey}", input="yes\n")
    took = wait_until("follower verifies the keeper", joined, 60)
    line("admitted and joined over the LAN", f"{took:.1f} s after the approval was sent")

    # ---- every peer address changes at once, CYCLES times
    ok = 0
    for cycle in range(1, CYCLES + 1):
        port = PORTS[(cycle - 1) % len(PORTS)]
        for _, host, _ in HOSTS:
            write_conf(host, port)
        t0 = time.time()
        for _, host, _ in HOSTS:
            run(host, "sudo systemctl restart koi")
        wait_until("follower answers again", lambda: token(F) != "", 30)
        ftoken = token(F)
        try:
            wait_until("rejoin", joined, 60)
            ok += 1
            line(f"cycle {cycle}: all peer addresses moved to {port}; rejoined",
                 f"{time.time() - t0:.1f} s after the restarts began")
        except SystemExit:
            line(f"cycle {cycle}: all peer addresses moved to {port}", "NOT rejoined within 60 s")
            save_failure(cycle)
            wait_until("rejoin, late", joined, 120)
            line(f"cycle {cycle}", f"rejoined late, {time.time() - t0:.1f} s after the restarts began")
    line("mDNS rejoin within 60 s", f"{ok} of {CYCLES} cycles")

    # ---- removal timing, both ends on the keeper's clock
    run(F, f"rm -f ~/{TRIAL}/heard ~/{TRIAL}/heard.ready")
    follower = subprocess.Popen(F + [f"python3 ~/{TRIAL}/follow_events.py {HTTP} {ftoken} {kkey} "
                                     f"~/{TRIAL}/heard {K_ADDR} {ANSWER}"])
    wait_until("follower subscribed",
               lambda: run(F, f"test -e ~/{TRIAL}/heard.ready && echo y || echo n") == "y", 30)
    prepared = re.search(r'"prepared": *"([0-9a-f]{64})"',
                         run(K, "sudo koi certmesh change --remove follower --prepare-only")).group(1)
    timed = run(K, f"sudo python3 ~/{TRIAL}/approve_timed.py {prepared} {ANSWER}")
    follower.wait(timeout=10)
    line("removal reached the follower's application", f"{timed.split()[0]} ms from the approval's start to "
         "the follower's datagram, both on the keeper's clock (includes the approve command's start and "
         "signing, and one LAN datagram)")
    fstat = json.loads(status(F))
    line("follower after removal", {k: fstat.get(k) for k in ("state", "state_reason", "number")})

    # ---- capture
    run(K, "sudo kill $(cat /tmp/koi-trial.tcpdump.pid); sleep 1")
    found = run(K, "sudo python3 -c " + shlex.quote(
        "import sys; d=open('/tmp/koi-trial.pcap','rb').read(); ks=sys.argv[1:];"
        "hits=[k[:8] for k in ks for n in (bytes.fromhex(k), k.encode(), k.upper().encode()) if n in d];"
        "print(len(d), b'_koi-certmesh' in d, hits)") + f" {kkey} {fkey}")
    size, advert, hits = found.split(" ", 2)
    line("capture on the keeper's LAN interface", f"{size} bytes; certmesh advertisement seen: {advert}; "
         f"machine keys found: {hits}")
    print("PASSED")
finally:
    print("== restoring both hosts", flush=True)
    run(K, "sudo kill $(cat /tmp/koi-trial.tcpdump.pid 2>/dev/null) 2>/dev/null; "
           "sudo rm -f /tmp/koi-trial.pcap /tmp/koi-trial.tcpdump.pid", check=False)
    for name, host, _ in HOSTS:
        if not state.get(name + "_prepared"):
            continue
        run(host, "sudo /usr/local/bin/koi-build uninstall", check=False)
        run(host, "sudo rm -rf /var/lib/koi /etc/koi /run/koi /usr/local/bin/koi-build "
                  "/etc/systemd/system/koi.service.d && sudo systemctl daemon-reload", check=False)
        if state.get(name + "_old_bin") == "yes":
            run(host, "sudo mv -f /usr/local/bin/koi.pre-certmesh-trial /usr/local/bin/koi", check=False)
        else:
            run(host, "sudo rm -f /usr/local/bin/koi", check=False)
        if state.get(name + "_old_state") == "yes":
            run(host, "sudo mv /var/lib/koi.pre-certmesh-trial /var/lib/koi", check=False)
        if state.get(name + "_ufw"):
            rules = run(host, f"sudo ufw status numbered | grep {TRIAL} "
                              "| sed -E 's/^\\[ *([0-9]+)\\].*/\\1/' | sort -rn", check=False)
            for n in rules.split():
                run(host, f"yes | sudo ufw delete {n}", check=False)
        run(host, f"rm -rf ~/{TRIAL}", check=False)
    for name, host, _ in HOSTS:
        if PAUSE and state.get(name + "_paused") == "active":
            run(host, f"sudo systemctl start {PAUSE}", check=False)
    time.sleep(2)
    for name, host, _ in HOSTS:
        print(name, f"{PAUSE or 'paused unit'}:", run(host, f"systemctl is-active {PAUSE}", check=False) if PAUSE else "-",
              "| koi account:", "removed" if "no such user" in run(host, "id koi 2>&1", check=False) else "PRESENT",
              "| /var/lib/koi:", run(host, "sudo ls -ld /var/lib/koi 2>&1 | cut -c1-40", check=False),
              "| /usr/local/bin/koi:", run(host, "ls -l /usr/local/bin/koi 2>&1 | cut -c1-60", check=False),
              "| ufw trial rules left:", run(host, f"sudo ufw status 2>/dev/null | grep -c {TRIAL}", check=False))
    open(os.path.join(HERE, "trial.log"), "w").write("\n".join(map(str, log)) + "\n")
