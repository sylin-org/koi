# Gate 7 with Windows on a LAN

The scripts behind the ledger's "Gate 7 lines 2, 7, 9 and 11 with Windows,
2026-12-18": a Windows machine with Koi installed (Local System) as both
client and serving machine, a Linux founder (A) and a second Linux member
(C). As run that day, then with the machines' names, addresses, paused
services and tool paths made parameters, and `g7.sh` and `hits.ps1`
replacing per-machine copies. Parse-checked after that change, not run
again. Lines 1, 8 and 12 with Windows ran earlier with earlier versions of
these scripts.

They install and uninstall Koi and change trust stores, resolvers and
firewalls. Run them only on machines you own and can put back.

| Script | Where | What |
|---|---|---|
| `win-g7.ps1` | Windows, elevated once | Fixed steps: swap, serve, files, sign7, keepold, oldserve, observe, reset, restore |
| `sys-sign7.ps1`, `sys-keepold.ps1` | Windows, as Local System | Hand signing with the machine-authority key; keeping the served chain |
| `win-open.ps1` | Windows, as the person | Chrome, Edge and curl.exe, each fresh |
| `winapp.py` | Windows, as the person | The backend behind Koi's proxy |
| `lin.py` | Linux, as root | Every Linux step, each change logged with its undo |
| `linclient.sh` | Linux, as the person | curl and Firefox, each fresh |
| `tlsserve.py` | both | The stand-in TLS server: logs User-Agents, reloads on a flag |
| `g7.sh`, `hits.ps1` | Git Bash on Windows | Driving the run |

## Order as run

`<w>`, `<a>`, `<c>` are the members' names and `<suffix>` the mesh's
suffix; `<w-ip>`, `<a-ip>`, `<c-ip>` their LAN addresses.

1. Copy a Linux build of `koi`, `lin.py`, `tlsserve.py` and
   `linclient.sh` to `A_DIR` on A, and `koi`, `lin.py`, `tlsserve.py` to
   `C_DIR` on C. Source `g7.sh`. `a setup` founds the mesh (`NAME` in
   `LIN_ENV`), writes `join.txt` and keeps the words in `A_DIR/words.txt`
   (0600) until teardown. Copy `join.txt` into `CTL` and `C_DIR`.
2. Start the runner, once, from an elevated prompt: `win-g7.ps1 -Exe
   <koi.exe> -Ctl <CTL> -Out <CTL>\..\steps.log -Names
   "<w>.<suffix>,<a>.<suffix>,<w>.example.com,<suffix>"`, with `-Pause`
   naming any service to stop for the run. `wstep swap` installs and
   joins; `c join`; `a admit`. Start `python -I winapp.py 8090
   winhits.log` as the person, then `wstep serve`.
3. Line 1: `wopen https://<a>.<suffix>/app "" "$A_DIR/hits.log" "$A"` and
   `lopen https://<w>.<suffix>/app`.
4. Line 2: `wstep files`, then `lopen https://<w>.<suffix>:8443/app`.
5. Line 7, Windows as client: `a files`, `a sign7 9440 <a>.<suffix>
   <w>.<suffix> <a>.example.com <suffix>`, then for each
   `wopen https://<name>:944N/app <a-ip> "$A_DIR/hits-944N.log" "$A"`. Windows serving: `wstep sign7`, then
   `lopen https://<name>:945N/app <w-ip>`; Firefox's requests are in
   `C:\ProgramData\koi-gate7-logs\s-945N.log`.
6. Lines 8 and 9 with C removed: `c files`, `c keep`, `a since`, `a remove
   <c> <c>.<suffix>`; Windows' `Disallowed` store and name lookup; `a
   restore <c> <c-ip>:<c's peer port>`; `wopen https://<c>.<suffix>/app`;
   `c oldserve 9443` and `wopen https://<c>.<suffix>:9443/app <c-ip>`.
   If recovery says "nothing changed", put an earlier minute in
   `A_DIR/since.txt`: members date rosters by their own clocks.
7. With Windows removed: `wstep keepold`, `a since`, `a remove <w>
   <w>.<suffix>`, `a restore <w> <w-ip>:5642`, `wstep observe` until a new
   authority serves; `lopen` ports 443 and 8443; `wstep oldserve` and
   `wopen`/`lopen https://<w>.<suffix>:9444/app <w-ip>`; `a policy`.
8. Line 11: `a replace`; Windows' `LocalMachine\Root`; `wopen` A and C;
   the old-root controls `wopen https://<a>.<suffix>:9440/app <a-ip>` and
   `lopen https://<w>.<suffix>:9450/app <w-ip>`; `lopen` ports 443 and 8443.
9. Teardown: `wstep reset`, `wstep restore`, stop `winapp.py`, `c
   teardown`, `a teardown`. Linux `koi uninstall` keeps
   `/usr/local/bin/koi`, `/etc/koi` and `/var/lib/koi`: remove them on a
   machine that had none before (`changes.log` shows what was set aside).
