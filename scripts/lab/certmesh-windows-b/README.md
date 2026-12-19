# Row 0.10 on Windows, option B

The run behind the ledger's "Row 0.10 on Windows (option B)". A Windows
machine with this build installed for the whole machine (`NT SERVICE\koi`,
with the Local System step `koi-system`), a Linux founder (A) and a second
Linux member (C), on a LAN. The Linux side and the browser checks are
Gate 7's, in `../certmesh-gate7-windows`.

These scripts install and uninstall Koi, and change the trust store, the
NRPT and services. Run them only on machines you own and can put back.

| Script | Where | What |
|---|---|---|
| `win-b.ps1` | Windows, elevated once | Steps: swap, observe, serve, mark, newroot, distrust, hostile, leave, reset, restore |
| `probe.cmd` | Windows, as `NT SERVICE\koi` | What Koi's account tries against the step (the hostile step runs it) |
| `../certmesh-gate7-windows/*` | as there | `lin.py` on A and C, `win-open.ps1` (Chrome, Edge, curl.exe), `g7.sh` |

`<w>`, `<a>`, `<c>` are the members' names and `<suffix>` the mesh's
suffix; `<a-ip>`, `<c-ip>` their LAN addresses.

1. Make `foreign.json` (a proof of another mesh) with web_root's lab
   fixtures (`KOI_LAB_WEB_ROOT=<folder with a.der and b.der>`, the ignored
   test `web_root::tests::lab_write_web_root_fixtures`), and put it in
   `CTL`.
2. Copy a Linux build of `koi`, `lin.py`, `tlsserve.py` and `linclient.sh`
   to `A_DIR` on A, and `koi`, `lin.py`, `tlsserve.py` to `C_DIR` on C.
   Source `../certmesh-gate7-windows/g7.sh`. `a setup` founds the mesh and
   writes `join.txt`; copy it into `CTL` and `C_DIR`.
3. Start the runner once from an elevated prompt: `win-b.ps1 -Exe
   <koi.exe> -Ctl <CTL> -Out <CTL>\..\steps.log`, with `-Pause` naming any
   service to stop for the run. `wstep swap` installs and joins; `c join`;
   `a admit`. `wstep observe` until koi-system has installed the root.
4. Installed with no one present: start `python -I winapp.py 8090
   winhits.log` as the person, `wstep serve`, then `wopen
   https://<w>.<suffix>/app "" <winhits.log>` and `wopen
   https://<a>.<suffix>/app "" "$A_DIR/hits.log" "$A"`.
5. Distrust: `c files`, `c keep`, `c oldserve 9443`, `wopen
   https://<c>.<suffix>:9443/app <c-ip> "$C_DIR/hits-9443.log" "$C"`
   (accepted), `a remove <c> <c>.<suffix>`, `wstep distrust`, the same
   `wopen` (refused).
6. Replaced with no one present: `wstep mark`, `a replace`, `wstep
   newroot`, the `wopen`s of step 4.
7. Hostile: `wstep hostile`. Koi's account stages `foreign.json` and
   starts koi-system, which refuses it and changes nothing; it is refused
   every change to koi-system, its program, the pin and the record. Koi,
   started again, stages its own proof and the step answers ok.
8. Removed: `wstep leave`; the `wopen` of A with `<a-ip>` (refused).
9. Teardown: `wstep reset`, `wstep restore`, stop `winapp.py`, `c
   teardown`, `a teardown`.
