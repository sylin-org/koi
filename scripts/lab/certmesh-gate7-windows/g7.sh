# Helpers for driving the run from Git Bash on the Windows machine. Source
# it in this folder after setting A and C (SSH targets of the Linux founder
# and the second Linux member), A_DIR and C_DIR (their run folders,
# absolute), CTL (the runner's control folder, a Windows path) and LIN_ENV
# (lin.py's environment, for example "LAN=<network>/24 PAUSE_UNIT=<unit>").
# The runner writes its output to steps.log beside CTL.
HERE=$(cygpath -w "$PWD")
CTLU=$(cygpath -u "$CTL")
LOG="$CTLU/../steps.log"
mkdir -p work
# wopen URL IP LOG [SSH]: Chrome, Edge and curl.exe on Windows, the name
# mapped to IP when given; acceptance read from LOG, here or over SSH.
wopen() { powershell.exe -NoProfile -File "$HERE\\win-open.ps1" -Url "$1" -Ip "$2" -HitsCmd "& '$HERE\\hits.ps1' -File '$3' -Ssh '${4:-}'" -Work "$HERE\\work"; }
# lopen URL [IP]: curl and Firefox on the founder.
lopen() { ssh "$A" "bash $A_DIR/linclient.sh '$1' '${2:-}'"; }
# wstep STEP [TRIES]: ask the elevated runner for a step and print its output.
wstep() { rm -f "$CTLU/$1.done"; touch "$CTLU/$1.go"; for i in $(seq 1 "${2:-90}"); do [ -e "$CTLU/$1.done" ] && break; sleep 2; done; awk -v s="== $1 " 'index($0,s)==1{buf=""; p=1} p{buf=buf $0 "\n"} END{printf "%s", buf}' "$LOG"; }
# a STEP ARGS / c STEP ARGS: lin.py on the founder / the second member.
a() { ssh "$A" "cd $A_DIR && sudo -n env $LIN_ENV python3 lin.py $1 $A_DIR ${*:2}"; }
c() { ssh "$C" "cd $C_DIR && sudo -n env $LIN_ENV python3 lin.py $1 $C_DIR ${*:2}"; }
