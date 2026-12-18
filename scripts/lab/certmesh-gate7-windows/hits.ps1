# Counts the browser and curl requests in a stand-in server's log, on this
# machine or, with -Ssh user@host, on another.
param([string] $File, [string] $Ssh = "")
if ($Ssh) { (ssh $Ssh "grep -cE 'Mozilla|curl' '$File'") | Select-Object -Last 1 }
else { @(Select-String -Path $File -Pattern 'Mozilla|curl' -ErrorAction SilentlyContinue).Count }
