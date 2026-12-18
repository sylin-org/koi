# Runs as Local System: keeps this machine's current served chain and key
# (from the web files folder) in WORK\old, to serve by hand after a removal.
param([string] $Work, [string] $Files)
New-Item -ItemType Directory -Force "$Work\old" | Out-Null
Copy-Item "$Files\fullchain.pem", "$Files\key.pem" "$Work\old\" -Force
