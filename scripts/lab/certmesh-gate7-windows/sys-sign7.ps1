# Runs as Local System: signs a leaf for each name with this machine's web
# authority key, by hand, into WORK\sign (WORK admits Local System and
# Administrators only). The authority key is deleted after signing.
param([string] $Work, [string] $Files, [string] $KeyDer, [string] $Names, [string] $OpenSsl)
$ErrorActionPreference = "Continue"
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what exited $LASTEXITCODE" } }
$o = $OpenSsl
$d = Join-Path $Work "sign"
New-Item -ItemType Directory -Force $d | Out-Null
$log = Join-Path $Work "sign.log"
"signing $(Get-Date -Format s) as $([Security.Principal.WindowsIdentity]::GetCurrent().Name)" | Set-Content $log
try {
  & $o pkey -inform DER -in $KeyDer -out "$d\ma.key" 2>&1 | Add-Content $log; Check "pkey"
  $chain = Get-Content (Join-Path $Files "chain.pem") -Raw
  $first = $chain.Substring(0, $chain.IndexOf("-----END CERTIFICATE-----") + 25) + "`n"
  [IO.File]::WriteAllText("$d\ma.pem", $first)
  "authority: " + (& $o x509 -in "$d\ma.pem" -noout -subject) | Add-Content $log
  [IO.File]::WriteAllText("$d\req.cnf", "[req]`ndistinguished_name=dn`nprompt=no`n[dn]`nCN=x`n")
  foreach ($n in $Names.Split(",")) {
    & $o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$d\$n.key" -subj "/CN=$n" -out "$d\$n.csr" -config "$d\req.cnf" 2>&1 | Out-Null; Check "req $n"
    [IO.File]::WriteAllText("$d\$n.ext", "subjectAltName=DNS:$n`nextendedKeyUsage=serverAuth`nbasicConstraints=critical,CA:false`n")
    & $o x509 -req -in "$d\$n.csr" -CA "$d\ma.pem" -CAkey "$d\ma.key" -CAcreateserial -days 2 -extfile "$d\$n.ext" -out "$d\$n.leaf" 2>&1 | Add-Content $log; Check "x509 $n"
    [IO.File]::WriteAllText("$d\$n.chain", (Get-Content "$d\$n.leaf" -Raw) + $chain)
    "signed $n : " + (& $o x509 -in "$d\$n.leaf" -noout -subject -issuer) | Add-Content $log
  }
} catch { "FAILED: $_" | Add-Content $log }
finally { Remove-Item "$d\ma.key" -Force -ErrorAction SilentlyContinue }
