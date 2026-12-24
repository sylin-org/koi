$ErrorActionPreference = 'Stop'
if (-not $env:PFX_BASE64) {
    if ($env:PFX_PASSWORD) { throw 'Missing signing certificate' }
    Write-Output 'No Windows signing certificate configured. Building unsigned binaries.'
    exit 0
}
if (-not $env:PFX_PASSWORD -or $env:TIMESTAMP_URL -notmatch '^https?://') {
    throw 'Signing requires a PFX password and timestamp server'
}
$bytes = [Convert]::FromBase64String($env:PFX_BASE64)
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes, $env:PFX_PASSWORD)
try {
    foreach ($name in 'koi.exe', 'koi-k8s.exe') {
        $file = Join-Path "target/$env:TARGET/release" $name
        $signature = Set-AuthenticodeSignature -FilePath $file -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $env:TIMESTAMP_URL
        if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate) {
            throw "Failed to sign and timestamp $name"
        }
    }
} finally {
    $cert.Dispose()
    [Array]::Clear($bytes, 0, $bytes.Length)
}
