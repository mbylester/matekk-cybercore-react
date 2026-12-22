param(
    [Parameter(Mandatory = $true)][string]$EnvironmentPath,
    [switch]$Diagnose
)
$ErrorActionPreference = 'Stop'
$envPath = $EnvironmentPath
if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) { exit 2 }
foreach ($line in Get-Content -LiteralPath $envPath) {
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
        [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
    }
}
$protocolType = [Net.SecurityProtocolType]::Tls12
if ([Enum]::GetNames([Net.SecurityProtocolType]) -contains 'Tls13') {
    $protocolType = $protocolType -bor [Enum]::Parse([Net.SecurityProtocolType], 'Tls13')
}
[Net.ServicePointManager]::SecurityProtocol = $protocolType
if ([string]::IsNullOrWhiteSpace($env:AGENT_KEY) -or [string]::IsNullOrWhiteSpace($env:SIEM_HOST)) { exit 2 }
$protocol = if ($env:SIEM_SCHEME) { $env:SIEM_SCHEME } elseif ($env:SIEM_PORT -eq '443') { 'https' } else { 'http' }
$url = "${protocol}://$($env:SIEM_HOST):$($env:SIEM_PORT)/api/agents/heartbeat"
$version = 'unknown'
try { $version = (Get-Item $env:FLUENT_BIT_PATH).VersionInfo.FileVersion } catch { }
$collectorHost = if (-not [string]::IsNullOrWhiteSpace($env:COLLECTOR_HOST)) { $env:COLLECTOR_HOST } elseif (-not [string]::IsNullOrWhiteSpace($env:SIEM_PORT)) { "$($env:SIEM_HOST):$($env:SIEM_PORT)" } else { $env:SIEM_HOST }

function Read-DerTlv([byte[]]$Buffer, [ref]$Offset) {
    $tag = $Buffer[$Offset.Value]
    $Offset.Value = $Offset.Value + 1
    $lenByte = $Buffer[$Offset.Value]
    $Offset.Value = $Offset.Value + 1
    if (($lenByte -band 0x80) -eq 0) {
        $length = $lenByte
    } else {
        $count = $lenByte -band 0x7F
        $length = 0
        for ($i = 0; $i -lt $count; $i++) {
            $length = ($length -shl 8) -bor $Buffer[$Offset.Value]
            $Offset.Value = $Offset.Value + 1
        }
    }
    $value = New-Object byte[] $length
    if ($length -gt 0) { [Array]::Copy($Buffer, $Offset.Value, $value, 0, $length) }
    $Offset.Value = $Offset.Value + $length
    return [pscustomobject]@{ Tag = $tag; Value = $value }
}

function Get-AgentClientCertificate {
    $script:CertLoadMethod = 'NOT_LOADED'
    $certPath = $env:SIEM_CLIENT_CERT
    $keyPath = $env:SIEM_CLIENT_KEY
    if ([string]::IsNullOrWhiteSpace($certPath) -or [string]::IsNullOrWhiteSpace($keyPath)) { return $null }
    if (-not (Test-Path -LiteralPath $certPath -PathType Leaf) -or -not (Test-Path -LiteralPath $keyPath -PathType Leaf)) { return $null }

    # Prefer a PFX because Schannel consumes X509Certificate2 private keys directly.
    $openssl = Get-Command openssl.exe -ErrorAction SilentlyContinue
    if (-not $openssl) {
        foreach ($candidate in @(
            (Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Git\usr\bin\openssl.exe'),
            'C:\Program Files\OpenSSL-Win64\bin\openssl.exe'
        )) {
            if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) { $openssl = $candidate; break }
        }
    }
    if ($openssl) {
        $opensslExe = if ($openssl -is [string]) { $openssl } else { $openssl.Source }
        $pfx = Join-Path ([IO.Path]::GetTempPath()) ("matekk-agent-{0}.pfx" -f [guid]::NewGuid().ToString('N'))
        try {
            & $opensslExe pkcs12 -export -inkey $keyPath -in $certPath -out $pfx -passout 'pass:' 2>$null
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $pfx -PathType Leaf)) {
                $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet -bor `
                    [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
                $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($pfx, '', $flags)
                if ($cert.HasPrivateKey) {
                    $script:CertLoadMethod = 'OPENSSL_PFX_SCHANNEL'
                    Remove-Item -LiteralPath $pfx -Force -ErrorAction SilentlyContinue
                    return $cert
                }
            }
        } catch {
            $script:CertLoadMethod = "OPENSSL_PFX_FAILED:$($_.Exception.Message)"
        } finally {
            Remove-Item -LiteralPath $pfx -Force -ErrorAction SilentlyContinue
        }
    }

    # Preferred: load the PEM key into the AES CSP directly (.NET Framework, no external tools).
    try {
        $pem = (Get-Content -LiteralPath $keyPath -Raw) -replace '-----BEGIN [^-]+-----', '' -replace '-----END [^-]+-----', ''
        $der = [Convert]::FromBase64String(($pem -replace '\s', ''))
        $outerOffset = [ref]0
        $outer = Read-DerTlv $der $outerOffset
        if ($outer.Tag -ne 0x30) {
            $script:CertLoadMethod = 'DER_REJECTED_OUTER_TAG'
            return $null
        }
        $rsaDer = $outer.Value
        $innerOffset = [ref]0
        $first = Read-DerTlv $rsaDer $innerOffset
        if ($first.Tag -eq 0x02) {
            $second = Read-DerTlv $rsaDer $innerOffset
            if ($second.Tag -eq 0x30) {
                $octet = Read-DerTlv $rsaDer $innerOffset
                if ($octet.Tag -ne 0x04) {
                    $script:CertLoadMethod = "DER_PKCS8_REJECTED_OCTET_TAG=$($octet.Tag)"
                    return $null
                }
                $rsaOuterOffset = [ref]0
                $rsaOuter = Read-DerTlv $octet.Value $rsaOuterOffset
                $rsaDer = if ($rsaOuter.Tag -eq 0x30) { $rsaOuter.Value } else { $octet.Value }
                $innerOffset = [ref]0
                $script:CertLoadMethod = 'DER_PKCS8_DETECTED'
            }
        }
        $integers = @()
        while ($innerOffset.Value -lt $rsaDer.Length) {
            $tlv = Read-DerTlv $rsaDer $innerOffset
            if ($tlv.Tag -ne 0x02) { continue }
            $value = $tlv.Value
            if ($value.Length -gt 1 -and $value[0] -eq 0) { $value = $value[1..($value.Length - 1)] }
            $integers += ,$value
        }
        if ($integers.Count -lt 9) {
            $script:CertLoadMethod = "DER_REJECTED_INTEGER_COUNT=$($integers.Count)"
            return $null
        }
        $rsaParams = New-Object System.Security.Cryptography.RSAParameters
        $rsaParams.Modulus = $integers[1]
        $rsaParams.Exponent = $integers[2]
        $rsaParams.D = $integers[3]
        $rsaParams.P = $integers[4]
        $rsaParams.Q = $integers[5]
        $rsaParams.DP = $integers[6]
        $rsaParams.DQ = $integers[7]
        $rsaParams.InverseQ = $integers[8]
        $csp = New-Object System.Security.Cryptography.CspParameters
        $csp.ProviderType = 24  # PROV_RSA_AES supports SHA-256 TLS client authentication
        $csp.ProviderName = 'Microsoft Enhanced RSA and AES Cryptographic Provider'
        $keySize = $rsaParams.Modulus.Length * 8
        $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider($keySize, $csp)
        $rsa.ImportParameters($rsaParams)
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certPath)
        $cert.PrivateKey = $rsa
        $script:CertLoadMethod = 'DER_CSP'
        return $cert
    } catch {
        $script:CertLoadMethod = "DER_CSP_FAILED:$($_.Exception.Message)"
    }

    # Fallback: convert PEM cert + key to a temporary PFX with OpenSSL when available.
    $openssl = Get-Command openssl.exe -ErrorAction SilentlyContinue
    if (-not $openssl) {
        foreach ($candidate in @(
            (Join-Path $env:ProgramFiles 'Git\usr\bin\openssl.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Git\usr\bin\openssl.exe'),
            'C:\Program Files\OpenSSL-Win64\bin\openssl.exe'
        )) {
            if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) { $openssl = $candidate; break }
        }
    }
    if ($openssl) {
        $opensslExe = if ($openssl -is [string]) { $openssl } else { $openssl.Source }
        $pfx = Join-Path ([IO.Path]::GetTempPath()) ("matekk-agent-{0}.pfx" -f [guid]::NewGuid().ToString('N'))
        try {
            & $opensslExe pkcs12 -export -inkey $keyPath -in $certPath -out $pfx -passout 'pass:' 2>$null
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $pfx -PathType Leaf)) {
                $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfx, '')
                $script:CertLoadMethod = 'OPENSSL_PFX'
                return $cert
            }
        } catch {
            $script:CertLoadMethod = "OPENSSL_PFX_FAILED:$($_.Exception.Message)"
        } finally {
            Remove-Item -LiteralPath $pfx -Force -ErrorAction SilentlyContinue
        }
    }
    return $null
}

$clientCert = Get-AgentClientCertificate
$caCert = $null
if (-not [string]::IsNullOrWhiteSpace($env:SIEM_CA_CERT) -and (Test-Path -LiteralPath $env:SIEM_CA_CERT -PathType Leaf)) {
    try { $caCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($env:SIEM_CA_CERT) } catch { }
}
$validationCallback = $null
if ($caCert -and $protocol -eq 'https') {
    $validationCallback = [Net.Security.RemoteCertificateValidationCallback]{
        param($sender, $certificate, $chain, $errors)
        if ($errors -eq [Net.Security.SslPolicyErrors]::None) { return $true }
        if (($errors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) -ne 0) { return $false }
        if ($certificate -and $certificate.RawData -and
            [Linq.Enumerable]::SequenceEqual([byte[]]$certificate.RawData, [byte[]]$caCert.RawData)) { return $true }
        $extraChain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $extraChain.ChainPolicy.ExtraStore.Add($caCert) | Out-Null
        $extraChain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        return $extraChain.Build($certificate)
    }
}

if ($Diagnose) {
    Write-Host 'HEARTBEAT_VERSION=2026-12-22-PFX-SCHANNEL-FIX'
    Write-Host "TLS_CLIENT_PROTOCOL=$([Net.ServicePointManager]::SecurityProtocol)"
    Write-Host "URL=$url"
    Write-Host "COLLECTOR_HOST=$collectorHost"
    Write-Host "CA_CERT_EXISTS=$(if ($env:SIEM_CA_CERT) { Test-Path -LiteralPath $env:SIEM_CA_CERT -PathType Leaf } else { $false })"
    Write-Host "CLIENT_CERT_EXISTS=$(if ($env:SIEM_CLIENT_CERT) { Test-Path -LiteralPath $env:SIEM_CLIENT_CERT -PathType Leaf } else { $false })"
    Write-Host "CLIENT_KEY_EXISTS=$(if ($env:SIEM_CLIENT_KEY) { Test-Path -LiteralPath $env:SIEM_CLIENT_KEY -PathType Leaf } else { $false })"
    if ($env:SIEM_CLIENT_KEY -and (Test-Path -LiteralPath $env:SIEM_CLIENT_KEY -PathType Leaf)) {
        $keyFirstLine = (Get-Content -LiteralPath $env:SIEM_CLIENT_KEY -TotalCount 1)
        Write-Host "KEY_FORMAT=$keyFirstLine"
    }
    Write-Host "CERT_LOAD_METHOD=$script:CertLoadMethod"
    if ($clientCert) {
        Write-Host "CERT_SUBJECT=$($clientCert.Subject)"
        Write-Host "CERT_ISSUER=$($clientCert.Issuer)"
        Write-Host "CERT_THUMBPRINT=$($clientCert.Thumbprint)"
        Write-Host "CERT_HAS_PRIVATE_KEY=$($clientCert.HasPrivateKey)"
        if ($clientCert.PrivateKey -and $clientCert.PrivateKey.CspKeyContainerInfo) {
            Write-Host "CERT_PROVIDER=$($clientCert.PrivateKey.CspKeyContainerInfo.ProviderName) TYPE=$($clientCert.PrivateKey.CspKeyContainerInfo.ProviderType)"
        }
    } else {
        Write-Host 'CLIENT_CERT=NOT_LOADED'
    }
}

while ($true) {
    try {
        $body = @{ os = "Windows $([Environment]::OSVersion.Version)"; version = $version; collector_host = $collectorHost } | ConvertTo-Json -Compress
        $bytes = [Text.Encoding]::UTF8.GetBytes($body)
        $request = [Net.HttpWebRequest]::Create($url)
        $request.Method = 'POST'
        $request.ContentType = 'application/json'
        $request.ContentLength = $bytes.Length
        $request.Timeout = 10000
        $request.Headers['X-Agent-Key'] = $env:AGENT_KEY
        if ($clientCert) { $request.ClientCertificates.Add($clientCert) | Out-Null }
        if ($validationCallback) {
            if ($request.PSObject.Properties['ServerCertificateValidationCallback']) {
                $request.ServerCertificateValidationCallback = $validationCallback
            } else {
                [Net.ServicePointManager]::ServerCertificateValidationCallback = $validationCallback
            }
        }
        $stream = $request.GetRequestStream()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Close()
        $response = $request.GetResponse()
        $status = [int]$response.StatusCode
        if ($Diagnose) {
            $reader = New-Object IO.StreamReader($response.GetResponseStream())
            $responseBody = $reader.ReadToEnd()
            $reader.Close()
        }
        $response.Close()
        if ($Diagnose) {
            Write-Host "HTTP=$status"
            if ($responseBody) { Write-Host "BODY=$responseBody" }
        }
    } catch {
        if ($Diagnose) {
            Write-Host "ERROR=$($_.Exception.Message)"
            if ($_.Exception.Response) {
                $httpResponse = $_.Exception.Response
                Write-Host "HTTP=$([int]$httpResponse.StatusCode)"
                try {
                    $reader = New-Object IO.StreamReader($httpResponse.GetResponseStream())
                    $responseBody = $reader.ReadToEnd()
                    $reader.Close()
                    if ($responseBody) { Write-Host "BODY=$responseBody" }
                } catch { }
            }
        }
    }
    if ($Diagnose) { break }
    Start-Sleep -Seconds 30
}
