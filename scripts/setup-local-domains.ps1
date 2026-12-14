[CmdletBinding()]
param(
    [string]$IpAddress = ""
)

$ErrorActionPreference = "Stop"

if (-not $IpAddress) {
    $detected = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -notlike "127.*" -and
            $_.IPAddress -notlike "169.254.*" -and
            $_.InterfaceAlias -notlike "*WSL*" -and
            $_.InterfaceAlias -notlike "*vEthernet*"
        } |
        Select-Object -First 1 -ExpandProperty IPAddress
    if ($detected) {
        $IpAddress = $detected
    } else {
        $IpAddress = "127.0.0.1"
    }
}

$domains = @(
    "sivgard.local",
    "admin.sivgard.local",
    "chat.sivgard.local",
    "docs.sivgard.local",
    "api.sivgard.local",
    "cp.sivgard.local",
    "ai-guardrails.local",
    "admin.ai-guardrails.local",
    "chat.ai-guardrails.local",
    "docs.ai-guardrails.local",
    "api.ai-guardrails.local",
    "cp.ai-guardrails.local"
)

$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
$beginMarker = "# BEGIN AI-GUARDRAILS LOCAL DOMAINS"
$endMarker = "# END AI-GUARDRAILS LOCAL DOMAINS"
$entryBlock = @(
    $beginMarker,
    "$IpAddress $($domains -join ' ')",
    $endMarker
)

$canWrite = $false
try {
    $fs = [System.IO.File]::Open($hostsPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
    $fs.Close()
    $canWrite = $true
}
catch {
    $canWrite = $false
}

if (-not $canWrite) {
    Write-Host ""
    Write-Host "Izin tulis dibutuhkan untuk mengubah $hostsPath." -ForegroundColor Yellow
    Write-Host "Silakan jalankan PowerShell 'Run as Administrator' lalu eksekusi perintah berikut:" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  cd <path-to-sivgard>; .\scripts\setup-local-domains.ps1 -IpAddress $IpAddress" -ForegroundColor White
    Write-Host ""
    Write-Host "Atau tambahkan manual baris berikut ke $hostsPath :" -ForegroundColor Cyan
    Write-Host "  $IpAddress $($domains -join ' ')"
    exit 1
}

$raw = Get-Content -Path $hostsPath -ErrorAction Stop
$filtered = New-Object System.Collections.Generic.List[string]
$skip = $false
foreach ($line in $raw) {
    if ($line.Trim() -eq $beginMarker) {
        $skip = $true
        continue
    }
    if ($line.Trim() -eq $endMarker) {
        $skip = $false
        continue
    }
    if (-not $skip) {
        $filtered.Add($line)
    }
}

if ($filtered.Count -gt 0 -and $filtered[$filtered.Count - 1].Trim() -ne "") {
    $filtered.Add("")
}
foreach ($e in $entryBlock) {
    $filtered.Add($e)
}

Set-Content -Path $hostsPath -Value $filtered -Encoding Ascii
try {
    & ipconfig /flushdns | Out-Null
}
catch {
    # Non-fatal if DNS client cache flush requires elevation
}

Write-Host "Berhasil mendaftarkan domain lokal ke ${hostsPath} (${IpAddress}):" -ForegroundColor Green
Write-Host "  Hub          : http://sivgard.local:18400 (or http://ai-guardrails.local:18400)"
Write-Host "  Chat Portal  : http://chat.sivgard.local:18400"
Write-Host "  Admin Portal : http://admin.sivgard.local:18400"
Write-Host "  Docs Guide   : http://docs.sivgard.local:18400"
Write-Host "  Gateway API  : http://api.sivgard.local:18400/v1"
Write-Host "  Control Plane: http://cp.sivgard.local:18400"
