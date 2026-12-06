$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$distribution = 'Ubuntu-24.04'

function Invoke-Wsl {
    & wsl.exe @args
    if ($LASTEXITCODE -ne 0) {
        throw "WSL command failed (exit $LASTEXITCODE): $args"
    }
}

# This is an ephemeral hosted runner, not a developer's WSL installation.
@'
[wsl2]
memory=6GB
localhostForwarding=true
vmIdleTimeout=-1
'@ | Set-Content -Path "$env:USERPROFILE/.wslconfig" -Encoding ascii

Invoke-Wsl --set-default-version 2
Invoke-Wsl --install --distribution $distribution --web-download --no-launch
# New distributions inherit the default version. Re-running --set-version on
# an already-WSL 2 distribution can fail while attempting a needless conversion.
$distributions = (Invoke-Wsl --list --verbose) -replace "`0", ''
$distributionPattern = '^\s*\*?\s*' + [regex]::Escape($distribution) + '\s+.*\s+2\s*$'
if (-not ($distributions | Where-Object { $_ -match $distributionPattern })) {
    throw "Expected $distribution to use WSL 2. Installed distributions:`n$($distributions -join "`n")"
}
Invoke-Wsl --distribution $distribution --user root -- bash -lc 'apt-get update -qq && apt-get install -y --no-install-recommends docker.io && if [ "$(cat /proc/1/comm)" = systemd ]; then systemctl stop docker.socket docker.service; else service docker stop; fi'

# Keep a foreground WSL process alive across Actions steps. Docker's API is
# loopback-only; Windows reaches it through WSL localhost forwarding.
$stdout = Join-Path $env:RUNNER_TEMP 'wsl-docker.stdout.log'
$stderr = Join-Path $env:RUNNER_TEMP 'wsl-docker.stderr.log'
$daemon = Start-Process -FilePath wsl.exe -ArgumentList @(
    '--distribution', $distribution, '--user', 'root', '--',
    'dockerd', '--host=unix:///var/run/docker.sock',
    '--host=tcp://127.0.0.1:2375', '--tls=false'
) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru

$env:DOCKER_HOST = 'tcp://127.0.0.1:2375'
$deadline = (Get-Date).AddMinutes(2)
$ready = $false
while ((Get-Date) -lt $deadline) {
    $daemon.Refresh()
    if ($daemon.HasExited) {
        break
    }
    $operatingSystem = & docker info --format '{{.OSType}}' 2>$null
    if ($LASTEXITCODE -eq 0 -and $operatingSystem -eq 'linux') {
        $ready = $true
        break
    }
    Start-Sleep -Seconds 2
}
if (-not $ready) {
    Get-Content $stdout, $stderr
    throw 'The WSL Linux Docker daemon did not become accessible from Windows.'
}

# Use the VM address for published ports, avoiding Docker NAT/WSL localhost
# forwarding differences. The Docker API itself remains loopback-only.
$addresses = (Invoke-Wsl --distribution $distribution --user root -- hostname -I) -join ' '
$hostAddress = ($addresses.Trim() -split '\s+')[0]
$parsedAddress = $null
if (-not [System.Net.IPAddress]::TryParse($hostAddress, [ref]$parsedAddress) -or
    $parsedAddress.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
    throw "WSL did not return an IPv4 address: $addresses"
}
$env:TESTCONTAINERS_HOST_OVERRIDE = $hostAddress
"DOCKER_HOST=$env:DOCKER_HOST" | Out-File $env:GITHUB_ENV -Append -Encoding utf8
"TESTCONTAINERS_HOST_OVERRIDE=$hostAddress" | Out-File $env:GITHUB_ENV -Append -Encoding utf8
Write-Host "Windows Docker client is connected to Linux; container ports use $hostAddress."
