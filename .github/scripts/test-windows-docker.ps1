$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$container = & docker run --detach --rm --publish 0:80 nginx:alpine
if ($LASTEXITCODE -ne 0) {
    throw 'Could not start the Docker published-port probe.'
}
try {
    $port = & docker inspect --format '{{(index (index .NetworkSettings.Ports "80/tcp") 0).HostPort}}' $container
    if ($LASTEXITCODE -ne 0 -or $port -notmatch '^\d+$') {
        throw 'Could not resolve the probe container port.'
    }
    $uri = "http://${env:TESTCONTAINERS_HOST_OVERRIDE}:$port/"
    # curl retries startup connection failures, but fails on HTTP errors.
    & curl.exe --fail --silent --show-error --noproxy $env:TESTCONTAINERS_HOST_OVERRIDE --retry 30 --retry-connrefused --retry-delay 1 --max-time 5 $uri
    if ($LASTEXITCODE -ne 0) {
        throw "Windows cannot reach the Linux container's published port: $uri"
    }
}
finally {
    & docker rm --force $container
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not remove the Docker published-port probe.'
    }
}
