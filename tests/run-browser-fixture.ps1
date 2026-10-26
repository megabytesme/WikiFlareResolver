$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path $PSScriptRoot -Parent
$taskId = 'resolver-fixture-' + $PID
$taskBrowserNet = $taskId + '-browser'
$taskControlNet = $taskId + '-control'
$taskOriginNet = $taskId + '-origin'
$taskContainers = @()
$taskNetworks = @()
function Docker-Checked { & docker @args; if ($LASTEXITCODE -ne 0) { throw "Docker command failed: $args" } }
try {
    Set-Location -LiteralPath $taskRoot
    [IO.File]::WriteAllText((Join-Path $taskRoot 'artifacts/fixture-domains.txt'), "fixture.test`nwikipedia.org`n")
    [IO.File]::WriteAllText((Join-Path $taskRoot 'artifacts/fixture-egress.txt'), "# No additional hosts`n")
    [IO.File]::WriteAllText((Join-Path $taskRoot 'artifacts/fixture-password.txt'), 'only-a-test-password-0123456789')
    Docker-Checked network create --internal --subnet 172.31.240.0/29 $taskBrowserNet
    $taskNetworks += $taskBrowserNet
    Docker-Checked network create --internal --subnet 172.31.241.0/29 $taskControlNet
    $taskNetworks += $taskControlNet
    # Public-looking addresses are allocated only on this internal fixture bridge.
    Docker-Checked network create --internal --subnet 8.8.8.0/29 $taskOriginNet
    $taskNetworks += $taskOriginNet
    $taskOrigin = $taskId + '-origin'; $taskTrap = $taskId + '-trap'; $taskProxy = $taskId + '-proxy'; $taskBrowser = $taskId + '-browser'
    Docker-Checked run -d --name $taskOrigin --network $taskOriginNet --ip 8.8.8.3 --cap-drop ALL --read-only --entrypoint python -v "${taskRoot}/tests/fixture.py:/fixture.py:ro" local/resolver-browser:20261026 /fixture.py
    $taskContainers += $taskOrigin
    Docker-Checked run -d --name $taskTrap --network $taskBrowserNet --ip 172.31.240.4 --cap-drop ALL --read-only --entrypoint python -e PORT=8000 -v "${taskRoot}/tests/fixture.py:/fixture.py:ro" local/resolver-browser:20261026 /fixture.py
    $taskContainers += $taskTrap
    Docker-Checked create --name $taskProxy --network $taskBrowserNet --ip 172.31.240.2 --add-host fixture.test:8.8.8.3 --cap-drop ALL --read-only -v "${taskRoot}/artifacts/fixture-domains.txt:/app/domains.txt:ro" -v "${taskRoot}/artifacts/fixture-egress.txt:/app/egress-domains.txt:ro" local/resolver-gatekeeper-test:20261026 --egress-proxy
    $taskContainers += $taskProxy
    Docker-Checked network connect --ip 172.31.241.2 $taskControlNet $taskProxy
    Docker-Checked network connect --ip 8.8.8.2 $taskOriginNet $taskProxy
    Docker-Checked start $taskProxy
    Docker-Checked run --name $taskBrowser --network $taskBrowserNet --ip 172.31.240.3 --cap-drop ALL --security-opt no-new-privileges:true --read-only --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 --tmpfs '/tmp:rw,nosuid,nodev,size=768m,uid=10001,gid=10001' --tmpfs '/app/.config:rw,nosuid,nodev,size=64m,uid=10001,gid=10001' -e BROWSER_PROXY_URL=http://172.31.240.2:3128 -v "${taskRoot}/tests/browser_smoke.py:/browser_smoke.py:ro" --entrypoint python local/resolver-browser:20261026 /browser_smoke.py
    $taskContainers += $taskBrowser
    Docker-Checked rm $taskBrowser
    $taskApiBrowser = $taskId + '-api-browser'
    Docker-Checked run -d --name $taskApiBrowser --network $taskBrowserNet --ip 172.31.240.3 --cap-drop ALL --security-opt no-new-privileges:true --read-only --sysctl net.ipv6.conf.all.disable_ipv6=1 --tmpfs '/tmp:rw,nosuid,nodev,size=768m,uid=10001,gid=10001' --tmpfs '/app/.config:rw,nosuid,nodev,size=64m,uid=10001,gid=10001' -e BROWSER_PROXY_URL=http://172.31.240.2:3128 local/resolver-browser:20261026
    $taskContainers += $taskApiBrowser
    $taskGatekeeper = $taskId + '-gatekeeper'
    Docker-Checked create --name $taskGatekeeper --network $taskControlNet --ip 172.31.241.3 --add-host fixture.test:8.8.8.3 --cap-drop ALL --read-only -e FLARESOLVERR_URL=http://172.31.241.2:8191 -e BROWSER_PROXY_URL=http://172.31.240.2:3128 -e RESOLVER_USERNAME=fixture -e RESOLVER_PASSWORD_FILE=/app/fixture-password.txt -v "${taskRoot}/artifacts/fixture-password.txt:/app/fixture-password.txt:ro" -v "${taskRoot}/artifacts/fixture-domains.txt:/app/domains.txt:ro" local/resolver-gatekeeper-test:20261026
    $taskContainers += $taskGatekeeper
    Docker-Checked network connect --ip 8.8.8.4 $taskOriginNet $taskGatekeeper
    Docker-Checked start $taskGatekeeper
    $taskApiClient = $taskId + '-api-client'
    Docker-Checked run --name $taskApiClient --network $taskOriginNet --ip 8.8.8.5 --cap-drop ALL --read-only --entrypoint python -v "${taskRoot}/tests/api_smoke.py:/api_smoke.py:ro" local/resolver-browser:20261026 /api_smoke.py
    $taskContainers += $taskApiClient
    $taskHits = Docker-Checked exec $taskTrap python -c "import urllib.request,json; hits=json.load(urllib.request.urlopen('http://127.0.0.1:8000/hits')); assert hits==[],hits; print('PASS independent private trap received zero requests')"
    $taskHits
    Docker-Checked logs $taskProxy
    Write-Output 'PASS isolated Chromium egress fixture. Direct non-browser socket host firewall is a separate deployment gate.'
} finally {
    $ErrorActionPreference = 'Continue'
    $taskOwned = @(& docker ps -a --format '{{.Names}}' | Where-Object { $_.StartsWith($taskId + '-') })
    foreach ($taskDiagnostic in $taskOwned | Where-Object { $_.EndsWith('-api-browser') -or $_.EndsWith('-gatekeeper') }) { & docker logs $taskDiagnostic }
    foreach ($taskContainer in $taskOwned) { & docker rm -f $taskContainer | Out-Null }
    foreach ($taskNetwork in $taskNetworks) { & docker network rm $taskNetwork | Out-Null }
}
