# WikiFlareResolver

Resolver retrieves pages from an explicit list of websites. It tries a direct request and uses a FlareSolverr browser when it detects a supported challenge. Challenge handling can change or fail; this project is not affiliated with Cloudflare.

**Session isolation:** Each configured account gets its own isolated FlareSolverr browser session, cookie jar, and request lock per destination domain. Do not share a single account across unrelated untrusted users. Chromium runs without its normal sandbox. Destination controls and the host firewall reduce risk; they do not make untrusted content safe. The proxy checks the outer HTTPS CONNECT hostname and public IP but cannot inspect the encrypted TLS hostname or requests inside. A compromised browser can potentially reach another virtual host on the same public IP.

## Requirements

A native Linux host with Docker Engine using the iptables firewall backend, Docker Compose, Python 3, sudo, ip, iptables, nft, modprobe, sysctl and br_netfilter. The Docker images support both `amd64` and `arm64` architectures. The browser has a 2 GiB default memory limit. Builds need network access. The browser image enforces a minimum Chromium version (you can optionally pin an exact package version via `--build-arg EXPECTED_CHROMIUM_VERSION=...`).

Docker Desktop, rootless Docker, non-Linux hosts and Docker's native nftables firewall backend have **not been validated**. The launcher refuses non-Linux hosts but cannot detect every unsupported Docker environment. This installation changes host firewall rules.

## Setup

1. Copy `.env.example` to `.env` and configure:
   - `RESOLVER_DOMAINS` (comma-separated allowed destination domains) and optionally `RESOLVER_EGRESS_DOMAINS` (browser-only supporting hosts).
   - `RESOLVER_BIND_ADDRESS`, `RESOLVER_PORT`, `RESOLVER_HTTPS_ENABLED` (`true` or `false`), and `RESOLVER_BRIDGE` plus non-overlapping IPv4 subnets/IPs for your LAN, VPN, and Docker networks.
   - If `RESOLVER_HTTPS_ENABLED=true`, mount your TLS certificate/key and set `RESOLVER_TLS_CERT_PATH` and `RESOLVER_TLS_KEY_PATH` (or `RESOLVER_TLS_PFX_PATH`) and `RESOLVER_CONTAINER_PORT=8443`. If `false`, the gateway serves HTTP on port `8080` (for loopback clients or a TLS-terminating reverse proxy).
2. Create `secrets/resolver_accounts` with one `username:password` per line (each password at least 24 characters):

   ```sh
   mkdir -p secrets
   chmod 700 secrets
   printf '%s:%s\n' 'your-username' "$(openssl rand -hex 32)" > secrets/resolver_accounts
   chmod 444 secrets/resolver_accounts
   ```

   Compose mounts local secret files using host file permissions; the directory restriction prevents other ordinary host users traversing it, while the non-root container can read the mounted file. Docker administrators and users with Docker access can still read it. Keep secrets, `.env`, backups and credentials out of version control.
3. Run `python3 start.py`. It checks configuration and network overlaps, builds the images, creates stopped containers and networks, asks for sudo to apply the host firewall, then starts the stack. Inspect its output and `docker compose ps`. After Docker or the host restarts, run `docker compose down` to remove the stopped project's networks, then run the launcher again; containers do not restart automatically. Stop with `docker compose down`. If startup fails after networks were created, run `docker compose down` before retrying.
4. Independently verify firewall enforcement on your host, including direct browser access to the host, other containers, private networks and metadata, and after Docker restarts. Docker `internal: true` alone is insufficient. The script changes the shared bridge-netfilter sysctl and inserts hooks into INPUT and DOCKER-USER as well as its own iptables chain and nft table. Review it first and do not use it where the same chain, table, bridge or source addresses belong to another service.

The launcher checks Docker networks and host routes, but cannot detect networks that are disconnected or configured later. Choose subnets carefully. Changing firewall addresses can leave old host INPUT rules; remove those deliberately as an administrator before changing them. Do not run `docker compose up` directly: that bypasses the firewall step.

## API

By default the gateway listens on `127.0.0.1:8085`. Send HTTP Basic credentials with `POST /v1/request` and a JSON body:

```json
{"url":"https://en.wikipedia.org/wiki/Main_Page"}
```

An optional `postData` object supplies form fields, for example `{"url":"https://example.org/form","postData":{"name":"value"}}` (the host must be allowlisted). The response is the upstream page, not the standard FlareSolverr `/v1` JSON format. Requests are restricted to HTTP and HTTPS on their default ports without URL userinfo. Redirects are checked again; DNS answers containing private or special-use addresses are rejected.

For a local test, replace `your-username` with the value from `.env`; Python will prompt for the password without putting it in shell history:

```sh
python3 - <<'PY'
import base64, getpass, json, urllib.request
user = 'your-username'
password = getpass.getpass('Resolver password: ')
authorization = base64.b64encode((user + ':' + password).encode()).decode()
request = urllib.request.Request(
    'http://127.0.0.1:8085/v1/request',
    data=json.dumps({'url': 'https://en.wikipedia.org/wiki/Main_Page'}).encode(),
    headers={'Authorization': 'Basic ' + authorization, 'Content-Type': 'application/json'})
with urllib.request.urlopen(request, timeout=150) as response:
    print(response.status, response.read(200).decode('utf-8', errors='replace'))
PY
```

Basic credentials are **not encrypted over HTTP**. The loopback listener is for trusted local clients only. For remote access use a TLS reverse proxy, a private network, or both, and protect the proxy-to-resolver path. Do not expose the Docker listener directly to the internet. Rotate the password by replacing the file and restarting through `start.py`.

## Tests and limitations

Run `dotnet build -c Release` and `RESOLVER_DOMAINS=wikipedia.org,xn--bcher-kva.example dotnet run --no-build -c Release -- --self-test` for source security checks. After building, `python3 tests/auth_smoke.py` tests multi-account authentication, environment allowlist, and request-size checks without external sites. The browser fixture under `tests/` needs Docker and built test images; it does not test the host firewall. Review dependencies, browser and image updates regularly. No test establishes the absence of vulnerabilities.

## Licence

This project is licensed under the [Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International](LICENSE.md) licence.

## Third-party components

This project uses [FlareSolverr](https://github.com/FlareSolverr/FlareSolverr) and Chromium inside the isolated browser container; review their respective licences and attribution requirements if redistributing images.
