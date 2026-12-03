#!/usr/bin/env python3
"""Start one Linux resolver deployment after installing its browser firewall."""
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
REQUIRED_KEYS = (
    'RESOLVER_ACCOUNTS_PATH', 'RESOLVER_BIND_ADDRESS', 'RESOLVER_PORT',
    'RESOLVER_HTTPS_ENABLED', 'RESOLVER_DOMAINS',
    'RESOLVER_BROWSER_SUBNET', 'RESOLVER_PROXY_IP', 'RESOLVER_BROWSER_IP',
    'RESOLVER_CONTROL_SUBNET', 'RESOLVER_CONTROL_IP', 'RESOLVER_GATEKEEPER_IP',
    'RESOLVER_BRIDGE',
)
OPTIONAL_DEFAULTS = {
    'RESOLVER_EGRESS_DOMAINS': '',
    'RESOLVER_LOG_LEVEL': 'info',
    'RESOLVER_CONTAINER_PORT': '8080',
    'RESOLVER_MAX_SESSIONS': '16',
    'RESOLVER_TLS_CERT_PATH': '',
    'RESOLVER_TLS_KEY_PATH': '',
}


def fail(message):
    raise SystemExit(message)


def main():
    if sys.platform != 'linux':
        fail('The host firewall requires native Linux Docker Engine; Docker Desktop is not supported.')
    config = dict(OPTIONAL_DEFAULTS)
    path = ROOT / '.env'
    if not path.is_file():
        fail('Create .env from .env.example first.')
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            fail(f'Invalid .env line {number}')
        key, value = line.split('=', 1)
        if key not in REQUIRED_KEYS and key not in OPTIONAL_DEFAULTS:
            fail(f'Unknown .env key on line {number}: {key}')
        if not value or value != value.strip() or any(c in value for c in '\r\n$\"\''):
            fail(f'Invalid .env value on line {number}')
        config[key] = value
    missing = [key for key in REQUIRED_KEYS if key not in config]
    if missing:
        fail('Missing required .env keys: ' + ', '.join(missing))
    if config['RESOLVER_HTTPS_ENABLED'].lower() not in ('true', 'false'):
        fail('RESOLVER_HTTPS_ENABLED must be true or false.')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,15}', config['RESOLVER_BRIDGE']):
        fail('Invalid RESOLVER_BRIDGE.')
    try:
        ipaddress.IPv4Address(config['RESOLVER_BIND_ADDRESS'])
        port = int(config['RESOLVER_PORT'])
        browser_net = ipaddress.IPv4Network(config['RESOLVER_BROWSER_SUBNET'], strict=True)
        control_net = ipaddress.IPv4Network(config['RESOLVER_CONTROL_SUBNET'], strict=True)
        private_pools = [ipaddress.IPv4Network(s) for s in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
        if (not 1 <= port <= 65535 or browser_net.overlaps(control_net) or
                any(not any(net.subnet_of(pool) for pool in private_pools) for net in (browser_net, control_net))):
            raise ValueError()
        for net, names in ((browser_net, ('RESOLVER_PROXY_IP', 'RESOLVER_BROWSER_IP')),
                           (control_net, ('RESOLVER_CONTROL_IP', 'RESOLVER_GATEKEEPER_IP'))):
            addresses = [ipaddress.IPv4Address(config[n]) for n in names]
            if len(set(addresses)) != len(addresses) or any(a not in net or a in (net.network_address, net.broadcast_address, net.network_address + 1) for a in addresses):
                raise ValueError()
    except ValueError:
        fail('Invalid private subnet, IP address or port; reserve the first subnet address for Docker.')
    accounts = Path(config['RESOLVER_ACCOUNTS_PATH'])
    if not accounts.is_file():
        fail('Create the accounts file before starting.')
    valid_accounts = 0
    for raw in accounts.read_text(encoding='utf-8').splitlines():
        line = raw.rstrip('\r\n')
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if ':' not in line:
            fail('Each account line must be username:password.')
        user, password = line.split(':', 1)
        if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,64}', user.strip()) or len(password) < 24:
            fail('Each account must have a valid username and password of at least 24 characters.')
        valid_accounts += 1
    if valid_accounts == 0:
        fail('Add at least one account to the accounts file before starting.')
    env = {k: v for k, v in os.environ.items() if not k.startswith('RESOLVER_')}
    env.update(config)
    compose = ['docker', 'compose', '--env-file', str(path)]
    subprocess.run(compose + ['config', '--quiet'], env=env, check=True)
    running = subprocess.check_output(compose + ['ps', '--status', 'running', '-q'], env=env, text=True)
    if running.strip():
        fail('Stop this resolver first: docker compose down. Do not replace its firewall while it is running.')
    ids = subprocess.check_output(['docker', 'network', 'ls', '-q'], text=True).split()
    if ids:
        networks = json.loads(subprocess.check_output(['docker', 'network', 'inspect', *ids], text=True))
        for network in networks:
            for pool in network.get('IPAM', {}).get('Config') or []:
                try:
                    existing = ipaddress.ip_network(pool.get('Subnet', ''), strict=False)
                except ValueError:
                    continue
                if existing.version == 4 and (existing.overlaps(browser_net) or existing.overlaps(control_net)):
                    fail('Configured subnet overlaps existing Docker network: ' + network['Name'] + '. Remove the stopped project networks or choose another subnet.')
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show', 'table', 'all'], text=True))
    for route in routes:
        destination = route.get('dst', 'default')
        if destination == 'default':
            continue
        try:
            existing = ipaddress.ip_network(destination, strict=False)
        except ValueError:
            continue
        if existing.version == 4 and (existing.overlaps(browser_net) or existing.overlaps(control_net)):
            fail('Configured subnet overlaps a host route: ' + destination)
    subprocess.run(compose + ['build'], env=env, check=True)
    subprocess.run(compose + ['create', '--no-build'], env=env, check=True)
    guard_env = [f'{name}={config[name]}' for name in ('RESOLVER_BROWSER_IP', 'RESOLVER_PROXY_IP', 'RESOLVER_BRIDGE')]
    subprocess.run(['sudo', 'env', *guard_env, 'sh', str(ROOT / 'browser-firewall.sh')], check=True)
    subprocess.run(compose + ['start'], env=env, check=True)
    subprocess.run(compose + ['ps'], env=env, check=True)


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(f'Start failed (exit {error.returncode}); check Docker and firewall output above.')
