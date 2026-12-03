"""Check launcher validation and command order without Docker or sudo."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

root = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('resolver_start', root / 'start.py')
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)
original_cwd = Path.cwd()
original_platform = launcher.sys.platform
VALID_ENV = """RESOLVER_ACCOUNTS_PATH=./secrets/resolver_accounts
RESOLVER_BIND_ADDRESS=127.0.0.1
RESOLVER_PORT=8085
RESOLVER_HTTPS_ENABLED=false
RESOLVER_DOMAINS=wikipedia.org,fandom.com
RESOLVER_BROWSER_SUBNET=172.31.240.0/29
RESOLVER_PROXY_IP=172.31.240.2
RESOLVER_BROWSER_IP=172.31.240.3
RESOLVER_CONTROL_SUBNET=172.31.241.0/29
RESOLVER_CONTROL_IP=172.31.241.2
RESOLVER_GATEKEEPER_IP=172.31.241.3
RESOLVER_BRIDGE=br-resolver
"""
try:
    with tempfile.TemporaryDirectory() as tmp:
        launcher.ROOT = Path(tmp)
        os.chdir(tmp)
        launcher.sys.platform = 'linux'
        (Path(tmp) / 'secrets').mkdir()
        (Path(tmp) / 'secrets/resolver_accounts').write_text('fixture:only-a-test-password-0123456789\n')
        env_file = Path(tmp) / '.env'
        env_file.write_text(VALID_ENV)
        calls = []
        def run(command, **kwargs):
            calls.append(command)
        def output(command, **kwargs):
            if command[:4] == ['docker', 'network', 'ls', '-q']:
                return ''
            if command[:3] == ['docker', 'compose', '--env-file']:
                return ''
            if command[:3] == ['ip', '-j', '-4']:
                return json.dumps([{'dst': 'default'}, {'dst': '192.168.1.0/24'}])
            raise AssertionError(command)
        with patch.object(launcher.subprocess, 'run', side_effect=run), patch.object(launcher.subprocess, 'check_output', side_effect=output):
            launcher.main()
            assert calls[0][-2:] == ['config', '--quiet']
            assert calls[1][-1] == 'build'
            assert calls[2][-2:] == ['create', '--no-build']
            assert calls[3][:2] == ['sudo', 'env']
            assert calls[4][-1] == 'start'
            for bad_env in (
                'RESOLVER_ACCOUNTS_PATH=./secrets/resolver_accounts\n',
                VALID_ENV.replace('RESOLVER_BRIDGE=br-resolver', 'RESOLVER_BRIDGE=bad;bridge'),
                VALID_ENV.replace('RESOLVER_BROWSER_IP=172.31.240.3', 'RESOLVER_BROWSER_IP=192.168.1.2'),
                VALID_ENV.replace('RESOLVER_BROWSER_SUBNET=172.31.240.0/29', 'RESOLVER_BROWSER_SUBNET=8.8.8.0/29'),
            ):
                env_file.write_text(bad_env)
                before = len(calls)
                try:
                    launcher.main()
                    raise AssertionError('Invalid configuration accepted')
                except SystemExit:
                    assert len(calls) == before
        os.chdir(original_cwd)
        print('PASS launcher validates configuration before firewall and starts in order')
finally:
    launcher.sys.platform = original_platform
    os.chdir(original_cwd)
