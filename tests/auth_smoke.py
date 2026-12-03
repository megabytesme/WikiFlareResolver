"""Exercise multi-account auth, env whitelist, and limits without external destinations."""
import base64
import http.client
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parent.parent
with socket.socket() as probe:
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
with tempfile.TemporaryDirectory() as tmp:
    p1 = 'only-a-test-password-0123456789'
    p2 = 'second-test-password-0123456789'
    accounts = Path(tmp) / 'accounts'
    accounts.write_text(f'alice:{p1}\nbob:{p2}\n', encoding='utf-8')
    env = dict(os.environ, RESOLVER_ACCOUNTS_FILE=str(accounts),
               RESOLVER_HTTP_PORT=str(port), RESOLVER_DOMAINS='wikipedia.org,fandom.com',
               FLARESOLVERR_URL='http://127.0.0.1:8191', BROWSER_PROXY_URL='http://127.0.0.1:3128')
    process = subprocess.Popen(['dotnet', str(root / 'bin/Release/net10.0/WikiFlareResolver.dll')],
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    break
            except OSError:
                if process.poll() is not None:
                    raise RuntimeError('WikiFlareResolver exited during startup')
                time.sleep(.1)
        else:
            raise RuntimeError('WikiFlareResolver did not start')
        def request(authorization=None, body=b'{"url":"https://example.invalid/"}'):
            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            headers = {'Content-Type': 'application/json'}
            if authorization:
                headers['Authorization'] = authorization
            connection.request('POST', '/v1/request', body, headers)
            response = connection.getresponse()
            result = response.status
            response.read()
            connection.close()
            return result
        alice = 'Basic ' + base64.b64encode(('alice:' + p1).encode()).decode()
        bob = 'Basic ' + base64.b64encode(('bob:' + p2).encode()).decode()
        assert request() == 401
        assert request('Basic Zm9vOmJhcg==') == 401
        assert request(alice) == 403  # authentication passed; destination denied
        assert request(bob) == 403    # second account also authenticated
        assert request(alice, b'x' * 65537) == 413
        statuses = [request(alice) for _ in range(260)]
        assert 429 in statuses, 'endpoint rate limit was not enforced'
        print('PASS multi-account auth, destination rejection, body and rate limits')
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
