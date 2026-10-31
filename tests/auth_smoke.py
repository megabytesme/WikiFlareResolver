"""Exercise the real API locally without using external destinations."""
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
    password = 'only-a-test-password-0123456789'
    secret = Path(tmp) / 'password'
    secret.write_text(password, encoding='utf-8')
    env = dict(os.environ, RESOLVER_USERNAME='fixture', RESOLVER_PASSWORD_FILE=str(secret),
               RESOLVER_LISTEN_URL=f'http://127.0.0.1:{port}', DOMAINS_FILE=str(root / 'domains.txt'),
               FLARESOLVERR_URL='http://127.0.0.1:8191', BROWSER_PROXY_URL='http://127.0.0.1:3128')
    process = subprocess.Popen(['dotnet', str(root / 'bin/Release/net8.0/Gatekeeper.dll')],
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    break
            except OSError:
                if process.poll() is not None:
                    raise RuntimeError('Gatekeeper exited during startup')
                time.sleep(.1)
        else:
            raise RuntimeError('Gatekeeper did not start')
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
        valid = 'Basic ' + base64.b64encode(('fixture:' + password).encode()).decode()
        assert request() == 401
        assert request('Basic Zm9vOmJhcg==') == 401
        assert request(valid) == 403  # authentication passed; destination denied
        assert request(valid, b'x' * 65537) == 413
        statuses = [request(valid) for _ in range(260)]
        assert 429 in statuses, 'endpoint rate limit was not enforced'
        print('PASS authentication, destination rejection, body and rate limits')
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
