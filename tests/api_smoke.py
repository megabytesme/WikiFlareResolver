import base64
import json
import time
import urllib.error
import urllib.request

def request(url, data=None):
    encoded = json.dumps(data).encode() if data is not None else None
    authorization = base64.b64encode(b'fixture:only-a-test-password-0123456789').decode()
    return urllib.request.urlopen(urllib.request.Request(url, data=encoded, headers={'Content-Type': 'application/json', 'Authorization': 'Basic ' + authorization}), timeout=145)

for _ in range(30):
    try:
        request('http://8.8.8.4:8080/')
    except urllib.error.HTTPError:
        break
    except urllib.error.URLError:
        time.sleep(1)

with request('http://8.8.8.4:8080/v1/request', {'url':'http://fixture.test/form', 'postData':{'a':'one'}}) as response:
    body = response.read().decode()
    assert response.status == 200 and 'post=a=one' in body, body
with request('http://8.8.8.4:8080/v1/request', {'url':'http://fixture.test/cookie'}) as response:
    body = response.read().decode()
    assert response.status == 200 and 'cookie-preserved' in body, body
print('PASS full WikiFlareResolver API -> fast challenge -> FlareSolverr browser POST fallback -> imported cookie fast GET')
