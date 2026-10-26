"""Force Chrome through egress. Assert pinned upstream patch sites exist."""
from pathlib import Path

path = Path('/app/src/utils.py')
source = path.read_text()
before = "    options = uc.ChromeOptions()"
assert source.count(before) == 1
source = source.replace(before, '''    proxy = {'url': os.environ['BROWSER_PROXY_URL']}
    options = uc.ChromeOptions()
    options.add_argument('--proxy-bypass-list=<-loopback>')
    options.add_argument('--disable-quic')
    options.add_argument('--force-webrtc-ip-handling-policy=disable_non_proxied_udp')
    options.add_argument('--disable-background-networking')''')
for argument in ('--ignore-certificate-errors', '--ignore-ssl-errors'):
    line = f"    options.add_argument('{argument}')\n"
    assert source.count(line) == 1
    source = source.replace(line, '')
line = "        'LocalNetworkAccessChecks',  # disable breaking popup\n"
assert source.count(line) == 1
source = source.replace(line, '')
path.write_text(source)
