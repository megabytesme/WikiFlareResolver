#!/bin/sh
# Run as root after Docker starts and before starting the Compose project.
set -eu
: "${RESOLVER_BROWSER_IP:?RESOLVER_BROWSER_IP is required}"
: "${RESOLVER_PROXY_IP:?RESOLVER_PROXY_IP is required}"
: "${RESOLVER_BRIDGE:?RESOLVER_BRIDGE is required}"
export RESOLVER_BROWSER_IP RESOLVER_PROXY_IP RESOLVER_BRIDGE
# These values are interpolated into nft syntax below. Reject everything except
# canonical IPv4 addresses and a short Linux interface name before doing so.
python3 - <<'PY'
import ipaddress, os, re
for name in ('RESOLVER_BROWSER_IP', 'RESOLVER_PROXY_IP'):
    value = os.environ[name]
    if str(ipaddress.IPv4Address(value)) != value:
        raise SystemExit('Invalid IPv4 address: ' + name)
if not re.fullmatch(r'[A-Za-z0-9_-]{1,15}', os.environ['RESOLVER_BRIDGE']):
    raise SystemExit('Invalid bridge name')
if os.environ['RESOLVER_BROWSER_IP'] == os.environ['RESOLVER_PROXY_IP']:
    raise SystemExit('Browser and proxy addresses must differ')
PY
command -v iptables >/dev/null
command -v nft >/dev/null
modprobe br_netfilter
sysctl -w net.bridge.bridge-nf-call-iptables=1 >/dev/null
test "$(sysctl -n net.bridge.bridge-nf-call-iptables)" = 1

iptables -w -N DOCKER-USER 2>/dev/null || true
iptables -w -N RESOLVER-BROWSER 2>/dev/null || true
iptables -w -F RESOLVER-BROWSER
iptables -w -A RESOLVER-BROWSER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -w -A RESOLVER-BROWSER -s "$RESOLVER_BROWSER_IP" -d "$RESOLVER_PROXY_IP" -p tcp --dport 3128 -j RETURN
iptables -w -A RESOLVER-BROWSER -s "$RESOLVER_BROWSER_IP" -j DROP
iptables -w -A RESOLVER-BROWSER -j RETURN
iptables -w -C DOCKER-USER -j RESOLVER-BROWSER 2>/dev/null || iptables -w -I DOCKER-USER 1 -j RESOLVER-BROWSER
iptables -w -C INPUT -s "$RESOLVER_BROWSER_IP" -j DROP 2>/dev/null || iptables -w -I INPUT 1 -s "$RESOLVER_BROWSER_IP" -j DROP

# The bridge hook protects same-bridge traffic even if a later Docker/network
# change bypasses iptables bridge traversal. Only IPv4 proxy traffic can leave.
# Replace this dedicated table atomically; never flush another owner's rules.
nft list table bridge resolver_guard >/dev/null 2>&1 || nft add table bridge resolver_guard
nft -f - <<NFT
delete table bridge resolver_guard
table bridge resolver_guard {
  chain forward {
    type filter hook forward priority -200; policy accept;
    meta ibrname "$RESOLVER_BRIDGE" ether type ip6 drop
    ip saddr $RESOLVER_BROWSER_IP ct state established,related accept
    ip saddr $RESOLVER_BROWSER_IP ip daddr $RESOLVER_PROXY_IP tcp dport 3128 accept
    ip saddr $RESOLVER_BROWSER_IP drop
  }
  chain input {
    type filter hook input priority -200; policy accept;
    meta ibrname "$RESOLVER_BRIDGE" ether type ip6 drop
    ip saddr $RESOLVER_BROWSER_IP drop
  }
}
NFT
iptables -w -C DOCKER-USER -j RESOLVER-BROWSER
iptables -w -C INPUT -s "$RESOLVER_BROWSER_IP" -j DROP
nft list table bridge resolver_guard
