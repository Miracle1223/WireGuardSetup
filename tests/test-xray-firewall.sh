#!/usr/bin/env bash
# Non-privileged command-mock regression: never calls real firewall tools.
set -euo pipefail
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export XRAY_MOCK_LOG="$tmp/log"
mkdir "$tmp/bin"
cat >"$tmp/bin/id" <<'MOCK'
#!/bin/sh
echo 4567
MOCK
cat >"$tmp/bin/iptables" <<'MOCK'
#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >>"$XRAY_MOCK_LOG"
case "$*" in
  '-w -S OUTPUT') echo '-P OUTPUT ACCEPT';;
esac
MOCK
cat >"$tmp/bin/iptables-restore" <<'MOCK'
#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >>"$XRAY_MOCK_LOG"
cat >>"$XRAY_MOCK_LOG"
MOCK
cp "$tmp/bin/iptables" "$tmp/bin/ip6tables"
cp "$tmp/bin/iptables-restore" "$tmp/bin/ip6tables-restore"
chmod +x "$tmp/bin/"*
PATH="$tmp/bin:$PATH" bash "$base/xray-firewall.sh"
grep -Fxq 'iptables-restore -w --noflush' "$XRAY_MOCK_LOG"
grep -Fxq 'ip6tables-restore -w --noflush' "$XRAY_MOCK_LOG"
grep -Fxq -- '-A XRAYBK_OUT -d 169.254.0.0/16 -j REJECT' "$XRAY_MOCK_LOG"
grep -Fxq -- '-A XRAYBK_OUT -d fc00::/7 -j REJECT' "$XRAY_MOCK_LOG"
grep -Fxq -- '-A XRAYBK_OUT -m addrtype --dst-type LOCAL -j REJECT' "$XRAY_MOCK_LOG"
grep -Fxq 'iptables -w -I OUTPUT 1 -m owner --uid-owner 4567 -j XRAYBK_OUT' "$XRAY_MOCK_LOG"
grep -Fxq 'ip6tables -w -I OUTPUT 1 -m owner --uid-owner 4567 -j XRAYBK_OUT' "$XRAY_MOCK_LOG"
! grep -Eq -- '^-F (INPUT|OUTPUT|FORWARD)$' "$XRAY_MOCK_LOG"
echo 'Mock firewall checks passed.'
