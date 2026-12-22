#!/usr/bin/env bash
# Called as root before xray-backup.service starts. Owns only XRAYBK_OUT.
set -euo pipefail
uid=$(id -u xraybackup)
chain=XRAYBK_OUT
for fw in iptables ip6tables; do
    "$fw" -w -N "$chain" 2>/dev/null || "$fw" -w -S "$chain" >/dev/null
    # This dedicated chain is owned exclusively by this script.
    rules=()
    rules+=("-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
    # Permit the local systemd-resolved stub for the service's DNS lookups only.
    if [[ $fw == iptables ]]; then
        for dns in 127.0.0.53 127.0.0.54; do
            for proto in udp tcp; do
                rules+=("-d $dns/32 -p $proto --dport 53 -j RETURN")
            done
        done
        ranges=(0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3)
    else
        ranges=(::/8 2001::/32 2001:db8::/32 2002::/16 fc00::/7 fe80::/10 ff00::/8 64:ff9b::/96 64:ff9b:1::/48)
    fi
    rules+=("-m addrtype --dst-type LOCAL -j REJECT")
    for net in "${ranges[@]}"; do rules+=("-d $net -j REJECT"); done
    # Only global unicast IPv6; avoid special transition and private addresses.
    [[ $fw == iptables ]] || rules+=("! -d 2000::/3 -j REJECT")
    rules+=("-j RETURN")
    # Replace only our owned chain atomically. Never flush global rules.
    {
        printf '*filter\n-F %s\n' "$chain"
        for rule in "${rules[@]}"; do
            printf '%s\n' "-A $chain $rule"
        done
        printf 'COMMIT\n'
    } | "${fw}-restore" -w --noflush
    # Insert a new first rule if not already first; never flush the table.
    first=$("$fw" -w -S OUTPUT | awk '$1=="-A" && !seen++{print}')
    expected="-A OUTPUT -m owner --uid-owner $uid -j $chain"
    if [[ "$first" != "$expected" ]]; then
        "$fw" -w -I OUTPUT 1 -m owner --uid-owner "$uid" -j "$chain"
    fi
done
