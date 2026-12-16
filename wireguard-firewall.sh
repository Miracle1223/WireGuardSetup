#!/usr/bin/env bash

set -euo pipefail

# WireGuard firewall policy helper.
#
# This script is called by wg-quick PostUp/PostDown. It owns only the custom
# chains and jump rules named below; it never flushes global firewall tables.

CHAIN4_FORWARD=""
CHAIN4_INPUT=""
CHAIN6_FORWARD=""
CHAIN6_INPUT=""
LEGACY_CHAIN4_FORWARD="WG_INSTALL_FORWARD"
LEGACY_CHAIN4_INPUT="WG_INSTALL_INPUT"
LEGACY_CHAIN6_FORWARD="WG_INSTALL6_FORWARD"
LEGACY_CHAIN6_INPUT="WG_INSTALL6_INPUT"
POLICY_FILE="/etc/wireguard/wg-firewall.env"
LOCK_FILE=""

PROTECTED_IPV4_NETWORKS=(
	"10.0.0.0/8"
	"100.64.0.0/10"
	"127.0.0.0/8"
	"169.254.0.0/16"
	"172.16.0.0/12"
	"192.168.0.0/16"
)
PROTECTED_IPV6_NETWORKS=(
	"::1/128"
	"fc00::/7"
	"fe80::/10"
)

WG_ALLOWED_IPV4_DESTINATIONS=""
WG_ALLOWED_IPV6_DESTINATIONS=""
WG_ALLOWED_SERVER_TCP_PORTS=""
WG_ALLOWED_SERVER_UDP_PORTS=""
WG_BLOCK_OPENVPN_CROSS_TRAFFIC="yes"

usage() {
	echo "Usage: $0 up|down <wg-iface> <public-iface> <listen-port> <ipv4-cidr> [ipv6-cidr]" >&2
	exit 2
}

log() {
	echo "wireguard-firewall: $*" >&2
}

have_cmd() {
	command -v "$1" >/dev/null 2>&1
}

valid_iface() {
	[[ ${1:-} =~ ^[A-Za-z0-9_.:-]{1,15}$ ]]
}

valid_port() {
	[[ ${1:-} =~ ^[0-9]+$ ]] && [[ $1 -ge 1 ]] && [[ $1 -le 65535 ]]
}

valid_ipv4_cidr() {
	local address prefix octet
	local -a octets
	[[ ${1:-} =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]] || return 1
	address="${1%/*}"
	prefix="${1##*/}"
	prefix=$((10#$prefix))
	[[ $prefix -ge 0 && $prefix -le 32 ]] || return 1
	IFS=. read -r -a octets <<<"$address"
	for octet in "${octets[@]}"; do
		((10#$octet <= 255)) || return 1
	done
}

valid_ipv6_cidr() {
	local prefix
	[[ ${1:-} =~ ^[0-9A-Fa-f:]+/[0-9]{1,3}$ ]] || return 1
	prefix="${1##*/}"
	prefix=$((10#$prefix))
	[[ $prefix -ge 1 && $prefix -le 128 ]]
}

valid_port_list() {
	[[ -z ${1:-} || ${1:-} =~ ^[0-9,[:space:]]+$ ]]
}

split_list() {
	local value="${1//,/ }"
	printf '%s\n' $value
}

set_chain_names() {
	local suffix="${1//[^A-Za-z0-9]/_}"
	CHAIN4_FORWARD="WGF_${suffix}"
	CHAIN4_INPUT="WGI_${suffix}"
	CHAIN6_FORWARD="WG6F_${suffix}"
	CHAIN6_INPUT="WG6I_${suffix}"
	LOCK_FILE="/run/wireguard-${suffix}.lock"
}

acquire_lock() {
	if have_cmd flock; then
		exec 201>"$LOCK_FILE"
		flock -x 201
		return 0
	fi

	local lock_dir="${LOCK_FILE}.d"
	until mkdir "$lock_dir" 2>/dev/null; do
		sleep 1
	done
	trap 'rmdir "$lock_dir" 2>/dev/null || true' EXIT
}

load_policy_file() {
	[[ -f $POLICY_FILE ]] || return 0
	local line key value
	while IFS= read -r line || [[ -n $line ]]; do
		[[ -z $line || $line == \#* ]] && continue
		[[ $line == *=* ]] || continue
		key="${line%%=*}"
		value="${line#*=}"
		case "$key" in
		WG_ALLOWED_IPV4_DESTINATIONS)
			WG_ALLOWED_IPV4_DESTINATIONS="$value"
			;;
		WG_ALLOWED_IPV6_DESTINATIONS)
			WG_ALLOWED_IPV6_DESTINATIONS="$value"
			;;
		WG_ALLOWED_SERVER_TCP_PORTS)
			valid_port_list "$value" || {
				log "ignoring invalid WG_ALLOWED_SERVER_TCP_PORTS"
				continue
			}
			WG_ALLOWED_SERVER_TCP_PORTS="$value"
			;;
		WG_ALLOWED_SERVER_UDP_PORTS)
			valid_port_list "$value" || {
				log "ignoring invalid WG_ALLOWED_SERVER_UDP_PORTS"
				continue
			}
			WG_ALLOWED_SERVER_UDP_PORTS="$value"
			;;
		WG_BLOCK_OPENVPN_CROSS_TRAFFIC)
			[[ $value =~ ^(yes|no)$ ]] && WG_BLOCK_OPENVPN_CROSS_TRAFFIC="$value"
			;;
		esac
	done <"$POLICY_FILE"
}

remove_rule() {
	"$@" 2>/dev/null || true
}

remove_rule_all() {
	while "$@" 2>/dev/null; do
		:
	done
}

ensure_chain() {
	local cmd="$1" chain="$2"
	if "$cmd" -nL "$chain" >/dev/null 2>&1; then
		"$cmd" -F "$chain"
	else
		"$cmd" -N "$chain"
	fi
}

delete_chain() {
	local cmd="$1" chain="$2"
	if "$cmd" -nL "$chain" >/dev/null 2>&1; then
		remove_rule "$cmd" -F "$chain"
		remove_rule "$cmd" -X "$chain"
	fi
}

add_fail_closed_guard_ipv4() {
	local wg_iface="$1" vpn_cidr="$2"
	iptables -I INPUT 1 -i "$wg_iface" -s "$vpn_cidr" -j REJECT
	iptables -I FORWARD 1 -i "$wg_iface" -s "$vpn_cidr" -j REJECT
	iptables -I FORWARD 1 -o "$wg_iface" -d "$vpn_cidr" -j REJECT
}

remove_fail_closed_guard_ipv4() {
	local wg_iface="$1" vpn_cidr="$2"
	remove_rule_all iptables -D FORWARD -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	remove_rule_all iptables -D FORWARD -i "$wg_iface" -s "$vpn_cidr" -j REJECT
	remove_rule_all iptables -D INPUT -i "$wg_iface" -s "$vpn_cidr" -j REJECT
}

add_fail_closed_guard_ipv6() {
	local wg_iface="$1" vpn_cidr="$2"
	have_cmd ip6tables || return 0
	ip6tables -I INPUT 1 -i "$wg_iface" -s "$vpn_cidr" -j REJECT
	ip6tables -I FORWARD 1 -i "$wg_iface" -s "$vpn_cidr" -j REJECT
	ip6tables -I FORWARD 1 -o "$wg_iface" -d "$vpn_cidr" -j REJECT
}

remove_fail_closed_guard_ipv6() {
	local wg_iface="$1" vpn_cidr="$2"
	have_cmd ip6tables || return 0
	remove_rule_all ip6tables -D FORWARD -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	remove_rule_all ip6tables -D FORWARD -i "$wg_iface" -s "$vpn_cidr" -j REJECT
	remove_rule_all ip6tables -D INPUT -i "$wg_iface" -s "$vpn_cidr" -j REJECT
}

add_server_port_rules() {
	local cmd="$1" chain="$2" proto="$3" ports="$4"
	local port
	for port in $(split_list "$ports"); do
		valid_port "$port" || continue
		"$cmd" -A "$chain" -p "$proto" --dport "$port" -j ACCEPT
	done
}

up_ipv4() {
	local wg_iface="$1" pub_iface="$2" listen_port="$3" vpn_cidr="$4"
	ensure_chain iptables "$CHAIN4_FORWARD"
	ensure_chain iptables "$CHAIN4_INPUT"

	iptables -A "$CHAIN4_INPUT" -p icmp --icmp-type echo-request -j ACCEPT
	add_server_port_rules iptables "$CHAIN4_INPUT" tcp "$WG_ALLOWED_SERVER_TCP_PORTS"
	add_server_port_rules iptables "$CHAIN4_INPUT" udp "$WG_ALLOWED_SERVER_UDP_PORTS"
	iptables -A "$CHAIN4_INPUT" -j REJECT

	iptables -A "$CHAIN4_FORWARD" -m conntrack --ctstate INVALID -j DROP
	iptables -A "$CHAIN4_FORWARD" -o "$wg_iface" -j REJECT
	if [[ $WG_BLOCK_OPENVPN_CROSS_TRAFFIC == "yes" ]]; then
		iptables -A "$CHAIN4_FORWARD" -o tun+ -j REJECT
	fi

	local cidr
	for cidr in $(split_list "$WG_ALLOWED_IPV4_DESTINATIONS"); do
		valid_ipv4_cidr "$cidr" && iptables -A "$CHAIN4_FORWARD" -d "$cidr" -j ACCEPT
	done
	for cidr in "${PROTECTED_IPV4_NETWORKS[@]}"; do
		iptables -A "$CHAIN4_FORWARD" -d "$cidr" -j REJECT
	done
	iptables -A "$CHAIN4_FORWARD" -o "$pub_iface" -j ACCEPT
	iptables -A "$CHAIN4_FORWARD" -j REJECT

	iptables -I INPUT 1 -i "$pub_iface" -p udp --dport "$listen_port" -j ACCEPT
	iptables -I INPUT 1 -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN4_INPUT"
	iptables -I FORWARD 1 -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	iptables -I FORWARD 1 -i "$pub_iface" -o "$wg_iface" -d "$vpn_cidr" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
	iptables -I FORWARD 1 -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN4_FORWARD"
	if [[ $WG_BLOCK_OPENVPN_CROSS_TRAFFIC == "yes" ]]; then
		iptables -I FORWARD 1 -i tun+ -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	fi
	iptables -t nat -I POSTROUTING 1 -s "$vpn_cidr" -o "$pub_iface" -j MASQUERADE
}

down_ipv4() {
	local wg_iface="$1" pub_iface="$2" listen_port="$3" vpn_cidr="$4"
	remove_rule_all iptables -t nat -D POSTROUTING -s "$vpn_cidr" -o "$pub_iface" -j MASQUERADE
	remove_rule_all iptables -D FORWARD -i tun+ -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	remove_rule_all iptables -D FORWARD -i "$pub_iface" -o "$wg_iface" -d "$vpn_cidr" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
	remove_rule_all iptables -D FORWARD -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	remove_rule_all iptables -D FORWARD -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN4_FORWARD"
	remove_rule_all iptables -D INPUT -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN4_INPUT"
	remove_rule_all iptables -D INPUT -i "$pub_iface" -p udp --dport "$listen_port" -j ACCEPT
	delete_chain iptables "$CHAIN4_FORWARD"
	delete_chain iptables "$CHAIN4_INPUT"
	remove_rule_all iptables -D FORWARD -i "$wg_iface" -s "$vpn_cidr" -j "$LEGACY_CHAIN4_FORWARD"
	remove_rule_all iptables -D INPUT -i "$wg_iface" -s "$vpn_cidr" -j "$LEGACY_CHAIN4_INPUT"
	delete_chain iptables "$LEGACY_CHAIN4_FORWARD"
	delete_chain iptables "$LEGACY_CHAIN4_INPUT"
}

up_ipv6() {
	local wg_iface="$1" pub_iface="$2" listen_port="$3" vpn_cidr="$4"
	have_cmd ip6tables || {
		log "ip6tables not found; IPv6 policy was not installed"
		return 0
	}
	ensure_chain ip6tables "$CHAIN6_FORWARD"
	ensure_chain ip6tables "$CHAIN6_INPUT"

	ip6tables -A "$CHAIN6_INPUT" -p ipv6-icmp -m icmp6 --icmpv6-type echo-request -j ACCEPT
	add_server_port_rules ip6tables "$CHAIN6_INPUT" tcp "$WG_ALLOWED_SERVER_TCP_PORTS"
	add_server_port_rules ip6tables "$CHAIN6_INPUT" udp "$WG_ALLOWED_SERVER_UDP_PORTS"
	ip6tables -A "$CHAIN6_INPUT" -j REJECT

	ip6tables -A "$CHAIN6_FORWARD" -m conntrack --ctstate INVALID -j DROP
	ip6tables -A "$CHAIN6_FORWARD" -o "$wg_iface" -j REJECT
	if [[ $WG_BLOCK_OPENVPN_CROSS_TRAFFIC == "yes" ]]; then
		ip6tables -A "$CHAIN6_FORWARD" -o tun+ -j REJECT
	fi

	local cidr
	for cidr in $(split_list "$WG_ALLOWED_IPV6_DESTINATIONS"); do
		valid_ipv6_cidr "$cidr" && ip6tables -A "$CHAIN6_FORWARD" -d "$cidr" -j ACCEPT
	done
	for cidr in "${PROTECTED_IPV6_NETWORKS[@]}"; do
		ip6tables -A "$CHAIN6_FORWARD" -d "$cidr" -j REJECT
	done
	ip6tables -A "$CHAIN6_FORWARD" -o "$pub_iface" -j ACCEPT
	ip6tables -A "$CHAIN6_FORWARD" -j REJECT

	ip6tables -I INPUT 1 -i "$pub_iface" -p udp --dport "$listen_port" -j ACCEPT
	ip6tables -I INPUT 1 -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN6_INPUT"
	ip6tables -I FORWARD 1 -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	ip6tables -I FORWARD 1 -i "$pub_iface" -o "$wg_iface" -d "$vpn_cidr" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
	ip6tables -I FORWARD 1 -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN6_FORWARD"
	if [[ $WG_BLOCK_OPENVPN_CROSS_TRAFFIC == "yes" ]]; then
		ip6tables -I FORWARD 1 -i tun+ -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	fi
	if ip6tables -t nat -nL POSTROUTING >/dev/null 2>&1; then
		ip6tables -t nat -I POSTROUTING 1 -s "$vpn_cidr" -o "$pub_iface" -j MASQUERADE
	else
		log "ip6tables nat table unavailable; IPv6 NAT was not installed"
	fi
}

down_ipv6() {
	local wg_iface="$1" pub_iface="$2" listen_port="$3" vpn_cidr="$4"
	have_cmd ip6tables || return 0
	remove_rule_all ip6tables -t nat -D POSTROUTING -s "$vpn_cidr" -o "$pub_iface" -j MASQUERADE
	remove_rule_all ip6tables -D FORWARD -i tun+ -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	remove_rule_all ip6tables -D FORWARD -i "$pub_iface" -o "$wg_iface" -d "$vpn_cidr" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
	remove_rule_all ip6tables -D FORWARD -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	remove_rule_all ip6tables -D FORWARD -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN6_FORWARD"
	remove_rule_all ip6tables -D INPUT -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN6_INPUT"
	remove_rule_all ip6tables -D INPUT -i "$pub_iface" -p udp --dport "$listen_port" -j ACCEPT
	delete_chain ip6tables "$CHAIN6_FORWARD"
	delete_chain ip6tables "$CHAIN6_INPUT"
	remove_rule_all ip6tables -D FORWARD -i "$wg_iface" -s "$vpn_cidr" -j "$LEGACY_CHAIN6_FORWARD"
	remove_rule_all ip6tables -D INPUT -i "$wg_iface" -s "$vpn_cidr" -j "$LEGACY_CHAIN6_INPUT"
	delete_chain ip6tables "$LEGACY_CHAIN6_FORWARD"
	delete_chain ip6tables "$LEGACY_CHAIN6_INPUT"
}

main() {
	[[ $# -ge 5 ]] || usage
	local action="$1" wg_iface="$2" pub_iface="$3" listen_port="$4" ipv4_cidr="$5" ipv6_cidr="${6:-}"

	[[ $action == "up" || $action == "down" ]] || usage
	valid_iface "$wg_iface" || usage
	valid_iface "$pub_iface" || usage
	valid_port "$listen_port" || usage
	valid_ipv4_cidr "$ipv4_cidr" || usage
	[[ -z $ipv6_cidr ]] || valid_ipv6_cidr "$ipv6_cidr" || usage
	have_cmd iptables || {
		log "iptables is required"
		exit 1
	}

	set_chain_names "$wg_iface"
	acquire_lock
	load_policy_file

	if [[ $action == "up" ]]; then
		add_fail_closed_guard_ipv4 "$wg_iface" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || add_fail_closed_guard_ipv6 "$wg_iface" "$ipv6_cidr"
		trap 'log "firewall update failed; fail-closed VPN guard rules remain installed"; exit 1' ERR
		down_ipv4 "$wg_iface" "$pub_iface" "$listen_port" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || down_ipv6 "$wg_iface" "$pub_iface" "$listen_port" "$ipv6_cidr"
		up_ipv4 "$wg_iface" "$pub_iface" "$listen_port" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || up_ipv6 "$wg_iface" "$pub_iface" "$listen_port" "$ipv6_cidr"
		trap - ERR
		remove_fail_closed_guard_ipv4 "$wg_iface" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || remove_fail_closed_guard_ipv6 "$wg_iface" "$ipv6_cidr"
	else
		down_ipv4 "$wg_iface" "$pub_iface" "$listen_port" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || down_ipv6 "$wg_iface" "$pub_iface" "$listen_port" "$ipv6_cidr"
		remove_fail_closed_guard_ipv4 "$wg_iface" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || remove_fail_closed_guard_ipv6 "$wg_iface" "$ipv6_cidr"
	fi
}

main "$@"
