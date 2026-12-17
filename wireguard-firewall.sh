#!/usr/bin/env bash

set -euo pipefail

# WireGuard firewall policy helper.
#
# This script is called by wg-quick PostUp/PostDown. It owns only the custom
# chains and jump rules named below; it never flushes global firewall tables.

CHAIN4_FORWARD=""
CHAIN4_INPUT=""
CHAIN4_GUARD=""
CHAIN6_FORWARD=""
CHAIN6_INPUT=""
CHAIN6_GUARD=""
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
	CHAIN4_GUARD="WGG4_${suffix}"
	CHAIN6_FORWARD="WG6F_${suffix}"
	CHAIN6_INPUT="WG6I_${suffix}"
	CHAIN6_GUARD="WGG6_${suffix}"
	# Firewall lifecycle lock is deliberately separate from the shared
	# installer/manager configuration lock. wg-quick invokes this helper
	# during PostUp/PostDown while the installer may hold its own lock.
	LOCK_FILE="/run/wireguard-firewall-${suffix}.lock"
}

acquire_lock() {
	if have_cmd flock; then
		exec 201>"$LOCK_FILE"
		if ! flock -x -w 15 201; then
			log "timed out waiting 15 seconds for firewall lock: $LOCK_FILE"
			return 1
		fi
		return 0
	fi

	local lock_dir="${LOCK_FILE}.d" attempt
	for ((attempt = 0; attempt < 15; attempt++)); do
		if mkdir "$lock_dir" 2>/dev/null; then
			trap 'rmdir "$lock_dir" 2>/dev/null || true' EXIT
			return 0
		fi
		sleep 1
	done
	log "timed out waiting 15 seconds for firewall lock: $lock_dir"
	return 1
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
        local cmd="$1" check_rc delete_rc=-1 chain output
        local jump_target="" index delete_index=-1
        shift
        local -a delete_args=("$@") check_args=("$@") list_args=()

        for index in "${!delete_args[@]}"; do
                case "${delete_args[index]}" in
                -D)
                        delete_index="$index"
                        break
                        ;;
                esac
        done

        if [[ $delete_index -lt 0 || $((delete_index + 1)) -ge ${#delete_args[@]} ]]; then
                log "invalid firewall deletion command: $cmd $*"
                return 1
        fi

        chain="${delete_args[delete_index + 1]}"
        check_args[delete_index]="-C"
        list_args=("${delete_args[@]:0:delete_index}" -S "$chain")

        for index in "${!delete_args[@]}"; do
                if [[ ${delete_args[index]} == "-j" ||
                      ${delete_args[index]} == "--jump" ]]; then
                        jump_target="${delete_args[index + 1]:-}"
                        break
                fi
        done

        while true; do
                if output=$(LC_ALL=C "$cmd" "${check_args[@]}" 2>&1); then
                        if "$cmd" "${delete_args[@]}" >/dev/null 2>&1; then
                                continue
                        else
                                delete_rc=$?
                        fi

                        if output=$(LC_ALL=C "$cmd" "${check_args[@]}" 2>&1); then
                                log "failed to remove firewall rule: $cmd $* (exit $delete_rc)"
                                return 1
                        else
                                check_rc=$?
                        fi

                        if [[ $check_rc -eq 1 && $output == *"Bad rule"* ]] &&
                                LC_ALL=C "$cmd" "${list_args[@]}" >/dev/null 2>&1; then
                                return 0
                        fi

                        log "failed to remove firewall rule: $cmd $* (exit $delete_rc; recheck exit $check_rc: $output)"
                        return 1
                else
                        check_rc=$?
                fi

                # A missing rule is harmless if its source chain is readable.
                if [[ $check_rc -eq 1 && $output == *"Bad rule"* ]] &&
                        LC_ALL=C "$cmd" "${list_args[@]}" >/dev/null 2>&1; then
                        return 0
                fi

                # A jump to a nonexistent destination chain cannot exist.
                # Treat it as absent only when the source chain is readable
                # and iptables explicitly identifies the missing target.
                if [[ $check_rc -eq 2 && -n $jump_target &&
                      $output == *"Chain '$jump_target' does not exist"* ]] &&
                        LC_ALL=C "$cmd" "${list_args[@]}" >/dev/null 2>&1; then
                        return 0
                fi

                log "could not inspect firewall rule or chain: $cmd $* (exit $check_rc: $output)"
                return 1
        done
}

owner_tag() {
	echo "WG_HELPER_${1}"
}

remove_guard_jump_all() {
	local cmd="$1" table_chain="$2" match1="$3" iface1="$4" match2="$5" value2="$6" guard_chain="$7"
	local args=(-D "$table_chain")
	if [[ -n $match1 ]]; then
		args+=("$match1" "$iface1" "$match2" "$value2")
	fi
	args+=(-j "$guard_chain")
	while "$cmd" -C "${args[@]:1}" >/dev/null 2>&1; do
		"$cmd" -D "${args[@]:1}" || {
			log "failed to remove temporary guard jump for $guard_chain"
			return 1
		}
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

rule_has_owner() {
	local rule="$1" owner="$2"
	[[ $rule == *"--comment $owner"* || $rule == *"--comment \"$owner\""* ]]
}

chain_has_only_owned_rules() {
	local cmd="$1" chain="$2" owner="$3" rule
	"$cmd" -S "$chain" >/dev/null 2>&1 || return 1
	while IFS= read -r rule; do
		[[ $rule == "-A $chain "* ]] || continue
		rule_has_owner "$rule" "$owner" || {
			log "refusing to replace unowned rule in $chain; review legacy chain contents first"
			return 1
		}
	done < <("$cmd" -S "$chain")
}

remove_owned_chain_rules() {
	local cmd="$1" chain="$2" owner="$3" rule
	local -a fields
	while IFS= read -r rule; do
		[[ $rule == "-A $chain "* ]] || continue
		rule_has_owner "$rule" "$owner" || continue
		read -r -a fields <<<"$rule"
		local index
		for index in "${!fields[@]}"; do
			fields[index]="${fields[index]#\"}"
			fields[index]="${fields[index]%\"}"
		done
		"$cmd" -D "$chain" "${fields[@]:2}" || {
			log "failed to remove owned rule from $chain"
			return 1
		}
	done < <("$cmd" -S "$chain")
}

ensure_owned_chain_ipv4() {
	local cmd="$1" chain="$2" owner
	owner="$(owner_tag "$chain")"
	if "$cmd" -nL "$chain" >/dev/null 2>&1; then
		chain_has_only_owned_rules "$cmd" "$chain" "$owner" || return 1
		remove_owned_chain_rules "$cmd" "$chain" "$owner"
	else
		"$cmd" -N "$chain"
	fi
}

delete_owned_chain_ipv4() {
	local cmd="$1" chain="$2" owner
	owner="$(owner_tag "$chain")"
	"$cmd" -nL "$chain" >/dev/null 2>&1 || return 0
	remove_owned_chain_rules "$cmd" "$chain" "$owner" || return 1
	if ! "$cmd" -X "$chain" 2>/dev/null; then
		log "preserved non-empty or referenced chain $chain"
	fi
}

delete_chain() {
	local cmd="$1" chain="$2"
	if "$cmd" -nL "$chain" >/dev/null 2>&1; then
		remove_rule "$cmd" -F "$chain"
		remove_rule "$cmd" -X "$chain"
	fi
}

ensure_guard_chain() {
	local cmd="$1" chain="$2" marker rc
	marker="WG_GUARD_${chain}"

	if "$cmd" -nL "$chain" >/dev/null 2>&1; then
		if guard_rule_is_first "$cmd" "$chain" "$marker"; then
			return 0
		else
			rc=$?
		fi
		if [[ $rc -ne 1 ]]; then
			return 1
		fi

		# Check for the owned rule anywhere in the chain before reconstructing
		# it at position 1. The readable chain above distinguishes a normal
		# no-match result from an unavailable chain.
		if "$cmd" -C "$chain" -m comment --comment "$marker" -j REJECT >/dev/null 2>&1; then
			:
		else
			rc=$?
			if [[ $rc -ne 1 ]]; then
				log "could not inspect fail-closed guard rule in $chain (exit $rc)"
				return 1
			fi
		fi
	else
		"$cmd" -N "$chain"
	fi

	# Inserting at position 1 is atomic from packet traversal's perspective.
	# Leave any existing copy in place; removing the first copy could expose
	# the chain if a later cleanup or verification step fails.
	if ! "$cmd" -I "$chain" 1 -m comment --comment "$marker" -j REJECT; then
		log "failed to place fail-closed REJECT first in $chain"
		return 1
	fi
	verify_guard_rule_first "$cmd" "$chain" "$marker"
}

guard_rule_is_first() {
        local cmd="$1" chain="$2" marker="$3" rules line first_rule=""
        local expected="-A $chain -m comment --comment $marker -j REJECT"
        local quoted="-A $chain -m comment --comment \"$marker\" -j REJECT"

        if ! rules=$("$cmd" -S "$chain" 2>/dev/null); then
                log "could not inspect fail-closed guard chain $chain"
                return 2
        fi

        while IFS= read -r line; do
                if [[ $line == "-A $chain "* ]]; then
                        first_rule="$line"
                        break
                fi
        done <<<"$rules"

        case "$first_rule" in
                "$expected"|"$quoted")
                        return 0
                        ;;
                "$expected --reject-with icmp-port-unreachable"|\
                "$quoted --reject-with icmp-port-unreachable")
                        return 0
                        ;;
                *)
                        return 1
                        ;;
        esac
}

verify_guard_rule_first() {
	local cmd="$1" chain="$2" marker="$3" rc
	if guard_rule_is_first "$cmd" "$chain" "$marker"; then
		return 0
	else
		rc=$?
	fi
	if [[ $rc -eq 1 ]]; then
		log "fail-closed REJECT is not the first rule in $chain"
	fi
	return 1
}

add_fail_closed_guard_ipv4() {
	local wg_iface="$1" vpn_cidr="$2" owner
	owner="$(owner_tag "$CHAIN4_GUARD")"
	ensure_guard_chain iptables "$CHAIN4_GUARD"
	iptables -I INPUT 1 -i "$wg_iface" -s "$vpn_cidr" -m comment --comment "$owner" -j "$CHAIN4_GUARD"
	iptables -I FORWARD 1 -i "$wg_iface" -s "$vpn_cidr" -m comment --comment "$owner" -j "$CHAIN4_GUARD"
	iptables -I FORWARD 1 -o "$wg_iface" -d "$vpn_cidr" -m comment --comment "$owner" -j "$CHAIN4_GUARD"
}

remove_owned_rule_all_ipv4() {
	local cmd="$1"
	shift
	remove_rule_all "$cmd" -D "$@"
}

remove_fail_closed_guard_ipv4() {
	local wg_iface="$1" vpn_cidr="$2" owner
	owner="$(owner_tag "$CHAIN4_GUARD")"

	# Remove only jumps carrying this helper's ownership comment.
	remove_owned_rule_all_ipv4 iptables FORWARD -o "$wg_iface" -d "$vpn_cidr" \
		-m comment --comment "$owner" -j "$CHAIN4_GUARD" || return 1
	remove_owned_rule_all_ipv4 iptables FORWARD -i "$wg_iface" -s "$vpn_cidr" \
		-m comment --comment "$owner" -j "$CHAIN4_GUARD" || return 1
	remove_owned_rule_all_ipv4 iptables INPUT -i "$wg_iface" -s "$vpn_cidr" \
		-m comment --comment "$owner" -j "$CHAIN4_GUARD" || return 1

	# Keep the guard chain and its unconditional REJECT rule populated.
	# An unreferenced, populated chain is harmless and safe to reuse.
	verify_guard_chain_ipv4
}

verify_guard_chain_ipv4() {
	local marker="WG_GUARD_${CHAIN4_GUARD}"

	if ! iptables -nL "$CHAIN4_GUARD" >/dev/null 2>&1; then
		log "IPv4 fail-closed guard chain $CHAIN4_GUARD is missing or unreadable"
		return 1
	fi

	verify_guard_rule_first iptables "$CHAIN4_GUARD" "$marker"
}

add_fail_closed_guard_ipv6() {
	local wg_iface="$1" vpn_cidr="$2"
	have_cmd ip6tables || return 0
	ensure_chain ip6tables "$CHAIN6_GUARD"
	ip6tables -A "$CHAIN6_GUARD" -j REJECT
	ip6tables -I INPUT 1 -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN6_GUARD"
	ip6tables -I FORWARD 1 -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN6_GUARD"
	ip6tables -I FORWARD 1 -o "$wg_iface" -d "$vpn_cidr" -j "$CHAIN6_GUARD"
}

remove_fail_closed_guard_ipv6() {
	local wg_iface="$1" vpn_cidr="$2"
	have_cmd ip6tables || return 0
	remove_guard_jump_all ip6tables FORWARD "-o" "$wg_iface" "-d" "$vpn_cidr" "$CHAIN6_GUARD"
	remove_guard_jump_all ip6tables FORWARD "-i" "$wg_iface" "-s" "$vpn_cidr" "$CHAIN6_GUARD"
	remove_guard_jump_all ip6tables INPUT "-i" "$wg_iface" "-s" "$vpn_cidr" "$CHAIN6_GUARD"
	remove_rule_all ip6tables -D FORWARD -o "$wg_iface" -d "$vpn_cidr" -j REJECT
	remove_rule_all ip6tables -D FORWARD -i "$wg_iface" -s "$vpn_cidr" -j REJECT
	remove_rule_all ip6tables -D INPUT -i "$wg_iface" -s "$vpn_cidr" -j REJECT
	delete_chain ip6tables "$CHAIN6_GUARD"
}

add_server_port_rules() {
	local cmd="$1" chain="$2" proto="$3" ports="$4"
	local port
	for port in $(split_list "$ports"); do
		valid_port "$port" || continue
		"$cmd" -A "$chain" -p "$proto" --dport "$port" -j ACCEPT
	done
}

add_server_port_rules_ipv4() {
	local cmd="$1" chain="$2" proto="$3" ports="$4" owner="$5"
	local port
	for port in $(split_list "$ports"); do
		valid_port "$port" || continue
		"$cmd" -A "$chain" -p "$proto" --dport "$port" -m comment --comment "$owner" -j ACCEPT
	done
}

ensure_permanent_incoming_deny_ipv4() {
        local wg_iface="$1" vpn_cidr="$2"
        local marker rules count

        marker="WG_PERMANENT_4_IN_${CHAIN4_FORWARD}"

        # Remove every copy of this exact owned rule.
        # remove_rule_all also fails closed on inspection/deletion errors.
        remove_rule_all iptables -D FORWARD \
                -o "$wg_iface" \
                -d "$vpn_cidr" \
                -m comment --comment "$marker" \
                -j REJECT || return 1

        # Install one canonical permanent denial at the top.
        # up_ipv4 subsequently inserts the managed exceptions above it.
        if ! iptables -I FORWARD 1 \
                -o "$wg_iface" \
                -d "$vpn_cidr" \
                -m comment --comment "$marker" \
                -j REJECT; then
                log "failed to install permanent IPv4 incoming forwarding denial"
                return 1
        fi

        # Verify the rule and ensure there is exactly one owned copy.
        if ! rules=$(iptables -S FORWARD 2>&1); then
                log "could not inspect FORWARD after installing permanent IPv4 denial: $rules"
                return 1
        fi

        count=$(printf '%s\n' "$rules" |
                grep -Fc -- "$marker" || true)

        if [[ $count -ne 1 ]] ||
                ! iptables -C FORWARD \
                        -o "$wg_iface" \
                        -d "$vpn_cidr" \
                        -m comment --comment "$marker" \
                        -j REJECT >/dev/null 2>&1; then
                log "permanent IPv4 incoming forwarding denial verification failed"
                return 1
        fi

        return 0
}

up_ipv4() {
	local wg_iface="$1" pub_iface="$2" listen_port="$3" vpn_cidr="$4" owner_forward owner_input
	owner_forward="$(owner_tag "$CHAIN4_FORWARD")"
	owner_input="$(owner_tag "$CHAIN4_INPUT")"
	ensure_owned_chain_ipv4 iptables "$CHAIN4_FORWARD"
	ensure_owned_chain_ipv4 iptables "$CHAIN4_INPUT"

	iptables -A "$CHAIN4_INPUT" -p icmp --icmp-type echo-request -m comment --comment "$owner_input" -j ACCEPT
	add_server_port_rules_ipv4 iptables "$CHAIN4_INPUT" tcp "$WG_ALLOWED_SERVER_TCP_PORTS" "$owner_input"
	add_server_port_rules_ipv4 iptables "$CHAIN4_INPUT" udp "$WG_ALLOWED_SERVER_UDP_PORTS" "$owner_input"
	iptables -A "$CHAIN4_INPUT" -m comment --comment "$owner_input" -j REJECT

	iptables -A "$CHAIN4_FORWARD" -m conntrack --ctstate INVALID -m comment --comment "$owner_forward" -j DROP
	iptables -A "$CHAIN4_FORWARD" -o "$wg_iface" -m comment --comment "$owner_forward" -j REJECT
	if [[ $WG_BLOCK_OPENVPN_CROSS_TRAFFIC == "yes" ]]; then
		iptables -A "$CHAIN4_FORWARD" -o tun+ -m comment --comment "$owner_forward" -j REJECT
	fi

	local cidr
	for cidr in $(split_list "$WG_ALLOWED_IPV4_DESTINATIONS"); do
		valid_ipv4_cidr "$cidr" && iptables -A "$CHAIN4_FORWARD" -d "$cidr" -m comment --comment "$owner_forward" -j ACCEPT
	done
	for cidr in "${PROTECTED_IPV4_NETWORKS[@]}"; do
		iptables -A "$CHAIN4_FORWARD" -d "$cidr" -m comment --comment "$owner_forward" -j REJECT
	done
	iptables -A "$CHAIN4_FORWARD" -o "$pub_iface" -m comment --comment "$owner_forward" -j ACCEPT
	iptables -A "$CHAIN4_FORWARD" -m comment --comment "$owner_forward" -j REJECT

	iptables -I INPUT 1 -i "$pub_iface" -p udp --dport "$listen_port" -m comment --comment "$owner_input" -j ACCEPT
	iptables -I INPUT 1 -i "$wg_iface" -s "$vpn_cidr" -m comment --comment "$owner_input" -j "$CHAIN4_INPUT"
	ensure_permanent_incoming_deny_ipv4 "$wg_iface" "$vpn_cidr"
	iptables -I FORWARD 1 -i "$pub_iface" -o "$wg_iface" -d "$vpn_cidr" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$owner_forward" -j ACCEPT
	iptables -I FORWARD 1 -i "$wg_iface" -s "$vpn_cidr" -m comment --comment "$owner_forward" -j "$CHAIN4_FORWARD"
	if [[ $WG_BLOCK_OPENVPN_CROSS_TRAFFIC == "yes" ]]; then
		iptables -I FORWARD 1 -i tun+ -o "$wg_iface" -d "$vpn_cidr" -m comment --comment "$owner_forward" -j REJECT
	fi
	iptables -t nat -I POSTROUTING 1 -s "$vpn_cidr" -o "$pub_iface" -m comment --comment "$owner_forward" -j MASQUERADE
}

down_ipv4() {
	local wg_iface="$1" pub_iface="$2" listen_port="$3" vpn_cidr="$4" owner_forward owner_input
	owner_forward="$(owner_tag "$CHAIN4_FORWARD")"
	owner_input="$(owner_tag "$CHAIN4_INPUT")"
	remove_rule_all iptables -t nat -D POSTROUTING -s "$vpn_cidr" -o "$pub_iface" -m comment --comment "$owner_forward" -j MASQUERADE
	remove_rule_all iptables -D FORWARD -i tun+ -o "$wg_iface" -d "$vpn_cidr" -m comment --comment "$owner_forward" -j REJECT
	remove_rule_all iptables -D FORWARD -i "$pub_iface" -o "$wg_iface" -d "$vpn_cidr" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$owner_forward" -j ACCEPT
	remove_rule_all iptables -D FORWARD -i "$wg_iface" -s "$vpn_cidr" -m comment --comment "$owner_forward" -j "$CHAIN4_FORWARD"
	remove_rule_all iptables -D INPUT -i "$wg_iface" -s "$vpn_cidr" -m comment --comment "$owner_input" -j "$CHAIN4_INPUT"
	remove_rule_all iptables -D INPUT -i "$pub_iface" -p udp --dport "$listen_port" -m comment --comment "$owner_input" -j ACCEPT
	delete_owned_chain_ipv4 iptables "$CHAIN4_FORWARD"
	delete_owned_chain_ipv4 iptables "$CHAIN4_INPUT"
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
	ip6tables -I FORWARD 1 -o "$wg_iface" -d "$vpn_cidr" -m comment --comment "WG_PERMANENT_6_IN_${CHAIN6_FORWARD}" -j REJECT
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
	remove_rule_all ip6tables -D FORWARD -o "$wg_iface" -d "$vpn_cidr" -m comment --comment "WG_PERMANENT_6_IN_${CHAIN6_FORWARD}" -j REJECT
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

verify_guard_removed_ipv4() {
	local wg_iface="$1" vpn_cidr="$2" owner rc

	owner="$(owner_tag "$CHAIN4_GUARD")"

	# Check the exact ownership-tagged jumps installed by
	# add_fail_closed_guard_ipv4(). Do not mistake unrelated legacy
	# REJECT rules for leftover temporary guards.
	if iptables -C INPUT -i "$wg_iface" -s "$vpn_cidr" -m comment --comment "$owner" -j "$CHAIN4_GUARD" >/dev/null 2>&1; then
		log "IPv4 temporary guard reference remains in INPUT"
		return 1
	else
		rc=$?
		[[ $rc -eq 1 ]] || { log "could not verify IPv4 INPUT guard reference (exit $rc)"; return 1; }
	fi

	if iptables -C FORWARD -i "$wg_iface" -s "$vpn_cidr" -m comment --comment "$owner" -j "$CHAIN4_GUARD" >/dev/null 2>&1; then
		log "IPv4 temporary guard reference remains in FORWARD ingress"
		return 1
	else
		rc=$?
		[[ $rc -eq 1 ]] || { log "could not verify IPv4 FORWARD ingress guard reference (exit $rc)"; return 1; }
	fi

	if iptables -C FORWARD -o "$wg_iface" -d "$vpn_cidr" -m comment --comment "$owner" -j "$CHAIN4_GUARD" >/dev/null 2>&1; then
		log "IPv4 temporary guard reference remains in FORWARD egress"
		return 1
	else
		rc=$?
		[[ $rc -eq 1 ]] || { log "could not verify IPv4 FORWARD egress guard reference (exit $rc)"; return 1; }
	fi

	# The chain is intentionally retained, but it must remain populated
	# with its unconditional REJECT rule for safe reuse on the next update.
	verify_guard_chain_ipv4
}

verify_permanent_ipv4() {
	local wg_iface="$1" vpn_cidr="$2"
	iptables -C FORWARD -o "$wg_iface" -d "$vpn_cidr" -m comment --comment "WG_PERMANENT_4_IN_${CHAIN4_FORWARD}" -j REJECT >/dev/null 2>&1
}

verify_guard_removed_ipv6() {
	local wg_iface="$1" vpn_cidr="$2"
	have_cmd ip6tables || return 0
	if ip6tables -nL "$CHAIN6_GUARD" >/dev/null 2>&1 ||
		ip6tables -C INPUT -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN6_GUARD" >/dev/null 2>&1 ||
		ip6tables -C FORWARD -i "$wg_iface" -s "$vpn_cidr" -j "$CHAIN6_GUARD" >/dev/null 2>&1 ||
		ip6tables -C FORWARD -o "$wg_iface" -d "$vpn_cidr" -j "$CHAIN6_GUARD" >/dev/null 2>&1; then
		return 1
	fi
	return 0
}

verify_permanent_ipv6() {
	local wg_iface="$1" vpn_cidr="$2"
	have_cmd ip6tables || return 0
	ip6tables -C FORWARD -o "$wg_iface" -d "$vpn_cidr" -m comment --comment "WG_PERMANENT_6_IN_${CHAIN6_FORWARD}" -j REJECT >/dev/null 2>&1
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
		trap 'log "firewall update failed; fail-closed VPN guard rules remain installed"; exit 1' ERR
		add_fail_closed_guard_ipv4 "$wg_iface" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || add_fail_closed_guard_ipv6 "$wg_iface" "$ipv6_cidr"
		down_ipv4 "$wg_iface" "$pub_iface" "$listen_port" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || down_ipv6 "$wg_iface" "$pub_iface" "$listen_port" "$ipv6_cidr"
		up_ipv4 "$wg_iface" "$pub_iface" "$listen_port" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || up_ipv6 "$wg_iface" "$pub_iface" "$listen_port" "$ipv6_cidr"
		verify_permanent_ipv4 "$wg_iface" "$ipv4_cidr" || {
			log "IPv4 permanent incoming forwarding denial could not be verified"
			exit 1
		}
		[[ -z $ipv6_cidr ]] || verify_permanent_ipv6 "$wg_iface" "$ipv6_cidr" || {
			log "IPv6 permanent incoming forwarding denial could not be verified"
			exit 1
		}
		trap - ERR
		remove_fail_closed_guard_ipv4 "$wg_iface" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || remove_fail_closed_guard_ipv6 "$wg_iface" "$ipv6_cidr"
		verify_guard_removed_ipv4 "$wg_iface" "$ipv4_cidr" || {
			log "failed to verify IPv4 temporary guard cleanup"
			exit 1
		}
		[[ -z $ipv6_cidr ]] || verify_guard_removed_ipv6 "$wg_iface" "$ipv6_cidr" || {
			log "failed to verify IPv6 temporary guard cleanup"
			exit 1
		}
		verify_permanent_ipv4 "$wg_iface" "$ipv4_cidr" || {
			log "IPv4 permanent incoming forwarding denial disappeared during guard cleanup"
			exit 1
		}
		[[ -z $ipv6_cidr ]] || verify_permanent_ipv6 "$wg_iface" "$ipv6_cidr" || {
			log "IPv6 permanent incoming forwarding denial disappeared during guard cleanup"
			exit 1
		}
	else
		down_ipv4 "$wg_iface" "$pub_iface" "$listen_port" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || down_ipv6 "$wg_iface" "$pub_iface" "$listen_port" "$ipv6_cidr"
		remove_fail_closed_guard_ipv4 "$wg_iface" "$ipv4_cidr"
		[[ -z $ipv6_cidr ]] || remove_fail_closed_guard_ipv6 "$wg_iface" "$ipv6_cidr"
	fi
}

main "$@"
