#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
FIREWALL_SCRIPT="$(cd -- "$SCRIPT_DIR/.." && pwd)/wireguard-firewall.sh"

if [[ ${1:-} != "--in-netns" ]]; then
	command -v unshare >/dev/null 2>&1 || {
		echo "unshare is required for isolated firewall tests" >&2
		exit 1
	}
	exec unshare --net -- "$0" --in-netns
fi
shift

[[ $EUID -eq 0 ]] || {
	echo "run the isolated firewall tests as root" >&2
	exit 1
}
command -v iptables >/dev/null 2>&1 || {
	echo "iptables is required for isolated firewall tests" >&2
	exit 1
}

REAL_IPTABLES="$(command -v iptables)"
TEST_DIR="$(mktemp -d)"
trap 'rm -rf "$TEST_DIR"' EXIT

cat >"$TEST_DIR/iptables" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail

operation=""
chain=""
position=""
comment=""
args=("$@")
for ((index = 0; index < ${#args[@]}; index++)); do
	case "${args[index]}" in
	-I|-D|-C)
		operation="${args[index]}"
		chain="${args[index + 1]:-}"
		position="${args[index + 2]:-}"
		;;
	--comment)
		comment="${args[index + 1]:-}"
		;;
	esac
done

if [[ $operation == "-I" && $position == "1" &&
	${WG_TEST_FAIL_GUARD_INSERT:-no} == "yes" &&
	$chain == WGG4_* && $comment == WG_GUARD_* ]]; then
	echo "injected guard insertion failure" >&2
	exit 1
fi
if [[ $operation == "-D" &&
	-n ${WG_TEST_FAIL_DELETE_OWNER:-} &&
	$comment == "$WG_TEST_FAIL_DELETE_OWNER" ]]; then
	echo "injected firewall deletion failure" >&2
	exit 1
fi

if [[ $operation == "-C" && $chain == FORWARD &&
        $comment == WG_PERMANENT_4_IN_* &&
        ${WG_TEST_FAIL_PERMANENT_INSPECT:-no} == yes ]]; then
        echo "injected permanent rule inspection failure" >&2
        exit 2
fi

if [[ $operation == "-I" && $chain == FORWARD &&
        $position == "1" &&
        $comment == WG_PERMANENT_4_IN_* &&
        ${WG_TEST_FAIL_PERMANENT_INSERT:-no} == yes ]]; then
        echo "injected permanent rule insertion failure" >&2
        exit 1
fi

exec "$WG_TEST_REAL_IPTABLES" "$@"
WRAPPER
chmod +x "$TEST_DIR/iptables"
export WG_TEST_REAL_IPTABLES="$REAL_IPTABLES"
export PATH="$TEST_DIR:$PATH"

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

assert_guard_first() {
        local chain="$1" marker first expected quoted
        marker="WG_GUARD_${chain}"
        expected="-A $chain -m comment --comment $marker -j REJECT"
        quoted="-A $chain -m comment --comment \"$marker\" -j REJECT"

        first="$(iptables -S "$chain" |
                awk -v chain="$chain" '$1 == "-A" && $2 == chain { print; exit }')"

        case "$first" in
                "$expected"|"$quoted"|\
                "$expected --reject-with icmp-port-unreachable"|\
                "$quoted --reject-with icmp-port-unreachable")
                        return 0
                        ;;
                *)
                        fail "owned REJECT is not first in $chain (got: $first)"
                        ;;
        esac
}

run_up() {
	"$FIREWALL_SCRIPT" up "$1" eth0 51820 "$2"
}

guard_chain() {
	iptables -N "$1"
}

echo "Test 1: ACCEPT before owned REJECT"
guard_chain WGG4_wgaccept
iptables -A WGG4_wgaccept -j ACCEPT
iptables -A WGG4_wgaccept -m comment --comment WG_GUARD_WGG4_wgaccept -j REJECT
run_up wgaccept 10.77.1.0/24
assert_guard_first WGG4_wgaccept

echo "Test 2: owned REJECT already first"
guard_chain WGG4_wgfirst
iptables -A WGG4_wgfirst -m comment --comment WG_GUARD_WGG4_wgfirst -j REJECT
run_up wgfirst 10.77.2.0/24
assert_guard_first WGG4_wgfirst
[[ $(iptables -S WGG4_wgfirst | grep -Fc -- 'WG_GUARD_WGG4_wgfirst') -eq 1 ]] ||
	fail "duplicate guard reject added when rule was already first"

echo "Test 3: owned REJECT exists later in chain"
guard_chain WGG4_wglater
iptables -A WGG4_wglater -j RETURN
iptables -A WGG4_wglater -m comment --comment WG_GUARD_WGG4_wglater -j REJECT
run_up wglater 10.77.3.0/24
assert_guard_first WGG4_wglater

echo "Test 4: failed guard insertion aborts initialization"
guard_chain WGG4_wgfail
iptables -A WGG4_wgfail -j ACCEPT
iptables -A WGG4_wgfail -m comment --comment WG_GUARD_WGG4_wgfail -j REJECT
if output=$(WG_TEST_FAIL_GUARD_INSERT=yes "$FIREWALL_SCRIPT" up wgfail eth0 51820 10.77.4.0/24 2>&1); then
	fail "initialization succeeded despite failed guard insertion"
fi
[[ $output == *"failed to place fail-closed REJECT first"* ]] ||
	fail "guard insertion failure was not reported"
iptables -C WGG4_wgfail -j ACCEPT >/dev/null 2>&1 ||
	fail "failed insertion changed the existing guard chain"
first="$(iptables -S WGG4_wgfail | awk '$1 == "-A" { print; exit }')"
[[ $first == "-A WGG4_wgfail -j ACCEPT" ]] ||
	fail "failed insertion changed the first existing guard rule"
! iptables -C INPUT -i wgfail -s 10.77.4.0/24 \
	-m comment --comment WG_HELPER_WGG4_wgfail -j WGG4_wgfail >/dev/null 2>&1 ||
	fail "guard jump was installed after failed guard insertion"

echo "Test 5: failed cleanup deletion is reported and guard remains active"
iptables -t nat -I POSTROUTING 1 -s 10.77.5.0/24 -o eth0 \
	-m comment --comment WG_HELPER_WGF_wgdelete -j MASQUERADE
if output=$(WG_TEST_FAIL_DELETE_OWNER=WG_HELPER_WGF_wgdelete \
	"$FIREWALL_SCRIPT" up wgdelete eth0 51820 10.77.5.0/24 2>&1); then
	fail "initialization succeeded despite failed rule deletion"
fi
[[ $output == *"failed to remove firewall rule"* ]] ||
	fail "firewall deletion failure was not reported"
iptables -C INPUT -i wgdelete -s 10.77.5.0/24 \
	-m comment --comment WG_HELPER_WGG4_wgdelete -j WGG4_wgdelete >/dev/null 2>&1 ||
	fail "temporary guard was removed after cleanup failure"

echo "Test 6: unrelated rules survive initialization"
iptables -I INPUT 1 -m comment --comment WG_TEST_KEEP_INPUT -j ACCEPT
iptables -I FORWARD 1 -m comment --comment WG_TEST_KEEP_FORWARD -j ACCEPT
iptables -t nat -I POSTROUTING 1 -m comment --comment WG_TEST_KEEP_NAT -j ACCEPT
run_up wgpreserve 10.77.6.0/24
iptables -C INPUT -m comment --comment WG_TEST_KEEP_INPUT -j ACCEPT >/dev/null 2>&1 ||
	fail "unrelated INPUT rule was removed"
iptables -C FORWARD -m comment --comment WG_TEST_KEEP_FORWARD -j ACCEPT >/dev/null 2>&1 ||
	fail "unrelated FORWARD rule was removed"
iptables -t nat -C POSTROUTING -m comment --comment WG_TEST_KEEP_NAT -j ACCEPT >/dev/null 2>&1 ||
	fail "unrelated NAT rule was removed"

echo "Test 7: repeated initialization retains one permanent deny and guard reject"
run_up wgrepeat 10.77.7.0/24
run_up wgrepeat 10.77.7.0/24
[[ $(iptables -S FORWARD | grep -Fc -- 'WG_PERMANENT_4_IN_WGF_wgrepeat') -eq 1 ]] ||
	fail "repeated initialization duplicated or removed the permanent denial"
[[ $(iptables -S WGG4_wgrepeat | grep -Fc -- 'WG_GUARD_WGG4_wgrepeat') -eq 1 ]] ||
	fail "repeated initialization duplicated the guard reject"
"$FIREWALL_SCRIPT" down wgrepeat eth0 51820 10.77.7.0/24
iptables -C FORWARD -o wgrepeat -d 10.77.7.0/24 \
	-m comment --comment WG_PERMANENT_4_IN_WGF_wgrepeat -j REJECT >/dev/null 2>&1 ||
	fail "down removed the permanent incoming forwarding denial"

echo "Test 8: client-to-client forwarding is denied after initialization"
run_up wgiso 10.77.8.0/24
iptables -C WGF_wgiso -o wgiso -m comment --comment WG_HELPER_WGF_wgiso -j REJECT >/dev/null 2>&1 ||
	fail "forward chain lacks the client-to-client isolation reject"

echo "Test 9: displaced permanent denial is repositioned safely"

run_up wgreorder 10.77.9.0/24

iptables -I FORWARD 1 \
        -m comment --comment WG_TEST_BROAD_ACCEPT -j ACCEPT

run_up wgreorder 10.77.9.0/24

permanent_position=$(iptables -S FORWARD |
        awk '/WG_PERMANENT_4_IN_WGF_wgreorder/ {print NR; exit}')

accept_position=$(iptables -S FORWARD |
        awk '/WG_TEST_BROAD_ACCEPT/ {print NR; exit}')

[[ -n $permanent_position && -n $accept_position &&
        $permanent_position -lt $accept_position ]] ||
        fail "permanent denial remains behind broad ACCEPT"

echo "Test 10: duplicate permanent denials are cleaned up"

run_up wgdup 10.77.10.0/24

for _ in 1 2; do
        iptables -I FORWARD 1 \
                -o wgdup -d 10.77.10.0/24 \
                -m comment --comment WG_PERMANENT_4_IN_WGF_wgdup \
                -j REJECT
done

run_up wgdup 10.77.10.0/24

[[ $(iptables -S FORWARD |
        grep -Fc 'WG_PERMANENT_4_IN_WGF_wgdup') -eq 1 ]] ||
        fail "duplicate permanent denials remain"

echo "Test 11: permanent rule inspection failure keeps guard active"

if output=$(WG_TEST_FAIL_PERMANENT_INSPECT=yes \
        "$FIREWALL_SCRIPT" up wginspect eth0 51820 10.77.11.0/24 2>&1); then
        fail "initialization succeeded despite inspection failure"
fi

[[ $output == *"could not inspect firewall rule or chain"* ]] ||
        fail "inspection failure was not reported"

iptables -C INPUT -i wginspect -s 10.77.11.0/24 \
        -m comment --comment WG_HELPER_WGG4_wginspect \
        -j WGG4_wginspect >/dev/null 2>&1 ||
        fail "temporary guard was removed after inspection failure"

echo "Test 12: permanent rule insertion failure keeps guard active"

if output=$(WG_TEST_FAIL_PERMANENT_INSERT=yes \
        "$FIREWALL_SCRIPT" up wginsert eth0 51820 10.77.12.0/24 2>&1); then
        fail "initialization succeeded despite insertion failure"
fi

[[ $output == *"failed to install permanent IPv4 incoming forwarding denial"* ]] ||
        fail "permanent rule insertion failure was not reported"

iptables -C INPUT -i wginsert -s 10.77.12.0/24 \
        -m comment --comment WG_HELPER_WGG4_wginsert \
        -j WGG4_wginsert >/dev/null 2>&1 ||
        fail "temporary guard was removed after insertion failure"

echo "All isolated firewall regression checks passed."
