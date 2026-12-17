#!/usr/bin/env bash

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WG_FIREWALL_HELPER_SOURCE="${SCRIPT_DIR}/wireguard-firewall.sh"
WG_FIREWALL_HELPER_TARGET="/etc/wireguard/wg-firewall.sh"

SUDO_USER="${SUDO_USER:-}"
SERVER_PUB_NIC=""
SERVER_WG_NIC=""
SERVER_WG_IPV4=""
SERVER_WG_IPV6=""
IPV6_SUPPORT=""
SERVER_PORT=""
CLIENT_DNS_1=""
CLIENT_DNS_2=""
ALLOWED_IPS=""
CLIENT_NAME=""
CLIENT_EXISTS="0"
IPV4_EXISTS="0"
IPV6_EXISTS="0"
DOT_EXISTS="0"
CLIENT_NUMBER="0"
MENU_OPTION=""
LOCK_FILE=""

# Secure WireGuard server installer
# https://github.com/Miracle1223/WireGuardSetup

RED='\033[0;31m'
ORANGE='\033[0;33m'
GREEN='\033[0;32m'
NC='\033[0m'

function installPackages() {
	if ! "$@"; then
		echo -e "${RED}Failed to install packages.${NC}"
		echo "Please check your internet connection and package sources."
		exit 1
	fi
}

function die() {
	echo -e "${RED}ERROR:${NC} $*" >&2
	exit 1
}

function validIPv4() {
	local ip="${1:-}" octet
	local -a octets
	[[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
	IFS=. read -r -a octets <<<"$ip"
	for octet in "${octets[@]}"; do
		[[ $octet -le 255 ]] || return 1
	done
	return 0
}

function validIPv6() {
	[[ ${1:-} =~ ^[0-9A-Fa-f:]+$ && ${1:-} == *:* ]]
}

function validInterfaceName() {
	[[ ${1:-} =~ ^[A-Za-z0-9_.:-]{1,15}$ ]]
}

function validPort() {
	[[ ${1:-} =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

function acquireWireGuardLock() {
	local suffix="${SERVER_WG_NIC//[^A-Za-z0-9]/_}"
	# Shared configuration lock: also used by wg-client-manager.sh.
	# Firewall hooks use a separate lock so PostUp/PostDown never deadlock
	# against an installer operation that is restarting wg-quick.
	LOCK_FILE="/run/wireguard-${suffix}.lock"
	if command -v flock >/dev/null 2>&1; then
		exec 201>"$LOCK_FILE"
		if ! flock -x -w 15 201; then
			echo "ERROR: timed out waiting 15 seconds for WireGuard configuration lock: $LOCK_FILE" >&2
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
	echo "ERROR: timed out waiting 15 seconds for WireGuard configuration lock: $lock_dir" >&2
	return 1
}

function validEndpointHost() {
	[[ ${1:-} =~ ^[A-Za-z0-9_.:-]+$ ]]
}

function validCIDRList() {
	local value="${1:-}" item
	[[ -n $value ]] || return 1
	value="${value//,/ }"
	for item in $value; do
		if [[ $item == *:* ]]; then
			[[ $item =~ ^[0-9A-Fa-f:]+/[0-9]{1,3}$ ]] || return 1
		else
			[[ $item =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]] || return 1
		fi
	done
	return 0
}

function wireguardIPv4CIDR() {
	local ip="$1"
	echo "${ip%.*}.0/24"
}

function wireguardIPv6CIDR() {
	local ip="$1"
	if [[ $ip == *::* ]]; then
		echo "${ip%%::*}::/64"
	else
		awk -F: '{print $1":"$2":"$3":"$4"::/64"}' <<<"$ip"
	fi
}

function clientIPv6ForSuffix() {
	local server_ip="$1" suffix="$2"
	if [[ $server_ip == *::* ]]; then
		echo "${server_ip%%::*}::${suffix}"
	else
		awk -F: -v suffix="$suffix" '{print $1":"$2":"$3":"$4"::"suffix}' <<<"$server_ip"
	fi
}

function installWireGuardFirewallHelper() {
	if [ ! -f "$WG_FIREWALL_HELPER_SOURCE" ]; then
		die "Missing ${WG_FIREWALL_HELPER_SOURCE}; cannot install firewall policy helper."
	fi
	install -m 700 -o root -g root "$WG_FIREWALL_HELPER_SOURCE" "$WG_FIREWALL_HELPER_TARGET"
}

function ensureClientManagerConfig() {
	if [[ "${WG_MANAGER_CONFIG_REVIEWED:-0}" == "1" ]]; then
		return 0
	fi
	local config_helper="${SCRIPT_DIR}/wg-client-manager-configure.sh"
	if [[ ! -f "$config_helper" ]]; then
		die "Missing $config_helper; cannot initialize the client-manager local configuration."
	fi
	bash "$config_helper" "${WG_CLIENT_MANAGER_CONFIG:-${SCRIPT_DIR}/wg-client-manager.local.conf}"
}

function writeParams() {
	{
		printf 'SERVER_PUB_IP=%s\n' "$SERVER_PUB_IP"
		printf 'SERVER_PUB_NIC=%s\n' "$SERVER_PUB_NIC"
		printf 'SERVER_WG_NIC=%s\n' "$SERVER_WG_NIC"
		printf 'SERVER_WG_IPV4=%s\n' "$SERVER_WG_IPV4"
		printf 'SERVER_WG_IPV6=%s\n' "$SERVER_WG_IPV6"
		printf 'IPV6_SUPPORT=%s\n' "$IPV6_SUPPORT"
		printf 'SERVER_PORT=%s\n' "$SERVER_PORT"
		printf 'SERVER_PUB_KEY=%s\n' "$SERVER_PUB_KEY"
		printf 'CLIENT_DNS_1=%s\n' "$CLIENT_DNS_1"
		printf 'CLIENT_DNS_2=%s\n' "$CLIENT_DNS_2"
		printf 'ALLOWED_IPS=%s\n' "$ALLOWED_IPS"
	} >/etc/wireguard/params
	chmod 600 /etc/wireguard/params
}

function loadParams() {
	local line key value params_file="/etc/wireguard/params"
	while IFS= read -r line || [ -n "$line" ]; do
		[[ -z $line || $line == \#* || $line != *=* ]] && continue
		key="${line%%=*}"
		value="${line#*=}"
		case "$key" in
		SERVER_PUB_IP) SERVER_PUB_IP="$value" ;;
		SERVER_PUB_NIC) SERVER_PUB_NIC="$value" ;;
		SERVER_WG_NIC) SERVER_WG_NIC="$value" ;;
		SERVER_WG_IPV4) SERVER_WG_IPV4="$value" ;;
		SERVER_WG_IPV6) SERVER_WG_IPV6="$value" ;;
		IPV6_SUPPORT) IPV6_SUPPORT="$value" ;;
		SERVER_PORT) SERVER_PORT="$value" ;;
		SERVER_PUB_KEY) SERVER_PUB_KEY="$value" ;;
		CLIENT_DNS_1) CLIENT_DNS_1="$value" ;;
		CLIENT_DNS_2) CLIENT_DNS_2="$value" ;;
		ALLOWED_IPS) ALLOWED_IPS="$value" ;;
		esac
	done <"$params_file"

	[[ -n ${IPV6_SUPPORT:-} ]] || {
		if [[ -n ${SERVER_WG_IPV6:-} ]]; then
			IPV6_SUPPORT="yes"
		else
			IPV6_SUPPORT="no"
		fi
	}
	validEndpointHost "$SERVER_PUB_IP" || die "Invalid SERVER_PUB_IP in ${params_file}"
	validInterfaceName "$SERVER_PUB_NIC" || die "Invalid SERVER_PUB_NIC in ${params_file}"
	validInterfaceName "$SERVER_WG_NIC" || die "Invalid SERVER_WG_NIC in ${params_file}"
	validIPv4 "$SERVER_WG_IPV4" || die "Invalid SERVER_WG_IPV4 in ${params_file}"
	[[ $IPV6_SUPPORT == "no" ]] || validIPv6 "$SERVER_WG_IPV6" || die "Invalid SERVER_WG_IPV6 in ${params_file}"
	validPort "$SERVER_PORT" || die "Invalid SERVER_PORT in ${params_file}"
	validCIDRList "$ALLOWED_IPS" || die "Invalid ALLOWED_IPS in ${params_file}"
}

function getClientExportDir() {
	local export_dir="${WG_CLIENT_EXPORT_DIR:-/root/wireguard-clients}"
	if [ -L "$export_dir" ]; then
		die "Refusing to use symlinked client export directory: ${export_dir}"
	fi
	mkdir -p "$export_dir"
	chown root:root "$export_dir"
	chmod 700 "$export_dir"
	echo "$export_dir"
}

function isRoot() {
	if [ "${EUID}" -ne 0 ]; then
		echo "You need to run this script as root"
		exit 1
	fi
}

function checkVirt() {
	if command -v virt-what &>/dev/null; then
		VIRT=$(virt-what)
	else
		VIRT=$(systemd-detect-virt)
	fi
	if [[ ${VIRT} == "openvz" ]]; then
		echo "OpenVZ is not supported"
		exit 1
	fi
	if [[ ${VIRT} == "lxc" ]]; then
		echo "LXC is not supported (yet)."
		echo "WireGuard can technically run in an LXC container,"
		echo "but the kernel module has to be installed on the host,"
		echo "the container has to be run with some specific parameters"
		echo "and only the tools need to be installed in the container."
		exit 1
	fi
}

function checkOS() {
	source /etc/os-release
	OS="${ID}"
	if [[ ${OS} == "debian" || ${OS} == "raspbian" ]]; then
		if [[ ${VERSION_ID} -lt 10 ]]; then
			echo "Your version of Debian (${VERSION_ID}) is not supported. Please use Debian 10 Buster or later"
			exit 1
		fi
		OS=debian # overwrite if raspbian
	elif [[ ${OS} == "ubuntu" ]]; then
		RELEASE_YEAR=$(echo "${VERSION_ID}" | cut -d'.' -f1)
		if [[ ${RELEASE_YEAR} -lt 18 ]]; then
			echo "Your version of Ubuntu (${VERSION_ID}) is not supported. Please use Ubuntu 18.04 or later"
			exit 1
		fi
	elif [[ ${OS} == "fedora" ]]; then
		if [[ ${VERSION_ID} -lt 32 ]]; then
			echo "Your version of Fedora (${VERSION_ID}) is not supported. Please use Fedora 32 or later"
			exit 1
		fi
	elif [[ ${OS} == 'centos' ]] || [[ ${OS} == 'almalinux' ]] || [[ ${OS} == 'rocky' ]]; then
		if [[ ${VERSION_ID} == 7* ]]; then
			echo "Your version of CentOS (${VERSION_ID}) is not supported. Please use CentOS 8 or later"
			exit 1
		fi
	elif [[ -e /etc/oracle-release ]]; then
		source /etc/os-release
		OS=oracle
	elif [[ -e /etc/arch-release ]]; then
		OS=arch
	elif [[ -e /etc/alpine-release ]]; then
		OS=alpine
		if ! command -v virt-what &>/dev/null; then
			if ! (apk update && apk add virt-what); then
				echo -e "${RED}Failed to install virt-what. Continuing without virtualization check.${NC}"
			fi
		fi
	else
		echo "Looks like you aren't running this installer on a Debian, Ubuntu, Fedora, CentOS, AlmaLinux, Oracle or Arch Linux system"
		exit 1
	fi
}

function getHomeDirForClient() {
	local CLIENT_NAME=$1

	if [ -z "${CLIENT_NAME}" ]; then
		echo "Error: getHomeDirForClient() requires a client name as argument"
		exit 1
	fi

	# Home directory of the user, where the client configuration will be written
	if [ -e "/home/${CLIENT_NAME}" ]; then
		# if $1 is a user name
		HOME_DIR="/home/${CLIENT_NAME}"
	elif [ -n "${SUDO_USER}" ]; then
		# if not, use SUDO_USER
		if [ "${SUDO_USER}" == "root" ]; then
			# If running sudo as root
			HOME_DIR="/root"
		else
			HOME_DIR="/home/${SUDO_USER}"
		fi
	else
		# if not SUDO_USER, use /root
		HOME_DIR="/root"
	fi

	echo "$HOME_DIR"
}

function initialCheck() {
	isRoot
	checkOS
	checkVirt
}

function installQuestions() {
	echo "Welcome to the WireGuard installer!"
	echo "The git repository is available at: https://github.com/Miracle1223/WireGuardSetup"
	echo ""
	echo "I need to ask you a few questions before starting the setup."
	echo "You can keep the default options and just press enter if you are ok with them."
	echo ""

	# Detect public IPv4 or IPv6 address and pre-fill for the user
	SERVER_PUB_IP=$(ip -4 addr | sed -ne 's|^.* inet \([^/]*\)/.* scope global.*$|\1|p' | awk '{print $1}' | head -1)
	if [[ -z ${SERVER_PUB_IP} ]]; then
		# Detect public IPv6 address
		SERVER_PUB_IP=$(ip -6 addr | sed -ne 's|^.* inet6 \([^/]*\)/.* scope global.*$|\1|p' | head -1)
	fi
	while true; do
		read -rp "IPv4, IPv6, or DNS public endpoint: " -e -i "${SERVER_PUB_IP}" SERVER_PUB_IP
		validEndpointHost "${SERVER_PUB_IP:-}" && break
	done

	# Detect public interface and pre-fill for the user
	SERVER_NIC="$(ip -4 route ls | grep default | awk '/dev/ {for (i=1; i<=NF; i++) if ($i == "dev") print $(i+1)}' | head -1)"
	until validInterfaceName "${SERVER_PUB_NIC:-}"; do
		read -rp "Public interface: " -e -i "${SERVER_NIC}" SERVER_PUB_NIC
	done

	until validInterfaceName "${SERVER_WG_NIC:-}"; do
		read -rp "WireGuard interface name: " -e -i wg0 SERVER_WG_NIC
	done

	until validIPv4 "${SERVER_WG_IPV4:-}"; do
		read -rp "Server WireGuard IPv4: " -e -i 10.66.66.1 SERVER_WG_IPV4
	done

	until [[ ${IPV6_SUPPORT:-} =~ ^(yes|no)$ ]]; do
		read -rp "Enable IPv6 for VPN clients? [yes/no]: " -e -i yes IPV6_SUPPORT
	done
	if [[ ${IPV6_SUPPORT} == "yes" ]]; then
		until validIPv6 "${SERVER_WG_IPV6:-}"; do
			read -rp "Server WireGuard IPv6: " -e -i fd42:42:42::1 SERVER_WG_IPV6
		done
	else
		SERVER_WG_IPV6=""
	fi

	# Generate random number within private ports range
	RANDOM_PORT=$(shuf -i49152-65535 -n1)
	until validPort "${SERVER_PORT:-}"; do
		read -rp "Server WireGuard port [1-65535]: " -e -i "${RANDOM_PORT}" SERVER_PORT
	done

	# Cloudflare DNS by default
	until [[ ${CLIENT_DNS_1:-} =~ ^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$ ]]; do
		read -rp "First DNS resolver to use for the clients: " -e -i 1.1.1.1 CLIENT_DNS_1
	done
	until [[ ${CLIENT_DNS_2:-} =~ ^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$ ]]; do
		read -rp "Second DNS resolver to use for the clients (optional): " -e -i 1.0.0.1 CLIENT_DNS_2
		if [[ ${CLIENT_DNS_2} == "" ]]; then
			CLIENT_DNS_2="${CLIENT_DNS_1}"
		fi
	done

	until validCIDRList "${ALLOWED_IPS:-}"; do
		echo -e "\nWireGuard uses a parameter called AllowedIPs to determine what is routed over the VPN."
		if [[ ${IPV6_SUPPORT} == "yes" ]]; then
			read -rp "Allowed IPs list for generated clients (leave default to route everything): " -e -i '0.0.0.0/0,::/0' ALLOWED_IPS
		else
			read -rp "Allowed IPs list for generated clients (IPv4-only): " -e -i '0.0.0.0/0' ALLOWED_IPS
		fi
		if [[ ${ALLOWED_IPS} == "" ]]; then
			if [[ ${IPV6_SUPPORT} == "yes" ]]; then
				ALLOWED_IPS="0.0.0.0/0,::/0"
			else
				ALLOWED_IPS="0.0.0.0/0"
			fi
		fi
	done

	echo ""
	echo "Okay, that was all I needed. We are ready to setup your WireGuard server now."
	echo "You will be able to generate a client at the end of the installation."
	read -n1 -r -p "Press any key to continue..."
}

function installWireGuard() {
	# Run setup questions first
	installQuestions

	# Install WireGuard tools and module
	if [[ ${OS} == 'ubuntu' ]] || [[ ${OS} == 'debian' && ${VERSION_ID} -gt 10 ]]; then
		apt-get update
		installPackages apt-get install -y wireguard iptables resolvconf qrencode
	elif [[ ${OS} == 'debian' ]]; then
		if ! grep -rqs "^deb .* buster-backports" /etc/apt/; then
			echo "deb http://deb.debian.org/debian buster-backports main" >/etc/apt/sources.list.d/backports.list
			apt-get update
		fi
		apt-get update
		installPackages apt-get install -y iptables resolvconf qrencode
		installPackages apt-get install -y -t buster-backports wireguard
	elif [[ ${OS} == 'fedora' ]]; then
		installPackages dnf install -y wireguard-tools iptables qrencode
	elif [[ ${OS} == 'centos' ]] || [[ ${OS} == 'almalinux' ]] || [[ ${OS} == 'rocky' ]]; then
		if [[ ${VERSION_ID} == 8* ]]; then
			installPackages yum install -y epel-release elrepo-release
			installPackages yum install -y kmod-wireguard
			yum install -y qrencode || true # not available on release 9
		fi
		installPackages yum install -y wireguard-tools iptables
	elif [[ ${OS} == 'oracle' ]]; then
		installPackages dnf install -y oraclelinux-developer-release-el8
		dnf config-manager --disable -y ol8_developer
		dnf config-manager --enable -y ol8_developer_UEKR6
		dnf config-manager --save -y --setopt=ol8_developer_UEKR6.includepkgs='wireguard-tools*'
		installPackages dnf install -y wireguard-tools qrencode iptables
	elif [[ ${OS} == 'arch' ]]; then
		installPackages pacman -S --needed --noconfirm wireguard-tools qrencode
	elif [[ ${OS} == 'alpine' ]]; then
		apk update
		installPackages apk add wireguard-tools iptables libqrencode-tools
	fi

	# Verify WireGuard installation
	if ! command -v wg &>/dev/null; then
		echo -e "${RED}WireGuard installation failed. The 'wg' command was not found.${NC}"
		echo "Please check the installation output above for errors."
		exit 1
	fi

	# Make sure the directory exists (this does not seem the be the case on fedora)
	mkdir -p /etc/wireguard
	chown root:root /etc/wireguard
	chmod 700 /etc/wireguard
	installWireGuardFirewallHelper

	SERVER_PRIV_KEY=$(wg genkey)
	SERVER_PUB_KEY=$(echo "${SERVER_PRIV_KEY}" | wg pubkey)

	# Save WireGuard settings
	writeParams

	# Add server interface
	if [[ ${IPV6_SUPPORT} == "yes" ]]; then
		SERVER_ADDRESS_LINE="${SERVER_WG_IPV4}/24,${SERVER_WG_IPV6}/64"
		WG_IPV6_CIDR="$(wireguardIPv6CIDR "$SERVER_WG_IPV6")"
	else
		SERVER_ADDRESS_LINE="${SERVER_WG_IPV4}/24"
		WG_IPV6_CIDR=""
	fi
	WG_IPV4_CIDR="$(wireguardIPv4CIDR "$SERVER_WG_IPV4")"

	echo "[Interface]
Address = ${SERVER_ADDRESS_LINE}
ListenPort = ${SERVER_PORT}
PrivateKey = ${SERVER_PRIV_KEY}" >"/etc/wireguard/${SERVER_WG_NIC}.conf"
	chmod 600 "/etc/wireguard/${SERVER_WG_NIC}.conf"

	if [[ -n $WG_IPV6_CIDR ]]; then
		echo "PostUp = ${WG_FIREWALL_HELPER_TARGET} up ${SERVER_WG_NIC} ${SERVER_PUB_NIC} ${SERVER_PORT} ${WG_IPV4_CIDR} ${WG_IPV6_CIDR}
PostDown = ${WG_FIREWALL_HELPER_TARGET} down ${SERVER_WG_NIC} ${SERVER_PUB_NIC} ${SERVER_PORT} ${WG_IPV4_CIDR} ${WG_IPV6_CIDR}" >>"/etc/wireguard/${SERVER_WG_NIC}.conf"
	else
		echo "PostUp = ${WG_FIREWALL_HELPER_TARGET} up ${SERVER_WG_NIC} ${SERVER_PUB_NIC} ${SERVER_PORT} ${WG_IPV4_CIDR}
PostDown = ${WG_FIREWALL_HELPER_TARGET} down ${SERVER_WG_NIC} ${SERVER_PUB_NIC} ${SERVER_PORT} ${WG_IPV4_CIDR}" >>"/etc/wireguard/${SERVER_WG_NIC}.conf"
	fi

	# Enable routing on the server
	if [[ ${IPV6_SUPPORT} == "yes" ]]; then
		echo "net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1" >/etc/sysctl.d/wg.conf
	else
		echo "net.ipv4.ip_forward = 1" >/etc/sysctl.d/wg.conf
	fi

	chmod 700 /etc/wireguard
	find /etc/wireguard -type f -exec chmod 600 {} \;
	chmod 700 "$WG_FIREWALL_HELPER_TARGET"

	if [[ ${OS} == 'alpine' ]]; then
		sysctl -p /etc/sysctl.d/wg.conf
		rc-update add sysctl
		ln -s /etc/init.d/wg-quick "/etc/init.d/wg-quick.${SERVER_WG_NIC}"
		rc-service "wg-quick.${SERVER_WG_NIC}" start
		rc-update add "wg-quick.${SERVER_WG_NIC}"
	else
		sysctl --system

		systemctl start "wg-quick@${SERVER_WG_NIC}"
		systemctl enable "wg-quick@${SERVER_WG_NIC}"
	fi

	newClient
	echo -e "${GREEN}If you want to add more clients, you simply need to run this script another time!${NC}"

	# Check if WireGuard is running
	if [[ ${OS} == 'alpine' ]]; then
		rc-service --quiet "wg-quick.${SERVER_WG_NIC}" status
	else
		systemctl is-active --quiet "wg-quick@${SERVER_WG_NIC}"
	fi
	WG_RUNNING=$?

	# WireGuard might not work if we updated the kernel. Tell the user to reboot
	if [[ ${WG_RUNNING} -ne 0 ]]; then
		echo -e "\n${RED}WARNING: WireGuard does not seem to be running.${NC}"
		if [[ ${OS} == 'alpine' ]]; then
			echo -e "${ORANGE}You can check if WireGuard is running with: rc-service wg-quick.${SERVER_WG_NIC} status${NC}"
		else
			echo -e "${ORANGE}You can check if WireGuard is running with: systemctl status wg-quick@${SERVER_WG_NIC}${NC}"
		fi
		echo -e "${ORANGE}If you get something like \"Cannot find device ${SERVER_WG_NIC}\", please reboot!${NC}"
	else # WireGuard is running
		echo -e "\n${GREEN}WireGuard is running.${NC}"
		if [[ ${OS} == 'alpine' ]]; then
			echo -e "${GREEN}You can check the status of WireGuard with: rc-service wg-quick.${SERVER_WG_NIC} status\n\n${NC}"
		else
			echo -e "${GREEN}You can check the status of WireGuard with: systemctl status wg-quick@${SERVER_WG_NIC}\n\n${NC}"
		fi
		echo -e "${ORANGE}If you don't have internet connectivity from your client, try to reboot the server.${NC}"
	fi

	ensureClientManagerConfig
}

function newClient() {
	CLIENT_NAME=""
	CLIENT_EXISTS="0"
	IPV4_EXISTS="0"
	IPV6_EXISTS="0"
	DOT_EXISTS="0"
	acquireWireGuardLock

	# If SERVER_PUB_IP is IPv6, add brackets if missing
	if [[ ${SERVER_PUB_IP} =~ .*:.* ]]; then
		if [[ ${SERVER_PUB_IP} != *"["* ]] || [[ ${SERVER_PUB_IP} != *"]"* ]]; then
			SERVER_PUB_IP="[${SERVER_PUB_IP}]"
		fi
	fi
	ENDPOINT="${SERVER_PUB_IP}:${SERVER_PORT}"

	echo ""
	echo "Client configuration"
	echo ""
	echo "The client name must consist of alphanumeric character(s). It may also include underscores or dashes and can't exceed 15 chars."

	until [[ ${CLIENT_NAME:-} =~ ^[a-zA-Z0-9_-]+$ && ${CLIENT_EXISTS:-0} == '0' && ${#CLIENT_NAME} -lt 16 ]]; do
		read -rp "Client name: " -e CLIENT_NAME
		CLIENT_EXISTS=$(grep -c -E "^### Client ${CLIENT_NAME}\$" "/etc/wireguard/${SERVER_WG_NIC}.conf" || true)

		if [[ ${CLIENT_EXISTS} != 0 ]]; then
			echo ""
			echo -e "${ORANGE}A client with the specified name was already created, please choose another name.${NC}"
			echo ""
		fi
	done

	for DOT_IP in {2..254}; do
		DOT_EXISTS=$(grep -c -F "${SERVER_WG_IPV4%.*}.${DOT_IP}/32" "/etc/wireguard/${SERVER_WG_NIC}.conf" || true)
		if [[ ${DOT_EXISTS} == '0' ]]; then
			break
		fi
	done

	if [[ ${DOT_EXISTS} == '1' ]]; then
		echo ""
		echo "The subnet configured supports only 253 clients."
		exit 1
	fi

	BASE_IP=$(echo "$SERVER_WG_IPV4" | awk -F '.' '{ print $1"."$2"."$3 }')
	IPV4_EXISTS=1
	until [[ ${IPV4_EXISTS:-0} == '0' ]]; do
		read -rp "Client WireGuard IPv4: ${BASE_IP}." -e -i "${DOT_IP}" DOT_IP
		CLIENT_WG_IPV4="${BASE_IP}.${DOT_IP}"
		if ! [[ ${DOT_IP:-} =~ ^[0-9]+$ ]] || [ "$DOT_IP" -lt 2 ] || [ "$DOT_IP" -gt 254 ] || ! validIPv4 "$CLIENT_WG_IPV4" || [[ $CLIENT_WG_IPV4 == "$SERVER_WG_IPV4" ]]; then
			IPV4_EXISTS=1
		else
			IPV4_EXISTS=$(grep -c -F "$CLIENT_WG_IPV4/32" "/etc/wireguard/${SERVER_WG_NIC}.conf" || true)
		fi

		if [[ ${IPV4_EXISTS} != 0 ]]; then
			echo ""
			echo -e "${ORANGE}A client with the specified IPv4 was already created, please choose another IPv4.${NC}"
			echo ""
		fi
	done

	if [[ ${IPV6_SUPPORT} == "yes" ]]; then
		BASE_IP=$(wireguardIPv6CIDR "$SERVER_WG_IPV6")
		BASE_IP="${BASE_IP%::/64}"
		IPV6_EXISTS=1
		until [[ ${IPV6_EXISTS:-0} == '0' ]]; do
			read -rp "Client WireGuard IPv6: ${BASE_IP}::" -e -i "${DOT_IP}" DOT_IP
			if ! [[ ${DOT_IP:-} =~ ^[0-9]+$ ]] || [ "$DOT_IP" -lt 2 ] || [ "$DOT_IP" -gt 65535 ]; then
				IPV6_EXISTS=1
			else
				CLIENT_WG_IPV6=$(clientIPv6ForSuffix "$SERVER_WG_IPV6" "$DOT_IP")
				IPV6_EXISTS=$(grep -c -F "${CLIENT_WG_IPV6}/128" "/etc/wireguard/${SERVER_WG_NIC}.conf" || true)
			fi

			if [[ ${IPV6_EXISTS} != 0 ]]; then
				echo ""
				echo -e "${ORANGE}A client with the specified IPv6 was already created, please choose another IPv6.${NC}"
				echo ""
			fi
		done
	else
		CLIENT_WG_IPV6=""
	fi

	# Generate key pair for the client
	CLIENT_PRIV_KEY=$(wg genkey)
	CLIENT_PUB_KEY=$(echo "${CLIENT_PRIV_KEY}" | wg pubkey)
	CLIENT_PRE_SHARED_KEY=$(wg genpsk)

	HOME_DIR=$(getClientExportDir)
	CLIENT_CONFIG="${HOME_DIR}/${SERVER_WG_NIC}-client-${CLIENT_NAME}.conf"
	if [ -L "$CLIENT_CONFIG" ]; then
		die "Refusing to overwrite symlinked client config: ${CLIENT_CONFIG}"
	fi

	if [[ ${IPV6_SUPPORT} == "yes" ]]; then
		CLIENT_ADDRESS_LINE="${CLIENT_WG_IPV4}/32,${CLIENT_WG_IPV6}/128"
		SERVER_ALLOWED_IPS="${CLIENT_WG_IPV4}/32,${CLIENT_WG_IPV6}/128"
		CLIENT_IPV6_NOTE=""
	else
		CLIENT_ADDRESS_LINE="${CLIENT_WG_IPV4}/32"
		SERVER_ALLOWED_IPS="${CLIENT_WG_IPV4}/32"
		CLIENT_IPV6_NOTE=$'# IPv4-only profile: disable native IPv6 on the client or use a dual-stack VPN profile to avoid IPv6 bypass while connected.\n'
	fi

	# Create client file and add the server as a peer
	echo "[Interface]
PrivateKey = ${CLIENT_PRIV_KEY}
Address = ${CLIENT_ADDRESS_LINE}
DNS = ${CLIENT_DNS_1},${CLIENT_DNS_2}
${CLIENT_IPV6_NOTE}

# Uncomment the next line to set a custom MTU
# This might impact performance, so use it only if you know what you are doing
# See https://github.com/nitred/nr-wg-mtu-finder to find your optimal MTU
# MTU = 1420

[Peer]
PublicKey = ${SERVER_PUB_KEY}
PresharedKey = ${CLIENT_PRE_SHARED_KEY}
Endpoint = ${ENDPOINT}
AllowedIPs = ${ALLOWED_IPS}" >"${CLIENT_CONFIG}"
	chmod 600 "${CLIENT_CONFIG}"

	# Add the client as a peer to the server
	echo -e "\n### Client ${CLIENT_NAME}
[Peer]
PublicKey = ${CLIENT_PUB_KEY}
PresharedKey = ${CLIENT_PRE_SHARED_KEY}
AllowedIPs = ${SERVER_ALLOWED_IPS}" >>"/etc/wireguard/${SERVER_WG_NIC}.conf"

	wg syncconf "${SERVER_WG_NIC}" <(wg-quick strip "${SERVER_WG_NIC}")

	# Generate QR code if qrencode is installed
	if command -v qrencode &>/dev/null; then
		echo -e "${GREEN}\nHere is your client config file as a QR Code:\n${NC}"
		qrencode -t ansiutf8 -l L <"${CLIENT_CONFIG}"
		echo ""
	fi

	echo -e "${GREEN}Your client config file is in ${CLIENT_CONFIG}${NC}"
	if [[ ${IPV6_SUPPORT} != "yes" ]]; then
		echo -e "${ORANGE}IPv4-only profile: disable native IPv6 on the client if privacy requires preventing IPv6 bypass while connected.${NC}"
	fi
}

function listClients() {
	NUMBER_OF_CLIENTS=$(grep -c -E "^### Client" "/etc/wireguard/${SERVER_WG_NIC}.conf" || true)
	if [[ ${NUMBER_OF_CLIENTS} -eq 0 ]]; then
		echo ""
		echo "You have no existing clients!"
		exit 1
	fi

	grep -E "^### Client" "/etc/wireguard/${SERVER_WG_NIC}.conf" | cut -d ' ' -f 3 | nl -s ') '
}

function revokeClient() {
	acquireWireGuardLock
	NUMBER_OF_CLIENTS=$(grep -c -E "^### Client" "/etc/wireguard/${SERVER_WG_NIC}.conf" || true)
	if [[ ${NUMBER_OF_CLIENTS} == '0' ]]; then
		echo ""
		echo "You have no existing clients!"
		exit 1
	fi

	echo ""
	echo "Select the existing client you want to revoke"
	grep -E "^### Client" "/etc/wireguard/${SERVER_WG_NIC}.conf" | cut -d ' ' -f 3 | nl -s ') '
	until [[ ${CLIENT_NUMBER:-0} -ge 1 && ${CLIENT_NUMBER} -le ${NUMBER_OF_CLIENTS} ]]; do
		if [[ ${CLIENT_NUMBER} == '1' ]]; then
			read -rp "Select one client [1]: " CLIENT_NUMBER
		else
			read -rp "Select one client [1-${NUMBER_OF_CLIENTS}]: " CLIENT_NUMBER
		fi
	done

	# match the selected number to a client name
	CLIENT_NAME=$(grep -E "^### Client" "/etc/wireguard/${SERVER_WG_NIC}.conf" | cut -d ' ' -f 3 | sed -n "${CLIENT_NUMBER}"p)
	CLIENT_PUB_KEY=$(awk -F' *= *' -v marker="### Client ${CLIENT_NAME}" '
		$0 == marker { in_client = 1; next }
		in_client && /^\[/ && $0 != "[Peer]" { exit }
		in_client && /^### Client / { exit }
		in_client && /^PublicKey/ { print $2; exit }
	' "/etc/wireguard/${SERVER_WG_NIC}.conf")
	if [[ -z ${CLIENT_PUB_KEY} ]]; then
		die "Could not identify the public key for ${CLIENT_NAME}; refusing unsafe revocation."
	fi

	wg set "${SERVER_WG_NIC}" peer "${CLIENT_PUB_KEY}" remove

	# remove [Peer] block matching $CLIENT_NAME
	sed -i "/^### Client ${CLIENT_NAME}\$/,/^$/d" "/etc/wireguard/${SERVER_WG_NIC}.conf"

	# restart wireguard to apply changes
	wg syncconf "${SERVER_WG_NIC}" <(wg-quick strip "${SERVER_WG_NIC}")

	if wg show "${SERVER_WG_NIC}" peers | grep -qxF "${CLIENT_PUB_KEY}"; then
		die "Peer ${CLIENT_NAME} is still present in the live WireGuard interface."
	fi
	if grep -qF "PublicKey = ${CLIENT_PUB_KEY}" "/etc/wireguard/${SERVER_WG_NIC}.conf"; then
		die "Peer ${CLIENT_NAME} is still present in the persistent WireGuard config."
	fi

	# remove generated client files after verified revocation
	HOME_DIR=$(getClientExportDir)
	rm -f "${HOME_DIR}/${SERVER_WG_NIC}-client-${CLIENT_NAME}.conf"
	rm -f "$(getHomeDirForClient "${CLIENT_NAME}")/${SERVER_WG_NIC}-client-${CLIENT_NAME}.conf"
}

function uninstallWg() {
	echo ""
	echo -e "\n${RED}WARNING: This will uninstall WireGuard and remove all the configuration files!${NC}"
	echo -e "${ORANGE}Please backup the /etc/wireguard directory if you want to keep your configuration files.\n${NC}"
	read -rp "Do you really want to remove WireGuard? [y/n]: " -e REMOVE
	REMOVE=${REMOVE:-n}
	if [[ $REMOVE == 'y' ]]; then
		checkOS

		if [[ ${OS} == 'alpine' ]]; then
			rc-service "wg-quick.${SERVER_WG_NIC}" stop
			rc-update del "wg-quick.${SERVER_WG_NIC}"
			unlink "/etc/init.d/wg-quick.${SERVER_WG_NIC}"
			rc-update del sysctl
		else
			systemctl stop "wg-quick@${SERVER_WG_NIC}"
			systemctl disable "wg-quick@${SERVER_WG_NIC}"
		fi

		if [[ ${OS} == 'ubuntu' ]] || [[ ${OS} == 'debian' ]]; then
			apt-get remove -y wireguard wireguard-tools qrencode
		elif [[ ${OS} == 'fedora' ]]; then
			dnf remove -y --noautoremove wireguard-tools qrencode
		elif [[ ${OS} == 'centos' ]] || [[ ${OS} == 'almalinux' ]] || [[ ${OS} == 'rocky' ]]; then
			yum remove -y --noautoremove wireguard-tools
			if [[ ${VERSION_ID} == 8* ]]; then
				yum remove --noautoremove kmod-wireguard qrencode
			fi
		elif [[ ${OS} == 'oracle' ]]; then
			yum remove --noautoremove wireguard-tools qrencode
		elif [[ ${OS} == 'arch' ]]; then
			pacman -Rs --noconfirm wireguard-tools qrencode
		elif [[ ${OS} == 'alpine' ]]; then
			(cd qrencode-4.1.1 || exit && make uninstall)
			rm -rf qrencode-* || exit
			apk del wireguard-tools libqrencode libqrencode-tools
		fi

		rm -rf /etc/wireguard
		rm -f /etc/sysctl.d/wg.conf

		if [[ ${OS} == 'alpine' ]]; then
			rc-service --quiet "wg-quick.${SERVER_WG_NIC}" status &>/dev/null
		else
			# Reload sysctl
			sysctl --system

			# Check if WireGuard is running
			systemctl is-active --quiet "wg-quick@${SERVER_WG_NIC}"
		fi
		WG_RUNNING=$?

		if [[ ${WG_RUNNING} -eq 0 ]]; then
			echo "WireGuard failed to uninstall properly."
			exit 1
		else
			echo "WireGuard uninstalled successfully."
			exit 0
		fi
	else
		echo ""
		echo "Removal aborted!"
	fi
}

function reinstallExistingWireGuard() {
	local conf="/etc/wireguard/$SERVER_WG_NIC.conf"
	local ipv4_cidr ipv6_cidr="" hook_args temp_conf temp_candidate

	[[ -f "$conf" ]] || die "Existing WireGuard config not found: $conf"
	[[ -f /etc/wireguard/params ]] || die "Existing WireGuard parameters are missing."

	ipv4_cidr="$(wireguardIPv4CIDR "$SERVER_WG_IPV4")"
	if [[ $IPV6_SUPPORT == "yes" ]]; then
		ipv6_cidr="$(wireguardIPv6CIDR "$SERVER_WG_IPV6")"
	fi
	hook_args="$ipv4_cidr"
	[[ -z $ipv6_cidr ]] || hook_args="$hook_args $ipv6_cidr"

	echo
	echo "Existing WireGuard installation detected."
	echo "Interface: $SERVER_WG_NIC"
	echo "Port:      $SERVER_PORT"
	echo "This operation restarts WireGuard and replaces firewall hooks."
	echo "Existing server keys, peer entries, addresses and client profiles are preserved."
	read -rp "Continue with in-place reinstall? [y/N] " confirm
	[[ $confirm =~ ^[Yy]$ ]] || { echo "Cancelled."; return 0; }

	# Correct permissions before invoking any existing hooks.
	chmod 700 /etc/wireguard
	chmod 600 "$conf" /etc/wireguard/params
	# Older helpers may share the configuration lock. Require an explicit
	# stop outside this lock before upgrading those installations.
	if ip link show dev "$SERVER_WG_NIC" >/dev/null 2>&1 &&
	   grep -Eq '^[[:space:]]*PostDown[[:space:]]*=.*wg-firewall[.]sh' "$conf" &&
	   ! grep -Fq '/run/wireguard-firewall-' "$WG_FIREWALL_HELPER_TARGET"; then
		die "Legacy firewall helper detected. Stop WireGuard outside the installer, then rerun option 1 (see README)."
	fi
	acquireWireGuardLock

	# Stop with the currently installed hooks so their normal PostDown cleanup runs.
	if [[ $OS == "alpine" ]]; then
		rc-service "wg-quick.$SERVER_WG_NIC" stop || die "Could not stop the existing WireGuard service."
	else
		systemctl stop "wg-quick@$SERVER_WG_NIC" || die "Could not stop the existing WireGuard service."
	fi

	temp_conf="$(mktemp "/etc/wireguard/.$SERVER_WG_NIC.conf.XXXXXX")"
	temp_candidate="$(mktemp "/etc/wireguard/.$SERVER_WG_NIC.candidate.XXXXXX")"
	cp -a "$conf" "$temp_conf"

	installWireGuardFirewallHelper

	# Replace only firewall-related hooks. Preserve peer sections and unrelated hooks.
	if ! awk \
		-v up="$WG_FIREWALL_HELPER_TARGET up $SERVER_WG_NIC $SERVER_PUB_NIC $SERVER_PORT $hook_args" \
		-v down="$WG_FIREWALL_HELPER_TARGET down $SERVER_WG_NIC $SERVER_PUB_NIC $SERVER_PORT $hook_args" '
		BEGIN { inserted=0 }
		{
			if ($0 ~ /^[[:space:]]*Post(Up|Down)[[:space:]]*=[[:space:]]*/) {
				line=$0
				sub(/^[[:space:]]*Post(Up|Down)[[:space:]]*=[[:space:]]*/, "", line)
				if (line ~ /^(iptables|ip6tables)([[:space:]]|$)/ ||
				    line ~ /^\/etc\/wireguard\/wg-firewall\.sh([[:space:]]|$)/) next
			}
			print
			if (!inserted && $0 ~ /^[[:space:]]*ListenPort[[:space:]]*=/) {
				print "PostUp = " up
				print "PostDown = " down
				inserted=1
			}
		}
		END { if (!inserted) exit 42 }
	' "$conf" >"$temp_candidate"; then
		cp -a "$temp_conf" "$conf"
		rm -f -- "$temp_conf" "$temp_candidate"
		echo "ERROR: could not safely update firewall hooks; restored the original config." >&2
		if [[ $OS == "alpine" ]]; then
			rc-service "wg-quick.$SERVER_WG_NIC" start || true
		else
			systemctl start "wg-quick@$SERVER_WG_NIC" || true
		fi
		return 1
	fi

	chown root:root "$temp_candidate"
	chmod 600 "$temp_candidate"
	mv -f -- "$temp_candidate" "$conf"

	if ! wg-quick strip "$SERVER_WG_NIC" >/dev/null; then
		cp -a "$temp_conf" "$conf"
		rm -f -- "$temp_conf"
		echo "ERROR: updated WireGuard config failed validation; original config restored." >&2
		if [[ $OS == "alpine" ]]; then
			rc-service "wg-quick.$SERVER_WG_NIC" start || true
		else
			systemctl start "wg-quick@$SERVER_WG_NIC" || true
		fi
		return 1
	fi

	if [[ $OS == "alpine" ]]; then
		rc-service "wg-quick.$SERVER_WG_NIC" start || die "WireGuard failed to start with the new firewall hooks. Inspect fail-closed guard rules and service logs."
		rc-service --quiet "wg-quick.$SERVER_WG_NIC" status || die "WireGuard service is not active after reinstall."
	else
		systemctl start "wg-quick@$SERVER_WG_NIC" || {
			echo "ERROR: WireGuard failed to start with the new firewall hooks." >&2
			echo "The new config and helper were retained; inspect fail-closed firewall guards and journalctl." >&2
			return 1
		}
		systemctl is-active --quiet "wg-quick@$SERVER_WG_NIC" || die "WireGuard service is not active after reinstall."
	fi

	wg show "$SERVER_WG_NIC" >/dev/null || die "WireGuard interface did not become available."
	rm -f -- "$temp_conf"
	ensureClientManagerConfig
	echo
	echo -e "$GREEN WireGuard and firewall implementation successfully reinstalled."
	echo "Existing peers and server keys were preserved."
	wg show "$SERVER_WG_NIC"
}

function manageMenu() {
	echo "Welcome to WireGuard-install!"
	echo "The git repository is available at: https://github.com/Miracle1223/WireGuardSetup"
	echo ""
	echo "It looks like WireGuard is already installed."
	echo ""
	echo "What do you want to do?"
	echo "   1) Reinstall/upgrade WireGuard and firewall (preserve existing peers)"
	echo "   2) Add a new user"
	echo "   3) List all users"
	echo "   4) Revoke existing user"
	echo "   5) Uninstall WireGuard"
	echo "   6) Exit"
	until [[ $MENU_OPTION =~ ^[1-6]$ ]]; do
		read -rp "Select an option [1-6]: " MENU_OPTION
	done
	case "$MENU_OPTION" in
	1) reinstallExistingWireGuard ;;
	2) newClient ;;
	3) listClients ;;
	4) revokeClient ;;
	5) uninstallWg ;;
	6) exit 0 ;;
	esac
}

# Check for root, virt, OS...
initialCheck

# Check if WireGuard is already installed and load params
if [[ -e /etc/wireguard/params ]]; then
	loadParams
	manageMenu
else
	installWireGuard
fi
