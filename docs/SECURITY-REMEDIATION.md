# Security Remediation

## Implementation Plan

P0:

- Enforce WireGuard peer isolation and WireGuard/OpenVPN cross-isolation.
- Replace broad forwarding and NAT with scoped stateful policy.
- Block VPN client access to VPS services, private networks, link-local
  networks, and cloud metadata-style ranges by default.
- Fix WireGuard revocation and profile replacement.
- Stop customer-facing bulk credential distribution.

P1:

- Make IPv6 behavior explicit.
- Add locking, duplicate-address checks, atomic writes, and peer audit tooling.
- Improve file permissions and symlink handling.
- Stream encrypted archives without plaintext tar files.

P2:

- Require checksum verification for downloaded root installers.
- Standardize WireGuard preshared keys for new manager-created peers.
- Document operational hardening and test gaps.

## Finding Status

| ID | Status | Evidence |
|---|---|---|
| WG-01 | FIXED | `wireguard-firewall.sh` rejects `-o wg0` traffic from WireGuard clients and adds cross-VPN rejects for `tun+`. |
| WG-02 | FIXED | `wg-client-manager.sh` derives the client public key from `[Interface] PrivateKey`, removes the exact peer, syncs the live interface, and verifies absence. |
| WG-03 | FIXED | WireGuard INPUT policy allows VPN ping and configured exceptions, then rejects other VPN-originated local service access. |
| WG-04 | FIXED | WireGuard forwarding rejects RFC1918, carrier NAT, loopback, link-local, ULA, and IPv6 link-local destinations before internet egress. |
| WG-05 | FIXED | NAT is scoped to the WireGuard source subnet and public interface; return traffic is stateful; unsolicited forwarding to VPN clients is not broadly accepted. |
| WG-06 | PARTIALLY FIXED | The manager labels bulk archives as administrative only and streams tar into GPG. Historical sharing cannot be corrected by code. |
| WG-07 | PARTIALLY FIXED | New WireGuard installs can be dual-stack or IPv4-only; manager profiles include `::/0` only when server IPv6 exists. Client kill-switch behavior remains platform-specific. |
| WG-08 | PARTIALLY FIXED | Manager uses `flock`, checks live and persistent IP assignments, and writes config atomically. The legacy installer path is improved but not fully registry-based. |
| WG-09 | PARTIALLY FIXED | New installs use root-owned mode `700` directories and mode `600` files, avoid duplicate server private key storage in `params`, and refuse symlinked manager outputs. Existing deployments need migration cleanup. |
| WG-10 | FIXED | Manager archive creation streams tar output directly into GPG and publishes the encrypted file only after success. |
| WG-11 | PARTIALLY FIXED | The manager no longer downloads a fallback WireGuard installer. Local installer trust still depends on root-owned distribution controls and a complete reviewed checkout. |
| WG-12 | PARTIALLY FIXED | Manager exact-matches peer public keys and adds audit tooling. Full structured registry migration is deferred. |
| WG-13 | FIXED | WireGuard no longer emits the defective firewalld PostDown or IPv6 `/24` rich rule. The helper owns add/remove lifecycle for its chains. |
| WG-14 | PARTIALLY FIXED | WireGuard installer validates endpoints, interfaces, ports, IPv4, CIDR lists, and parses `params` as data. IPv6 validation remains syntax-level. |
| WG-15 | FIXED | New manager-created WireGuard peers now use unique preshared keys. |
| WG-16 | PARTIALLY FIXED | Documentation warns about QR/private profile exposure, bulk archives, kill switches, and operational controls. Abuse controls are operational, not script-enforced. |

## Round 2 Finding Status

| ID | Status | Evidence |
|---|---|---|
| R2-01 | FIXED | `wireguard-firewall.sh` now inserts WireGuard egress policy and cross-VPN rejects ahead of established return acceptance, and scopes return traffic to the configured public interface. |
| R2-02 | FIXED | WireGuard policy now installs terminal `-o <wg-iface> -d <vpn-cidr> REJECT` rules after stateful return rules, so later permissive FORWARD rules do not expose VPN clients. |
| R2-03 | PARTIALLY FIXED | `openvpn-install.sh` disables client-to-client mode, restricts VPN-originated INPUT to diagnostic ping, adds OpenVPN same-subnet denies, and adds WireGuard/OpenVPN cross-denies in generated iptables/nftables/firewalld policy. Backend runtime tests remain required. |
| R2-04 | PARTIALLY FIXED | Dual-stack profiles include IPv6 routes and firewall rules when IPv6 is enabled. IPv4-only profiles now warn that native IPv6 must be blocked on the client or replaced with a tested dual-stack profile. Client-platform IPv6 behavior was not tested here. |
| R2-05 | PARTIALLY FIXED | WireGuard firewall updates are serialized and install fail-closed guard rules before replacing policy. This avoids fail-open exposure but is not a true cross-table transaction. OpenVPN backend transactions still require staging verification. |
| R2-06 | FIXED | WireGuard chain names are derived from the interface (`WGF_<iface>`, `WGI_<iface>`, `WG6F_<iface>`, `WG6I_<iface>`), and legacy global chains are cleaned during migration. |
| R2-07 | PARTIALLY FIXED | Installer, manager, and WireGuard firewall helper share `/run/wireguard-<iface>.lock`; manager peer removal preserves unrelated comments and verifies live/persistent removal. Full registry-backed peer transactions remain deferred. |
| R2-08 | FIXED | `wg-client-manager.sh` no longer downloads the old pinned installer fallback. Missing local `wireguard-install.sh` or `wireguard-firewall.sh` fails safely. |
| R2-09 | PARTIALLY FIXED | Firewall CIDR validation now checks IPv4 octet ranges and IPv6 prefix ranges; installer client allocation rejects server/reserved IPv4 suffixes and invalid IPv6 suffixes. Full normalized live/persistent IP registry validation remains a staging gate. |

## Firewall Architecture

WireGuard uses custom iptables/ip6tables chains:

- `WGI_<interface>`
- `WGF_<interface>`
- `WG6I_<interface>`
- `WG6F_<interface>`

The helper removes stale copies of its own rules before adding rules. It does
not flush global tables or remove unrelated firewall policy. Allowed
administrator SSH access through the public interface is preserved because the
VPN INPUT deny rule matches only traffic entering the WireGuard interface from
the WireGuard source subnet.

During `up`, the helper first inserts temporary reject guards for managed VPN
INPUT and FORWARD traffic. If rule replacement fails, those guards remain in
place so managed VPN forwarding fails closed instead of falling through to a
permissive host policy.

## Deviations

Native firewalld/nftables policy ownership is not fully rewritten. The helper
uses iptables/ip6tables so it can work with iptables-nft on modern systems
without introducing a second complete firewall implementation. Production
firewalld/nftables hosts should be staged and audited before rollout.

## Round 3 Finding Status

| ID | Status | Evidence |
|---|---|---|
| R3-01 | FIXED | Temporary IPv4/IPv6 guards use dedicated chains (`WGG4_<iface>` / `WGG6_<iface>`), while permanent unsolicited incoming forwarding denials use unique iptables comment ownership. |
| R3-02 | FIXED | Temporary guard cleanup removes only guard-chain jumps and legacy exact guard rules; permanent comment-owned denials are removed independently during shutdown/replacement. |
| R3-03 | FIXED | Successful `up` verifies the permanent incoming forwarding denial and absence of temporary guard jumps/chains before reporting success. |
| R3-04 | PARTIALLY FIXED | Update failures leave guard chains installed in place. True cross-table/cross-address-family transactions remain dependent on staging, because iptables has no single atomic transaction spanning filter and NAT tables. |

The helper does not flush global firewall tables. Existing host rules are
preserved, while dedicated managed chains and comment-owned permanent rules
remain idempotent and interface-specific.
