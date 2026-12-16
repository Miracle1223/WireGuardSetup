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
| WG-11 | PARTIALLY FIXED | Downloaded fallback WireGuard installers require `INSTALLER_SHA256`. Local installer trust still depends on root-owned distribution controls. |
| WG-12 | PARTIALLY FIXED | Manager exact-matches peer public keys and adds audit tooling. Full structured registry migration is deferred. |
| WG-13 | FIXED | WireGuard no longer emits the defective firewalld PostDown or IPv6 `/24` rich rule. The helper owns add/remove lifecycle for its chains. |
| WG-14 | PARTIALLY FIXED | WireGuard installer validates endpoints, interfaces, ports, IPv4, CIDR lists, and parses `params` as data. IPv6 validation remains syntax-level. |
| WG-15 | FIXED | New manager-created WireGuard peers now use unique preshared keys. |
| WG-16 | PARTIALLY FIXED | Documentation warns about QR/private profile exposure, bulk archives, kill switches, and operational controls. Abuse controls are operational, not script-enforced. |

## Firewall Architecture

WireGuard uses custom iptables/ip6tables chains:

- `WG_INSTALL_INPUT`
- `WG_INSTALL_FORWARD`
- `WG_INSTALL6_INPUT`
- `WG_INSTALL6_FORWARD`

The helper removes stale copies of its own rules before adding rules. It does
not flush global tables or remove unrelated firewall policy. Allowed
administrator SSH access through the public interface is preserved because the
VPN INPUT deny rule matches only traffic entering the WireGuard interface from
the WireGuard source subnet.

## Deviations

Native firewalld/nftables policy ownership is not fully rewritten. The helper
uses iptables/ip6tables so it can work with iptables-nft on modern systems
without introducing a second complete firewall implementation. Production
firewalld/nftables hosts should be staged and audited before rollout.
