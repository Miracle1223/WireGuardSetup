# Changelog

## Unreleased

- Retired legacy manager migration tools and manual migration guides; use interactive configuration and in-place reinstall.
- Documented fresh installation, upgrades, verification and recovery.
- Use /bin/bash for the firewall helper and correct reinstall permissions.
- Guard against restarting legacy firewall helpers while holding their shared lock.

- Scoped IPv4 WireGuard firewall cleanup to tagged helper-owned rules, preserved
  ambiguous legacy rules/chains for administrator review, and stopped flushing
  an active fail-closed guard chain during initialization.
- Fixed the fail-closed guard cleanup regression by separating temporary guard
  chains from the permanent, uniquely owned incoming-forwarding denial.
- Added post-install verification that the permanent IPv4/IPv6 incoming denial
  remains present and temporary guard rules are gone.
- Hardened WireGuard firewall rule ordering so managed egress restrictions and
  peer/cross-VPN denies precede established return acceptance.
- Added fail-closed WireGuard guard rules during firewall replacement and
  interface-specific WireGuard chain names.
- Added terminal WireGuard and OpenVPN forwarded-input denies for unauthorized
  traffic toward VPN clients.
- Restricted OpenVPN VPN-originated local server access to diagnostic ping and
  disabled client-to-client mode for the multi-customer profile.
- Removed the obsolete remote WireGuard installer fallback from the manager.
- Added shared WireGuard writer lock paths across installer, manager, and
  firewall helper operations.
- Added IPv4-only profile warnings for native IPv6 bypass risk.
- Added `wireguard-firewall.sh` with scoped INPUT, FORWARD, and NAT policy for
  WireGuard.
- Added server-side WireGuard peer isolation and WireGuard/OpenVPN cross-VPN
  isolation.
- Blocked VPN-originated access to protected private, link-local, loopback, and
  carrier NAT ranges by default.
- Replaced executable WireGuard `params` loading with a data parser.
- Stopped writing the server private key to new WireGuard `params` files.
- Added IPv4-only WireGuard install mode and conditional IPv6 profile routes.
- Fixed WireGuard manager revocation to derive the client public key from the
  client private key.
- Added live and persistent peer removal verification.
- Added file locking, duplicate address checks against live and persistent
  WireGuard state, and atomic WireGuard config/profile writes in the manager.
- Added manager-created WireGuard preshared keys for consistency with the
  installer.
- Added a read-only WireGuard peer audit option.
- Hardened encrypted archive creation by streaming tar output directly into GPG.
- Required checksum verification before running a downloaded fallback
  WireGuard installer.
- Added security, migration, remediation, and testing documentation.
