# Changelog

## Unreleased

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
