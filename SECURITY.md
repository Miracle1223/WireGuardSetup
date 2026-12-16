# Security Policy

## Supported Use

These scripts are intended for Linux VPS servers running WireGuard and/or
OpenVPN for independent users. Treat all VPN clients as untrusted unless an
administrator explicitly documents otherwise.

## Reporting Issues

Do not include private keys, preshared keys, passwords, full client profiles,
or unredacted `wg showconf` output in reports. Provide sanitized command
output, affected script versions, operating system, firewall backend, and the
steps needed to reproduce the issue.

## Default Policy

- WireGuard clients are isolated from other WireGuard clients.
- OpenVPN clients are isolated unless `--client-to-client` is deliberately used.
- WireGuard and OpenVPN clients are blocked from reaching each other.
- VPN-originated access to SSH, databases, Docker APIs, monitoring services,
  private networks, link-local networks, and cloud metadata endpoints is denied
  by default.
- VPN clients may ping the VPN server for troubleshooting.
- Client internet egress remains allowed through the configured public
  interface.

## Credential Handling

- Deliver one profile per customer or device.
- Never send a bulk archive to a customer.
- Store generated profiles only in root-owned mode `700` directories with
  mode `600` profile files.
- Revoke the old peer before replacing a WireGuard profile.
- After revocation, verify both live `wg show <iface> peers` and persistent
  `/etc/wireguard/<iface>.conf`.

## Known Limits

Firewall policy is implemented with iptables/ip6tables commands. Systems using
firewalld or nftables can run iptables-nft compatibility commands, but native
firewalld/nftables ownership should be reviewed in staging before production
rollout.

Client-side kill-switch behavior is platform-specific. The server prevents
forwarded IPv6 leaks only for traffic that enters the VPN interface; client
devices may still need local kill-switch controls.
