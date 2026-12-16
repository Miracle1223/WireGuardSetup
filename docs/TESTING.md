# Testing

## Tests Performed

The following checks were performed in this workspace on 2026-12-16:

```powershell
& 'C:\Program Files\Git\bin\bash.exe' -n wireguard-install.sh
& 'C:\Program Files\Git\bin\bash.exe' -n wg-client-manager.sh
& 'C:\Program Files\Git\bin\bash.exe' -n wireguard-firewall.sh
& 'C:\Program Files\Git\bin\bash.exe' -n openvpn-install.sh
shellcheck --version
```

All four Bash syntax checks completed successfully.

The Round 3 source review reproduced the guard-cleanup defect: before the fix,
both the temporary guard and permanent incoming denial used the exact
`-o wg0 -d 10.66.66.0/24 -j REJECT` rule specification, so repeated
`iptables -D ...` cleanup could delete both representations.

`shellcheck --version` failed because ShellCheck is not installed in this
workspace (`shellcheck` was not recognized as a command).

Static inspection also verified that:

- `wireguard-install.sh` no longer sources `/etc/wireguard/params`;
- new WireGuard installs no longer write `SERVER_PRIV_KEY` to `params`;
- `wg-client-manager.sh` no longer reads the client profile `[Peer] PublicKey`
  as the revocation key;
- encrypted archive creation no longer writes a plaintext tar file.
- `wg-client-manager.sh` no longer contains the obsolete remote installer
  fallback URL;
- `wireguard-firewall.sh` uses interface-specific active chain names and
  leaves fail-closed guard rejects installed if an `up` replacement fails;
- generated OpenVPN iptables policy no longer accepts all INPUT from `tun+`;
- generated OpenVPN and WireGuard policies include terminal rejects for
  unauthorized forwarded traffic toward VPN clients.

## Manager Local Configuration Checks

For the local manager configuration change:

- `bash -n wg-client-manager.sh` passed.
- The example config parsed successfully in Git Bash and execution reached the
  expected root-only precondition. This did not exercise client creation.
- `git check-ignore -v wg-client-manager.local.conf` confirmed the per-VPS file
  is ignored.

Creating a WireGuard profile with an interactive custom name still requires
verification on a Linux host with a running WireGuard interface.

## Tests Not Performed Here

This workspace is not a Linux VPS and does not provide root networking,
WireGuard kernel interfaces, OpenVPN services, iptables state, nftables,
firewalld, or isolated client namespaces. The following tests must be run in
staging VMs or network namespaces before production rollout:

The IPv4 guard and cleanup regression runner is
`bash tests/test-wireguard-firewall.sh`. It creates a separate network
namespace and uses real iptables rules there, with an iptables wrapper for
failure injection. It requires root plus permission to create network
namespaces. The current workspace could not execute it because network
namespace creation is denied and the current user lacks firewall
administration privileges. Do not treat syntax checks or rule-level assertions
as packet-level integration validation.

The client-to-client test in the runner verifies that initialization installs
the IPv4 forwarding-chain REJECT rule. Packet-level client isolation still
requires the two-client staging test below.

- Verify client-to-client ICMP/TCP/UDP isolation with two Linux client
  namespaces and the host `FORWARD` policy set to `ACCEPT`.
- Verify unsolicited incoming forwarding remains denied with host `FORWARD`
  policies set to both `ACCEPT` and `DROP`.
- Verify the permanent incoming denial remains after temporary guard cleanup.
- Place unrelated administrator rules in INPUT, FORWARD, and NAT; repeat
  helper `up`/`down` and verify those exact rules survive.
- Inject failure after guard activation and confirm guard rejects remain and
  helper reports failure.
- Verify client TCP/UDP internet egress and return traffic through the
  configured public interface and NAT.

- fresh WireGuard installation;
- existing installation migration;
- WireGuard client creation, replacement, and revocation;
- duplicate IPv4/IPv6 allocation prevention;
- concurrent manager runs;
- IPv4 internet egress;
- IPv6 egress or intentional IPv4-only behavior;
- DNS resolution;
- WireGuard-to-WireGuard isolation for ICMP, TCP, UDP, and other protocols;
- OpenVPN-to-OpenVPN isolation;
- WireGuard-to-OpenVPN isolation in both directions;
- VPN client ping to the server;
- unauthorized SSH/database/Docker/monitoring access prevention;
- private, link-local, ULA, and metadata endpoint blocking;
- firewall rule persistence after service restart and reboot;
- firewall cleanup on wg-quick shutdown;
- preservation of administrator SSH access;
- backup and restore;
- injected failure rollback.

## Suggested Staging Topology

Use one disposable VPS or local Linux VM with:

- one WireGuard server namespace;
- two WireGuard client namespaces;
- one OpenVPN client namespace when testing OpenVPN;
- a dummy private-network service;
- a dummy TCP and UDP listener on each client.

Record packet counters before and after each test:

```bash
sudo iptables -L INPUT -n -v --line-numbers
sudo iptables -L FORWARD -n -v --line-numbers
sudo iptables -t nat -L POSTROUTING -n -v
sudo ip6tables -L INPUT -n -v --line-numbers 2>/dev/null || true
sudo ip6tables -L FORWARD -n -v --line-numbers 2>/dev/null || true
```
