# WireGuardSetup — Security Review, Round 2

**Date:** 2026-12-16  
**Repository:** https://github.com/Miracle1223/WireGuardSetup  
**Baseline:** WireGuard-Security-Review.md  
**Scope:** Follow-up static review of the master branch described in the preceding audit. No commit SHA was recorded; verify all findings against the current checkout before implementing. Line references are approximate historical anchors, not verified against a fresh checkout.

## Executive summary

The first remediation round substantially improved the architecture: a dedicated firewall helper, corrected client public-key derivation, scoped NAT, safer configuration parsing, atomic file replacement and PSKs for newly generated manager profiles were reported. However, remaining firewall ordering, default-policy dependence, OpenVPN local access, IPv6 privacy and failure recovery issues prevent a production-readiness conclusion. Prioritize enforcement and regression tests over additional architectural changes.

Severity assumes independent, potentially untrusted customers. P0 is a release blocker; P1 is important hardening. Findings below are carried forward from the preceding static review, not newly reproduced exploits. Deployment-dependent risks are explicitly identified.

## Findings

### R2-01 — Forwarding rule ordering bypass (High / P0)
**Location:** `wireguard-firewall.sh`, approximately lines 146–166.

**Observation:** The established/related return rule was reported above the WireGuard forwarding policy. If its match is broader than the intended WAN ingress, existing tracked flows can bypass isolation or destination restrictions. This matters particularly during migration from permissive rules.

**Remediation:** Evaluate VPN-to-VPN and forbidden-destination restrictions before any broad state acceptance. Scope return acceptance to the expected WAN ingress, VPN egress and address family. Check the complete effective ruleset, including other VPN protocols and host firewall hooks. Do not globally flush conntrack.

**Acceptance:** New and pre-existing TCP/UDP flows between peers fail in both directions after applying the policy; ordinary established internet responses continue; equivalent IPv6 tests pass when supported.

### R2-02 — Missing terminal inbound forwarding denial (High / P0)
**Location:** `wireguard-firewall.sh`, forwarding policy.

**Observation:** Established return traffic is allowed, but the prior review found no explicit denial for remaining forwarded traffic toward VPN clients. Exposure depends on routing, DNAT and other firewall rules; NAT alone is not an inbound security policy.

**Remediation:** Enforce an explicit terminal denial for unauthorized traffic entering or leaving managed VPN interfaces. Permit only intended outbound internet flows and stateful responses. Preserve unrelated host forwarding.

**Acceptance:** With host FORWARD policy ACCEPT and a permissive later rule, routed unsolicited WAN-to-client traffic is still denied; legitimate responses succeed. Test with actual routes in the isolated environment.

### R2-03 — OpenVPN local-service and cross-protocol access (High / P0)
**Location:** `openvpn-install.sh`, approximately lines 3733 and 3774; inspect all backend branches.

**Observation:** Prior review identified broad local INPUT acceptance from OpenVPN subnets. Actual service exposure depends on listening sockets and effective firewall. OpenVPN client-to-client behavior and cross-protocol ordering require independent verification.

**Remediation:** Apply a common policy to both protocols. Restrict local input by ingress interface and authorized service; permit diagnostic ping to the VPN server as intended. Block private infrastructure and cross-VPN forwarding. Check OpenVPN internal client-to-client forwarding, which can bypass kernel firewall enforcement; disable it where isolation is required. Preserve public administrator SSH.

**Acceptance:** Two clients per protocol cannot communicate using ICMP, TCP or UDP, including across protocols; local test services are unreachable via VPN and administrator SSH remains reachable through its authorized interface. Repeat for every claimed supported backend.

### R2-04 — IPv6 bypass in IPv4-only mode (High / P0)
**Location:** `wg-client-manager.sh`, approximately lines 547–556; installer and OpenVPN profile generation.

**Observation:** IPv4-only profiles were reported to route only 0.0.0.0/0. Native IPv6 may bypass the tunnel. This is a privacy risk, not evidence of a leak on every platform.

**Remediation:** Define explicit dual-stack and IPv4-only modes. In dual-stack mode assign valid unique IPv6 addresses, route and filter IPv6, and verify egress. In IPv4-only mode provide a supported, tested client-side IPv6 blocking mechanism or clearly document required platform settings and limitations. Server firewall rules cannot block traffic that never enters the tunnel. Do not claim a universal kill switch based solely on AllowedIPs. Explain whether existing profiles need replacement and distinguish connected-state leak prevention from disconnect protection.

**Acceptance:** On each supported client platform with native IPv6, demonstrate that connected traffic either exits through the VPN or is blocked; verify DNS behavior and document unsupported platforms. Do not silently break IPv4 connectivity.

### R2-05 — Non-atomic firewall replacement (Medium / P1; P0 if failure exposes clients)
**Location:** `wireguard-firewall.sh`, approximately lines 246–253.

**Observation:** Removing old protection before installing replacement can create a gap or leave partial rules after an error.

**Remediation:** Validate and stage replacement policy before activation; use backend-appropriate transactions or guarded transitions. Serialize updates and preserve unrelated rules. If a transaction cannot span all tables or address families, document the limitation and maintain a fail-closed guard. Roll back on failure; never globally flush tables.

**Acceptance:** Inject failures during apply, reload and cleanup; isolation remains enforced or managed forwarding fails closed. Repeated apply is idempotent; unrelated rules and SSH remain intact.

### R2-06 — Shared firewall chain names (Medium / P1)
**Location:** `wireguard-firewall.sh`, chain definitions and cleanup.

**Observation:** Fixed chain names may cause interfaces to overwrite or remove each other's policy. This is conditional on multi-interface operation.

**Remediation:** Use deterministic interface-specific chain names within backend length constraints, with ownership checks; alternatively explicitly reject unsupported multi-interface operation before changing state.

**Acceptance:** Starting/stopping one interface does not affect another, or the unsupported configuration is rejected without side effects.

### R2-07 — Incomplete peer operation transactions (Medium / P1; revocation failure is P0)
**Location:** `wg-client-manager.sh`, add, overwrite, revoke and peer parsing functions; installer equivalents.

**Observation:** Atomic file replacement does not make persistent config, live interface and profile publication one transaction. The earlier review also flagged possible loss of adjacent peer comments. Confirm against current code.

**Remediation:** Lock all writers using a common lock, validate candidate config, stage profile securely, apply and verify live/persistent state, then publish. Define recovery for interruptions and partial failures. Revocation must fail closed: do not silently restore revoked credentials merely to achieve rollback. Keep recoverable metadata, match exact peer keys and preserve unrelated blocks/comments. Never remove unknown peers automatically.

**Acceptance:** Inject failures at each step, including live apply and file publication. No silent success, duplicate IPs or unauthorized orphaned peers. Revoked keys cannot reconnect after restart. Adjacent peer metadata remains intact. Test simultaneous installer and manager operations.

### R2-08 — Outdated installer fallback (Medium / P1)
**Location:** `wg-client-manager.sh`, approximately line 30.

**Observation:** Fallback URL was reported to reference pre-remediation commit `e9f9caebfc8321f67b7f14e0a40d2e3643c716dd`. Hash verification authenticates expected bytes, not their security. The updated installer also requires the firewall helper.

**Remediation:** Remove the obsolete fallback or distribute a complete versioned bundle with independently trusted integrity metadata. Verify all required components before executing as root; fail safely if missing or mismatched. Avoid mutable branch downloads.

**Acceptance:** Missing local dependencies, mismatched hashes and incomplete bundles fail without installing a legacy or partially protected server. Test offline/local install and supported remote installation if retained.

### R2-09 — Address validation and allocation (Medium / P1)
**Location:** `wireguard-install.sh`, approximately lines 517–546; manager allocation.

**Observation:** Prior review identified incomplete reserved-address and IPv6 normalization checks.

**Remediation:** Use a reliable IP parser, e.g. Python ipaddress if available as a declared dependency. Validate subnet membership, server address exclusion, IPv4 network/broadcast exclusion where applicable, unique normalized IPv6 addresses, and overlap with existing peers/routes. Allocate under lock and check live and persistent state.

**Acceptance:** Reject malformed, duplicate, out-of-subnet and reserved assignments; equivalent IPv6 spellings cannot allocate duplicate addresses; preserve existing valid allocations.

## First-round regression requirements

Recheck corrected public-key derivation, scoped NAT, local service protection, private destination filtering, parameter parsing without shell execution, restrictive permissions, PSK handling, individual exports and administrative archive cleanup. Do not assume earlier fixes are complete merely because a remediation document says so. Do not require PSKs for legacy clients without a coordinated migration. Review IPv6 ULA/link-local and provider-specific metadata endpoints; permit only explicit exceptions. Ensure filtering applies regardless of customer source subnet where authenticated VPN ingress is the relevant boundary.

## Target policy

| Flow | Expected result |
|---|---|
| VPN client to public internet | Allow |
| Internet response to authorized client flow | Allow |
| Unsolicited forwarded traffic to client | Deny |
| WireGuard to WireGuard | Deny |
| OpenVPN to OpenVPN | Deny |
| WireGuard to OpenVPN and reverse | Deny |
| VPN client to server diagnostic ping | Allow |
| VPN client to other local services | Deny unless explicitly authorized |
| VPN client to private infrastructure/metadata | Deny unless explicitly authorized |
| Authorized administrator SSH | Preserve |

## Release gates and test matrix

Use a disposable Linux VM with console access or isolated network namespaces. Record commit SHA, OS, kernel, firewall backend, exact commands, expected/actual outcomes and sanitized evidence. Never run destructive tests on production.

| Test | Required evidence |
|---|---|
| Syntax and ShellCheck | Actual output for all shell scripts; explain suppressions |
| Fresh installation | Services active, intended rules installed, valid profiles |
| Legacy migration | Existing keys, addresses, ports and profiles preserved |
| Isolation | Both directions, ICMP/TCP/UDP, new and existing flows, both families |
| Default ACCEPT and competing rules | No policy bypass; verify effective rule order |
| Internet and DNS | Successful egress and replies, expected public IP |
| IPv6 privacy | Native IPv6 client tests for supported platforms |
| Revocation and overwrite | Old credentials rejected live and after restart |
| Concurrent writers | No duplicate allocations or lost updates |
| Failure injection | Safe recovery, no fail-open window or false success |
| Lifecycle | Repeat apply, restart, stop, cleanup, multi-interface behavior |
| Credential handling | Permissions, export isolation, no secrets in logs/temp files |
| Performance | Comparable baseline/updated throughput, latency and CPU under load |

All tests above are **not independently executed in this review**. Repository documentation reportedly recorded syntax checks only; obtain actual evidence before marking any gate passed.

## Deployment and rollback

1. Freeze the reviewed commit and inventory live firewall backends, interfaces, routes and peer mappings without printing private keys.
2. Back up configuration and firewall state securely; ensure out-of-band console access and a tested rollback path.
3. Test a fresh installation and a representative legacy migration in staging.
4. Resolve P0 findings and any P1 finding that can produce fail-open behavior; explicitly document accepted residual risks.
5. Deploy to one canary VPS during an approved window; verify SSH, isolation, egress, revocation and IPv6 policy.
6. Roll out gradually only after approval. Rollback must not reauthorize revoked clients or silently restore insecure forwarding; if necessary suspend managed VPN forwarding pending recovery.

## Limitations

This document consolidates the preceding follow-up audit; no fresh GitHub fetch, full OpenVPN audit, live VPS inspection, code execution or integration testing was performed while preparing it. Historical line references and observations must be revalidated against the current commit. No repository or server changes were made. Production readiness remains unverified.
