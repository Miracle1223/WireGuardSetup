# Coding agent prompt — WireGuardSetup security remediation, round 2

## Inputs and objective

Repository: https://github.com/Miracle1223/WireGuardSetup

Read `WireGuard-Security-Review.md` (original baseline) and `WireGuard-Security-Review-Round-2.md` (remaining findings). The repository has already undergone a first remediation round. Fix remaining verified defects without undoing working improvements or undertaking unrelated rewrites. Treat customers as mutually untrusted. Preserve high-performance internet egress and existing customer connectivity wherever compatible with security.

## Phase 1 — Verify and plan

Inspect the current checkout, record branch and commit SHA, and inspect all shell scripts, security documentation, tests and migration tooling. Verify every R2 finding independently; historical line numbers may have shifted. Trace actual firewall hook order and backend behavior, not merely the presence of rules. Identify first-round regressions and additional release blockers. Provide a concise finding-by-finding implementation plan with affected files and acceptance tests. Proceed with repository-local fixes after planning; stop for clarification if a material policy choice or destructive operation is required.

## Phase 2 — Release blockers

- R2-01: Ensure isolation and destination restrictions precede broad state acceptance; scope established return traffic to intended ingress/egress. Test pre-existing tracked flows.
- R2-02: Explicitly deny unauthorized forwarded traffic to and from VPN interfaces even with default ACCEPT and competing permissive rules. Preserve unrelated forwarding.
- R2-03: Enforce WireGuard/OpenVPN same-protocol and cross-protocol isolation, local service restrictions and private/metadata network protection. Check OpenVPN internal forwarding and every supported firewall backend. Allow diagnostic server ping and preserve authorized public SSH.
- R2-04: Implement a consistent IPv6 policy. Dual-stack must actually route/filter IPv6; IPv4-only must have a tested client-side leak prevention approach or clearly documented required settings and unsupported platforms. Do not claim server rules can prevent traffic outside the tunnel. Distinguish connected-state protection from disconnect kill switch behavior.
- Ensure revocation cannot falsely report success or leave revoked credentials active. Treat fail-open behavior in any remaining finding as P0.

## Phase 3 — Reliability and hardening

- R2-05: Stage and validate firewall updates; use transactions or fail-closed transitions with rollback. Preserve unrelated firewall rules. Never flush global tables or conntrack.
- R2-06: Use interface-specific owned chains or explicitly enforce single-interface operation before modifying state.
- R2-07: Use common locking for all writers, secure staged files, exact peer matching, atomic replacement and verified live/persistent state. Handle interruptions and partial failures. Preserve peer comments and never automatically remove unknown peers. Revocation recovery must not reauthorize revoked credentials.
- R2-08: Remove the outdated pinned installer fallback or replace it with a complete versioned, integrity-verified bundle including required helpers. Fail safely on missing dependencies or verification failure.
- R2-09: Validate and normalize IP addresses, subnet membership, reserved/server addresses and overlaps. Prevent duplicate allocations across live and persistent state.

Recheck first-round fixes, including scoped NAT, correct client public-key derivation, secure parameter parsing, PSK compatibility, file permissions, archive cleanup and per-customer credential distribution. Preserve correct implementations.

## Non-negotiable compatibility and safety constraints

Do not change production VPS servers, deploy, push, merge or modify the default branch automatically. Work on a separate branch such as `security/hardening-round-2` if branch creation is available. Preserve existing server/client keys, PSKs, IPs, ports, names and profiles unless a specific security requirement makes a change unavoidable. Document any required client action. Do not revoke unknown peers without explicit administrator approval. Do not disable host firewalls, flush unrelated rules or jeopardize administrator SSH. Keep secrets out of output, logs, tests and commits. Avoid unrelated DNS, MTU, congestion-control or bandwidth changes. Use efficient kernel firewall enforcement, not deep packet inspection or unnecessary userspace processing.

Support the firewall backends and operating systems the repository actually claims to support; explicitly document unsupported combinations rather than pretending they work. Prefer small, reviewable changes and minimal dependencies.

## Phase 4 — Tests

Run Bash syntax checks and ShellCheck for all scripts. Add regression tests for each confirmed finding. Use disposable Linux VMs or isolated network namespaces for networking tests; never use production. Include fresh installation, legacy migration, both protocols, IPv4/IPv6, DNS, public egress, server ping, local/private/metadata access denial, same/cross-protocol isolation (ICMP/TCP/UDP in both directions), existing tracked flows, unsolicited inbound forwarding with default ACCEPT, competing firewall rules, revocation after restart, concurrent writers, failure injection, firewall lifecycle and multi-interface behavior. Test credential export permissions and cleanup. Compare throughput, latency and CPU with the prior version under comparable conditions if the environment permits.

For each test record exact command, environment, expected outcome, actual outcome and sanitized evidence. Mark unexecuted tests NOT RUN and explain why. Static analysis is not a substitute for runtime firewall or client-platform testing. Do not claim production readiness when release gates remain untested.

## Phase 5 — Documentation and migration

Update existing README, SECURITY, CHANGELOG, remediation, migration and testing documentation as appropriate; avoid redundant documents. Describe the effective firewall policy, supported backends, IPv6 modes, client compatibility, credential handling, migration prerequisites, dry-run/inventory checks, backups, administrator confirmation, console access, canary deployment, verification and rollback. Rollback must not restore revoked access or silently expose customers; document safe service suspension if required.

## Final deliverables

Return a concise summary and a table covering R2-01 through R2-09 plus first-round regressions and new findings. For each provide status (FIXED, PARTIALLY FIXED, ALREADY RESOLVED, NOT APPLICABLE, or DEFERRED), source file/function references, implementation rationale, test evidence and remaining risks. List changed files, commit/branch information, actual test results, compatibility and expected performance impact, migration steps, rollback steps, and any decisions requiring administrator approval. Clearly distinguish measured performance from estimates.

Do not declare success simply because code compiles or syntax checks pass. The goal is a demonstrably isolated, maintainable, secure VPN service with safe upgrades and no unnecessary disruption to existing customers.
