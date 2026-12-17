# network-probe

Temporary, read-only, anonymous network diagnostics.

## Operation

- Configure repository Actions secrets `TARGET_A`, `TARGET_B`, `TARGET_C` as DNS hostnames only. No credentials, schemes, ports or paths.
- The workflow uses a standard GitHub-hosted Linux runner. It runs every five minutes during the diagnostic window, and once on initial workflow publication. Manual dispatch is supported during that window.
- Window ends 2026-12-21 06:00 UTC. At or after that time the workflow stops measuring and attempts to disable itself. To repeat the experiment, review the cutoff and cron, then enable it again.
- Daily UTC JSONL files in `results/` contain one sanitized record per successful publication. No raw target DNS answers, IPs, hostnames, hashes, certificates, headers, body content or exception messages are saved. The control target is a generic public endpoint.
- Scheduled runs may be delayed or dropped. Actual observation timestamps and run IDs are stored; gaps must be treated as missing data, not successful checks.

## Interpretation

Each record contains system, Cloudflare, Google and Quad9 DNS A/AAAA status, latency, record count, minimum TTL, alias count and address-set agreement (boolean only). Direct queries to up to two discovered authoritative nameservers record whether a response is authoritative. Direct UDP DNS may be blocked by the runner; compare the control target.

TCP, verified TLS (with original SNI), and a single unauthenticated HTTPS GET / (with original Host) are measured separately for up to two system DNS addresses and two distinct alternative-resolver addresses per address family. Alternative DNS addresses are tested even when system DNS fails. Historical addresses are not stored, so a complete failure of all resolvers cannot be bypassed in a later run. A missing AAAA record is not a failure. IPv6 routing may be unavailable on the runner. HTTP 401/403 confirms an HTTP response, not backend health; 5xx likewise does not prove which component failed. Redirects are not followed. No assertion about MCP or WebSocket availability is made.

Public data reveals measurement timing and availability patterns, not guaranteed anonymity. Do not put secrets in commits, issues, workflow inputs, or logs. Only trusted repository writers should change code. This is not a general scanning service.
