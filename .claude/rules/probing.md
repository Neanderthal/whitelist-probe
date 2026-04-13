# Probing

## Tether-aware budgets

Linux → Android WiFi hotspot (NAT) → carrier CGNAT → internet. Two NAT layers,
each with conntrack limits. Android hotspots commonly hold 4k-16k states.

Defaults — **never exceed without explicit user flag**:

| Knob | Default | Rationale |
|---|---|---|
| `rate.qps` | 30 | Sustainable without filling phone conntrack |
| `rate.concurrent` | 50 | Upper bound on in-flight sockets |
| `rate.jitter_ms` | 50 | Break linear timing |
| `timeouts.tcp_connect` | 3 s | Short — don't hoard NAT states |
| `timeouts.dns_query` | 5 s | Carrier DNS can be slow under load |
| `budget.warn_mb` | 500 | Soft warning |
| `budget.halt_mb` | 1000 | Hard stop |

## Probe primitives

- **TCP connect (`tcp_connect`)**: async `loop.create_connection` to
  `(ip, port)`. Verdicts:
  - `open` → SYN-ACK received
  - `closed` → RST / `ConnectionRefusedError` (target reachable, port closed)
  - `filtered` → timeout or silent drop (distinguishes whitelist-block)
  - `error` → host unreachable / network error
- **TLS handshake (`tls_handshake`)**: open TCP, send ClientHello with given
  SNI, wait for ServerHello or alert. Distinguishes L7 SNI filtering.
- **DNS (`dns_query`)**: via `aiodns`, target a specific resolver. Records
  `rcode`, answer set, CNAME chain.
- **TCP traceroute (`traceroute_tcp`)**: prefers scapy if `cap_net_raw` is
  available; falls back to shelling out to `mtr --report-json -T -P 443`.

## Calibration

Before any large scan, run calibration: replay ~100 known-allowed and ~100
known-blocked targets under tight conditions, record latencies, RST TTLs, and
hop where traffic dies. Store as a `CalibrationProfile` that later probes
consult to distinguish `closed` (endpoint-side RST) from `filtered`
(filter-side RST or silent drop).

## Reserved ranges

Always skip RFC1918, RFC6598 (carrier CGNAT), loopback, link-local, multicast,
and bogons. Scanning these is wasted budget and can trip inspection heuristics.
See `safety.SKIP_NETWORKS` for the list.

## Port choice

Default port for reachability probes is **443** (most whitelists target HTTPS
first). Port 80 is used as a fallback when 443 gave no RST and we suspect the
host serves HTTP only. Do not probe other ports — not worth the risk on a
monitored uplink.

## IPv6

Many mobile carriers dual-stack with NAT64/464XLAT. Whitelist may be
IPv4-only. Phase 0 repeats a small subset over IPv6; if IPv6 is reachable to
otherwise-blocked targets, set `filter_model = "ipv6_bypass"` and recommend
using IPv6 routing rather than probing further.

## Anti-patterns

- Do not probe contiguous /24 sweeps — breaks scan-detection immediately.
- Do not retry failed probes more than once — exacerbates conntrack pressure.
- Do not shell out to nmap or masscan — their rate control is unsuitable for a
  mobile uplink and their fingerprint is obvious to a carrier IDS.
