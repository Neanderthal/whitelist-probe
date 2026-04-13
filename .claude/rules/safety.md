# Safety

## Data cap

Mobile data is billed and capped. Every probe has a byte cost; the
`safety.ByteBudget` tracks it cumulatively. Default halt at 1 GB — set
lower via `--budget-mb` when testing.

Rough accounting per probe:
- TCP connect: ~120 bytes (SYN + SYN-ACK + RST or ACK + FIN)
- TLS handshake (aborted): ~4 KB (ClientHello + ServerHello + cert)
- DNS query: ~200 bytes

A full Phase 1a scan of 300k IPs costs roughly 40 MB for TCP plus up to 1 GB
if it escalates to TLS handshakes everywhere. The defaults and the
adaptive-bisection strategy keep typical runs under 500 MB.

## SIGINT behavior

`Ctrl-C` triggers:
1. Cancel in-flight probes (they were timing out anyway).
2. Flush the current checkpoint to SQLite.
3. Write a partial `reports/phase*-partial.{json,md}`.
4. Exit 130.

Re-running the same `scan` command resumes from the checkpoint.

## Carrier scan detection

Mobile carriers flag SIMs for port scanning much faster than fixed-line ISPs.
Mitigations baked in by default:
- Randomize destination order (never linear sweep).
- Jitter inter-probe delays.
- Rotate source ports via new sockets each time.
- Adaptive bisection means we touch ~1 IP per /24 on average, not many.
- Do not sweep contiguous blocks.

If you suspect flagging (sudden rise in `filtered` verdicts against
previously-reachable IPs), stop and wait 24 h before resuming.

## Stealth mode (`--stealth`)

When the upstream actively profiles traffic, activate `--stealth`. This is
not cryptographic evasion — it trades throughput for a traffic shape
indistinguishable from casual browsing:

- Rate drop: 5 qps / 10 concurrent (default: 30 / 50).
- Probe style switch: bare TCP-connect → TLS + realistic HTTP GET with
  browser UA + graceful close. Generates normal ACK ratios and
  non-empty payload.
- Session windowing: 15-min work / 30-60 min random idle, repeating.
- Ports restricted to 443 only.
- Jitter doubled to 200 ms.

Costs: ~5-10× wall-clock slowdown and ~5× data per probe.

Do not rely on `--stealth` to defeat a determined adversary. It defeats
rate-based and volume-based heuristics, not deep TLS fingerprinting. For
the latter, add a shell-out to `curl-impersonate` as a future
enhancement.

## Legal notes

Scanning random IPs from a consumer mobile connection likely violates your
carrier ToS. In most jurisdictions sending unsolicited SYNs is not itself a
criminal act, but aggressive or persistent probing can be. Keep runs
bounded, publish nothing identifying, and stop if any network infrastructure
owner asks.

## Reserved networks (never probed)

- `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC1918)
- `100.64.0.0/10` (RFC6598 CGNAT)
- `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`
- `0.0.0.0/8`, `192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`
- IPv6: `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`

Enforced in `safety.is_probeable()`.

## Credentials

No credentials are stored. Corpus downloads are public. Cloud range JSONs are
public. Session reuse from other `automation/*` projects is **not** done here.
