# Architecture

## Overview

A Python 3.13 package with phase-based CLI. No daemon, no network listener;
every command is a single async run writing to SQLite + markdown/JSON reports.

Three operational phases, each independently runnable:

- **Phase 0 — characterize**: identifies the *filter model* (L3 / SNI / DNS /
  mixed) and the *filter location* (phone / carrier edge / carrier core /
  upstream) with ~100 cheap probes.
- **Phase 1 — scan**: picks the correct reconstruction strategy from Phase 0:
  - 1a `scan_l3` — Patricia-trie Bayesian reconstruction of IP-range whitelist
  - 1b `scan_sni` — SNI enumeration against reachable anchor IPs
  - 1c `scan_dns` — carrier-vs-public DNS resolver diff
- **Aggregate — report**: merges all phase outputs into `whitelist-report.md`.

## Data flow

```
config.toml ─┐
             ├─► safety.RateLimiter ──► probe.* primitives ──► storage.Db (SQLite)
corpus.load ─┘                                                       │
                                                                     ▼
                                 Phase 0/1 drivers ──► reports/*.json
                                                           │
                                                           ▼
                                                  report.render ──► whitelist-report.md
```

## Module responsibilities

| Module | Responsibility |
|---|---|
| `cli.py` | argparse dispatch for subcommands |
| `config.py` | load `config.toml` → typed dataclass |
| `safety.py` | rate limiter, byte budget, SIGINT handler, reserved-IP filter |
| `storage.py` | SQLite schema + run/probe/prefix/checkpoint helpers |
| `probe.py` | async primitives: `tcp_connect`, `tls_handshake`, `dns_query`, `traceroute_tcp` |
| `calibrate.py` | learn a probe-outcome classifier from known allowed/blocked targets |
| `corpus.py` | Umbrella top-1M fetch, cloud-range fetchers, bulk DNS resolve, prefix sampling |
| `characterize.py` | Phase 0 driver |
| `trie.py` | Patricia trie + Beta-Binomial posterior + adaptive bisection + coalesce + SPRT |
| `scan_l3.py` | Phase 1a driver |
| `scan_sni.py` | Phase 1b driver |
| `scan_dns.py` | Phase 1c driver |
| `report.py` | markdown + JSON report rendering |

## Bayesian prefix reconstruction

For each candidate prefix we maintain a Beta(α, β) posterior on P(whitelisted),
updated by Binomial evidence from K=3 initial probes. Prior is ASN-category
dependent (see `trie.py`).

- Posterior ≥ `accept_threshold` (default 0.75): accept prefix as whitelisted.
- Posterior ≤ `reject_threshold` (default 0.25): reject (with SPRT re-probe for
  confidence later).
- Otherwise: **bisect** — split prefix into two /+1 halves, probe each with K
  fresh samples, recurse. Stops at `max_bisect_depth` (default /29).
- After the probe budget is exhausted, a bottom-up **coalescing** walk merges
  any pair of accepted siblings into their parent.

This gives an O(log(prefix_size)) probe cost per whitelisted block and avoids
uniform scanning.

## Resumability

Every scan is a `run_id` in `runs` table. SQLite checkpoint every 1000 probes.
Re-running the same command resumes pending work from the last incomplete run.
SIGINT flushes state and writes a partial report.

## Filter model & location classification

Phase 0 emits a verdict struct:

```python
{
  "filter_model": "L3" | "SNI" | "DNS" | "mixed" | "ipv6_bypass" | "none",
  "filter_location": "phone" | "carrier_edge" | "carrier_core" | "upstream" | "unknown",
  "carrier": {"asn": int, "name": str, "public_ip": str},
  "recommended_phase1": "l3" | "sni" | "dns" | "all",
  "confidence": float,
  "evidence": {...},
}
```

`scan` without `--mode` reads `recommended_phase1` from the latest Phase 0
run and dispatches accordingly.
