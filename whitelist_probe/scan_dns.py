from __future__ import annotations

import asyncio
import json
from dataclasses import asdict, dataclass, field

from whitelist_probe.config import Config
from whitelist_probe.corpus import fetch_umbrella
from whitelist_probe.probe import dns_query
from whitelist_probe.safety import ByteBudget, RateGate, RateLimiter, ShutdownFlag
from whitelist_probe.storage import Db


@dataclass(slots=True)
class DnsScanResult:
    run_id: str
    per_domain: dict[str, str] = field(default_factory=dict)   # domain → classification
    counts: dict[str, int] = field(default_factory=dict)
    samples: dict[str, list[dict]] = field(default_factory=dict)  # classification → examples
    stats: dict = field(default_factory=dict)
    truncated: bool = False


def _detect_carrier_resolver(fallback: str) -> str:
    try:
        from pathlib import Path

        text = Path("/etc/resolv.conf").read_text()
    except OSError:
        return fallback
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("nameserver "):
            ns = line.split(None, 1)[1].strip()
            if ns and not ns.startswith("127.") and ns != "::1":
                return ns
    return fallback


async def _classify_domain(
    domain: str,
    resolvers_ordered: list[str],
    cfg: Config,
    db: Db,
    run_id: str,
    limiter: RateLimiter,
    budget: ByteBudget,
) -> tuple[str, str, dict[str, dict]]:
    per_rv: dict[str, dict] = {}
    for rv in resolvers_ordered:
        async with RateGate(limiter):
            r = await dns_query(rv, domain, "A", cfg.timeouts.dns_query)
            budget.add(r.bytes_spent)
        per_rv[rv] = {"verdict": r.verdict, "rcode": r.rcode, "answers": r.answers}
        db.record_dns(run_id, domain, rv, r.rcode, r.answers)
    carrier_rv = resolvers_ordered[0]
    public = [per_rv[rv] for rv in resolvers_ordered[1:]]
    carrier = per_rv[carrier_rv]
    ext_answers: set[str] = set()
    for p in public:
        ext_answers.update(p["answers"])
    car_answers = set(carrier["answers"])

    if carrier["verdict"] == "nxdomain" and any(p["verdict"] == "ok" and p["answers"] for p in public):
        cls = "nxdomain_hijack"
    elif carrier["verdict"] == "ok" and not car_answers and any(p["answers"] for p in public):
        cls = "nodata_hijack"
    elif car_answers and ext_answers and car_answers.isdisjoint(ext_answers):
        cls = "poisoned"
    elif carrier["verdict"] == "ok" and car_answers.intersection(ext_answers):
        cls = "consistent"
    elif carrier["verdict"] == "timeout":
        cls = "timeout"
    else:
        cls = "inconclusive"
    return domain, cls, per_rv


async def run_scan_dns(cfg: Config, db: Db, *, domains_override: int | None = None) -> DnsScanResult:
    run_id = db.start_run("scan_dns", asdict(cfg))
    shutdown = ShutdownFlag()
    shutdown.install()
    limiter = RateLimiter(cfg.rate.qps, cfg.rate.concurrent, cfg.rate.jitter_ms)
    budget = ByteBudget(cfg.budget.warn_mb, cfg.budget.halt_mb)

    n = domains_override or cfg.corpus.umbrella_top_n
    domains = await fetch_umbrella(cfg.data_dir, n)
    carrier = _detect_carrier_resolver(cfg.phase0.public_resolvers[0] if cfg.phase0.public_resolvers else "1.1.1.1")
    resolvers = [carrier, *[r for r in cfg.phase0.public_resolvers if r != carrier]]
    print(f"[scan_dns] carrier_resolver={carrier} public={resolvers[1:]} domains={len(domains)}", flush=True)

    per_domain: dict[str, str] = {}
    counts: dict[str, int] = {}
    samples: dict[str, list[dict]] = {}

    sem = asyncio.Semaphore(cfg.rate.concurrent)

    async def _one(d: str) -> None:
        if shutdown.is_set() or budget.halted:
            return
        async with sem:
            dom, cls, per_rv = await _classify_domain(d, resolvers, cfg, db, run_id, limiter, budget)
            per_domain[dom] = cls
            counts[cls] = counts.get(cls, 0) + 1
            if len(samples.setdefault(cls, [])) < 5 and cls in (
                "nxdomain_hijack",
                "nodata_hijack",
                "poisoned",
            ):
                samples[cls].append({"domain": dom, "by_resolver": per_rv})

    chunk = 500
    total = 0
    for i in range(0, len(domains), chunk):
        if shutdown.is_set() or budget.halted:
            break
        batch = domains[i : i + chunk]
        await asyncio.gather(*(_one(d) for d in batch), return_exceptions=True)
        total += len(batch)
        db.checkpoint(run_id, total, int(budget.spent_mb * 1024 * 1024))
        print(
            f"[scan_dns] processed={total}/{len(domains)} mb={budget.spent_mb:.1f} "
            f"manip={sum(v for k, v in counts.items() if k in ('nxdomain_hijack','poisoned','nodata_hijack'))}",
            flush=True,
        )

    truncated = shutdown.is_set() or budget.halted
    result = DnsScanResult(
        run_id=run_id,
        per_domain=per_domain,
        counts=counts,
        samples=samples,
        stats={
            "carrier_resolver": carrier,
            "public_resolvers": resolvers[1:],
            "domains": len(per_domain),
            "mb_spent": budget.spent_mb,
        },
        truncated=truncated,
    )
    db.finish_run(run_id, asdict(result), status="partial" if truncated else "completed")
    _write_dns_reports(cfg, result)
    print(f"[scan_dns] done: {counts}. truncated={truncated}", flush=True)
    return result


def _write_dns_reports(cfg: Config, r: DnsScanResult) -> None:
    suffix = "-partial" if r.truncated else ""
    out_json = cfg.reports_dir / f"phase1c-scan_dns{suffix}.json"
    out_md = cfg.reports_dir / f"phase1c-scan_dns{suffix}.md"
    out_json.write_text(json.dumps(asdict(r), indent=2, default=str))
    out_md.write_text(_render_dns_markdown(r))
    print(f"[scan_dns] => {out_md.resolve()}", flush=True)
    print(f"[scan_dns] => {out_json.resolve()}", flush=True)


def _render_dns_markdown(r: DnsScanResult) -> str:
    lines: list[str] = []
    lines.append("# Phase 1c — DNS resolver diff\n")
    if r.truncated:
        lines.append("> **Partial run** — halted.\n")
    lines.append(f"- Carrier resolver: `{r.stats.get('carrier_resolver')}`")
    lines.append(f"- Public resolvers: {r.stats.get('public_resolvers')}")
    lines.append(f"- Domains classified: **{r.stats.get('domains')}**")
    lines.append(f"- Data: **{r.stats.get('mb_spent', 0):.1f} MB**\n")

    lines.append("## Classification counts")
    for k, v in sorted(r.counts.items(), key=lambda kv: -kv[1]):
        lines.append(f"- `{k}`: {v}")

    for cls in ("nxdomain_hijack", "nodata_hijack", "poisoned"):
        if cls not in r.samples:
            continue
        lines.append(f"\n## Examples — `{cls}`")
        for s in r.samples[cls]:
            lines.append(f"- **{s['domain']}**")
            for rv, res in s["by_resolver"].items():
                lines.append(f"  - `{rv}` → {res['verdict']} / {res['rcode']} / {res['answers']}")
    return "\n".join(lines) + "\n"
