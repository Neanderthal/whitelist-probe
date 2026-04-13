from __future__ import annotations

import asyncio
import json
from dataclasses import asdict, dataclass, field

from whitelist_probe.config import Config
from whitelist_probe.corpus import fetch_umbrella
from whitelist_probe.probe import tls_handshake
from whitelist_probe.safety import ByteBudget, RateGate, RateLimiter, ShutdownFlag
from whitelist_probe.storage import Db


@dataclass(slots=True)
class SniScanResult:
    run_id: str
    whitelisted_snis: list[str] = field(default_factory=list)
    etld1_buckets: dict[str, int] = field(default_factory=dict)
    per_anchor_counts: dict[str, int] = field(default_factory=dict)
    stats: dict = field(default_factory=dict)
    truncated: bool = False


def _etld1(domain: str) -> str:
    try:
        from publicsuffix2 import get_sld  # type: ignore[import-not-found]
    except ImportError:
        parts = domain.rsplit(".", 2)
        return ".".join(parts[-2:]) if len(parts) >= 2 else domain
    try:
        return get_sld(domain) or domain
    except Exception:  # noqa: BLE001
        return domain


async def _probe_sni(
    anchor: str, sni: str, cfg: Config, limiter: RateLimiter, budget: ByteBudget
) -> tuple[str, str, str]:
    async with RateGate(limiter):
        r = await tls_handshake(anchor, 443, sni, timeout=cfg.timeouts.tls_handshake)
        budget.add(r.bytes_spent)
    return anchor, sni, r.verdict


async def run_scan_sni(cfg: Config, db: Db, *, anchors: list[str] | None = None, cap: int | None = None) -> SniScanResult:
    run_id = db.start_run("scan_sni", asdict(cfg))
    shutdown = ShutdownFlag()
    shutdown.install()
    limiter = RateLimiter(cfg.rate.qps, cfg.rate.concurrent, cfg.rate.jitter_ms)
    budget = ByteBudget(cfg.budget.warn_mb, cfg.budget.halt_mb)

    anchors = anchors or cfg.phase0.anchor_ips or ["1.1.1.1"]
    cap = cap or cfg.corpus.sni_cap
    domains = await fetch_umbrella(cfg.data_dir, cap)
    print(f"[scan_sni] anchors={anchors} snis={len(domains)}", flush=True)

    accepted: set[str] = set()
    per_anchor_counts: dict[str, int] = {a: 0 for a in anchors}

    async def _one(anchor: str, sni: str) -> None:
        if shutdown.is_set() or budget.halted or sni in accepted:
            return
        a, s, verdict = await _probe_sni(anchor, sni, cfg, limiter, budget)
        db.record_sni(run_id, s, a, verdict)
        if verdict == "handshake_ok":
            accepted.add(s)
            per_anchor_counts[a] = per_anchor_counts.get(a, 0) + 1

    tasks: list[asyncio.Task] = []
    total_probes = 0
    for sni in domains:
        if shutdown.is_set() or budget.halted:
            break
        for anchor in anchors:
            if sni in accepted:
                break
            tasks.append(asyncio.create_task(_one(anchor, sni)))
            total_probes += 1
            if len(tasks) >= cfg.rate.concurrent * 4:
                await asyncio.gather(*tasks, return_exceptions=True)
                tasks.clear()
                if total_probes % 5000 == 0:
                    db.checkpoint(run_id, total_probes, int(budget.spent_mb * 1024 * 1024))
                    print(
                        f"[scan_sni] probed={total_probes} accepted_snis={len(accepted)} "
                        f"mb={budget.spent_mb:.1f}",
                        flush=True,
                    )
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)

    truncated = shutdown.is_set() or budget.halted
    buckets: dict[str, int] = {}
    for s in accepted:
        e = _etld1(s)
        buckets[e] = buckets.get(e, 0) + 1

    stats = {
        "total_probes": total_probes,
        "accepted_count": len(accepted),
        "mb_spent": budget.spent_mb,
    }
    result = SniScanResult(
        run_id=run_id,
        whitelisted_snis=sorted(accepted),
        etld1_buckets=buckets,
        per_anchor_counts=per_anchor_counts,
        stats=stats,
        truncated=truncated,
    )
    db.finish_run(run_id, asdict(result), status="partial" if truncated else "completed")
    _write_sni_reports(cfg, result)
    print(f"[scan_sni] done: {len(accepted)} whitelisted SNIs. truncated={truncated}", flush=True)
    return result


def _write_sni_reports(cfg: Config, result: SniScanResult) -> None:
    suffix = "-partial" if result.truncated else ""
    out_json = cfg.reports_dir / f"phase1b-scan_sni{suffix}.json"
    out_md = cfg.reports_dir / f"phase1b-scan_sni{suffix}.md"
    out_json.write_text(json.dumps(asdict(result), indent=2, default=str))
    out_md.write_text(_render_sni_markdown(result))
    print(f"[scan_sni] => {out_md.resolve()}", flush=True)
    print(f"[scan_sni] => {out_json.resolve()}", flush=True)


def _render_sni_markdown(r: SniScanResult) -> str:
    lines: list[str] = []
    lines.append("# Phase 1b — SNI enumeration\n")
    if r.truncated:
        lines.append("> **Partial run** — halted.\n")
    s = r.stats
    lines.append("## Stats")
    lines.append(f"- Probes: **{s['total_probes']}**")
    lines.append(f"- Whitelisted SNIs: **{s['accepted_count']}**")
    lines.append(f"- Data: **{s['mb_spent']:.1f} MB**\n")

    lines.append("## Whitelisted eTLD+1 buckets")
    for et, n in sorted(r.etld1_buckets.items(), key=lambda kv: -kv[1])[:50]:
        lines.append(f"- {et}: {n}")

    lines.append("\n## Per-anchor acceptance counts")
    for a, n in r.per_anchor_counts.items():
        lines.append(f"- `{a}`: {n}")

    lines.append("\n## Whitelisted SNIs (first 200)")
    for sni in r.whitelisted_snis[:200]:
        lines.append(f"- `{sni}`")
    if len(r.whitelisted_snis) > 200:
        lines.append(f"\n_... {len(r.whitelisted_snis) - 200} more in JSON sidecar._")
    return "\n".join(lines) + "\n"
