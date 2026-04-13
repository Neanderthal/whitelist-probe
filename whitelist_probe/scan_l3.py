from __future__ import annotations

import asyncio
import ipaddress
import json
import random
from dataclasses import asdict, dataclass, field

from whitelist_probe.config import Config
from whitelist_probe.corpus import build_l3_corpus
from whitelist_probe.probe import tcp_connect, tls_http_probe
from whitelist_probe.safety import (
    ByteBudget,
    RateGate,
    RateLimiter,
    SessionScheduler,
    ShutdownFlag,
    is_probeable,
)
from whitelist_probe.storage import Db
from whitelist_probe.trie import PrefixNode, Trie, make_node

PROVIDER_SNIS = {
    "aws": "aws.amazon.com",
    "gcp": "cloud.google.com",
    "azure": "azure.microsoft.com",
    "cloudflare": "cloudflare.com",
    "fastly": "fastly.com",
}


def _persist_domain_ips(db: Db, corpus: dict) -> None:
    """Persist domain→[ip] mapping from corpus for insights at report time."""
    domains: list[str] = corpus.get("domains") or []
    rank_of = {d: i + 1 for i, d in enumerate(domains)}
    items: list[tuple[str, int, str, str | None]] = []
    for ip, src in corpus.get("ips", []):
        if src and src.startswith("domain:"):
            d = src.split(":", 1)[1]
            items.append((d, rank_of.get(d, 0), ip, src))
    if items:
        db.record_domain_ips(items)


def _sni_for_source(source: str | None) -> str:
    if not source:
        return ""
    if source.startswith("domain:"):
        return source.split(":", 1)[1]
    return PROVIDER_SNIS.get(source, "")


@dataclass(slots=True)
class L3ScanResult:
    run_id: str
    accepted_cidrs: list[str] = field(default_factory=list)
    per_provider: dict[str, int] = field(default_factory=dict)
    per_asn: dict[str, int] = field(default_factory=dict)
    stats: dict = field(default_factory=dict)
    truncated: bool = False


async def _probe_ip(
    ip: str,
    sni: str,
    cfg: Config,
    limiter: RateLimiter,
    budget: ByteBudget,
    shutdown: ShutdownFlag,
) -> tuple[str, str]:
    if shutdown.is_set() or budget.halted:
        return ip, "skipped"
    ports = cfg.stealth.ports if cfg.stealth_enabled else cfg.scope.ports
    async with RateGate(limiter):
        for port in ports:
            if cfg.probe_style == "tls_http":
                r = await tls_http_probe(ip, port, sni, timeout=cfg.timeouts.tls_handshake)
            else:
                r = await tcp_connect(ip, port, timeout=cfg.timeouts.tcp_connect)
            budget.add(r.bytes_spent)
            if r.verdict in ("open", "closed"):
                return ip, r.verdict
            if r.verdict == "error":
                return ip, r.verdict
        return ip, "filtered"


def _ip_to_prefix(ip: str, prefix_len: int = 24) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.version == 6:
        prefix_len = min(prefix_len + 24, 64)
    net = ipaddress.ip_network(f"{ip}/{prefix_len}", strict=False)
    return str(net)


def _sample_ips_for_prefix(prefix: str, k: int, rng: random.Random) -> list[str]:
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return []
    size = int(net.num_addresses)
    if size <= 2:
        return [str(net.network_address)]
    offsets = rng.sample(range(1, min(size - 1, 1 << 24)), k=min(k, max(size - 2, 1)))
    return [str(net.network_address + o) for o in offsets]


async def _probe_prefix_batch(
    prefix: str,
    sni: str,
    k: int,
    cfg: Config,
    db: Db,
    run_id: str,
    limiter: RateLimiter,
    budget: ByteBudget,
    shutdown: ShutdownFlag,
    rng: random.Random,
) -> tuple[int, int]:
    ips = _sample_ips_for_prefix(prefix, k, rng)
    ips = [ip for ip in ips if is_probeable(ip)]
    if not ips:
        return 0, 0
    results = await asyncio.gather(
        *(_probe_ip(ip, sni, cfg, limiter, budget, shutdown) for ip in ips)
    )
    hits = 0
    probes = 0
    proto = "tls" if cfg.probe_style == "tls_http" else "tcp"
    port = (cfg.stealth.ports if cfg.stealth_enabled else cfg.scope.ports)[0]
    for ip, verdict in results:
        if verdict == "skipped":
            continue
        probes += 1
        if verdict in ("open", "closed"):
            hits += 1
        db.record_probe(
            run_id,
            ip=ip,
            port=port,
            proto=proto,
            sni=sni or None,
            verdict=verdict,
            extra={"prefix": prefix},
        )
    return hits, probes


async def run_scan_l3(cfg: Config, db: Db, *, umbrella_override: int | None = None) -> L3ScanResult:
    run_id = db.start_run("scan_l3", asdict(cfg))
    shutdown = ShutdownFlag()
    shutdown.install()
    session = None
    if cfg.stealth_enabled:
        session = SessionScheduler(
            session_minutes=cfg.stealth.session_minutes,
            gap_min_minutes=cfg.stealth.session_gap_min_minutes,
            gap_max_minutes=cfg.stealth.session_gap_max_minutes,
        )
        print(
            f"[scan_l3] stealth mode: qps={cfg.rate.qps} concurrent={cfg.rate.concurrent} "
            f"probe_style={cfg.probe_style} session={cfg.stealth.session_minutes:.0f}min "
            f"gap={cfg.stealth.session_gap_min_minutes:.0f}-"
            f"{cfg.stealth.session_gap_max_minutes:.0f}min",
            flush=True,
        )
    limiter = RateLimiter(cfg.rate.qps, cfg.rate.concurrent, cfg.rate.jitter_ms, session=session)
    budget = ByteBudget(cfg.budget.warn_mb, cfg.budget.halt_mb)
    rng = random.Random(1337)

    top_n = umbrella_override or cfg.corpus.umbrella_top_n
    print(f"[scan_l3] building corpus (umbrella_top_n={top_n})...", flush=True)
    corpus = await build_l3_corpus(
        cfg.data_dir,
        umbrella_top_n=top_n,
        cloud_providers=cfg.corpus.cloud_providers,
        dns_resolvers=cfg.corpus.bulk_dns_resolvers,
        dns_concurrent=200,
        dns_timeout=cfg.timeouts.dns_query,
    )
    ips: list[tuple[str, str]] = corpus["ips"]
    cloud_prefixes: list[dict] = corpus["cloud_prefixes"]
    print(f"[scan_l3] corpus: {len(ips)} unique IPs", flush=True)
    _persist_domain_ips(db, corpus)

    trie = Trie()

    for cp in cloud_prefixes:
        if not is_probeable(str(ipaddress.ip_network(cp["prefix"], strict=False).network_address)):
            continue
        node = make_node(cp["prefix"], cp["provider"], cfg.trie)
        trie.add(node)

    domain_prefix_seen: dict[str, PrefixNode] = {}
    for ip, src in ips:
        if not is_probeable(ip):
            continue
        pfx = _ip_to_prefix(ip, prefix_len=24)
        if not pfx:
            continue
        if pfx in domain_prefix_seen:
            continue
        existing = trie.get(pfx)
        if existing is not None:
            domain_prefix_seen[pfx] = existing
            continue
        node = make_node(pfx, src, cfg.trie)
        trie.add(node)
        domain_prefix_seen[pfx] = node

    print(f"[scan_l3] seeded trie with {len(trie)} prefixes", flush=True)

    initial_queue = list(trie.nodes.keys())
    rng.shuffle(initial_queue)

    total_probes = 0
    total_hits = 0
    batch_size_checkpoint = 1000
    probes_since_checkpoint = 0

    queue: list[str] = initial_queue
    processed: set[str] = set()

    while queue and not shutdown.is_set() and not budget.halted:
        next_round: list[str] = []
        for pfx in queue:
            if shutdown.is_set() or budget.halted:
                break
            processed.add(pfx)
            node = trie.get(pfx)
            sni = _sni_for_source(node.provider if node else None)
            hits, probes = await _probe_prefix_batch(
                pfx, sni, cfg.trie.probes_per_prefix, cfg, db, run_id, limiter, budget, shutdown, rng
            )
            if node is None:
                continue
            node.update(hits, probes)
            total_probes += probes
            total_hits += hits
            probes_since_checkpoint += probes

            post = node.posterior
            if (
                cfg.trie.reject_threshold < post < cfg.trie.accept_threshold
                and not node.children_split
                and node.depth < cfg.trie.max_bisect_depth
            ):
                split = trie.bisect(pfx)
                if split:
                    a, b = split
                    for child_pfx in (a, b):
                        if trie.get(child_pfx) is None:
                            child_node = make_node(child_pfx, node.provider, cfg.trie, asn=node.asn)
                            trie.add(child_node)
                            next_round.append(child_pfx)
                    node.children_split = True
            db.upsert_prefix(
                pfx,
                post,
                node.n_probes,
                node.n_hits,
                node.asn,
                ("accepted" if post >= cfg.trie.accept_threshold
                 else "rejected" if post <= cfg.trie.reject_threshold
                 else "uncertain"),
            )
            if probes_since_checkpoint >= batch_size_checkpoint:
                db.checkpoint(run_id, total_probes, int(budget.spent_mb * 1024 * 1024))
                probes_since_checkpoint = 0
                print(
                    f"[scan_l3] probes={total_probes} hits={total_hits} "
                    f"({100 * total_hits / max(total_probes, 1):.1f}%) "
                    f"mb={budget.spent_mb:.1f}",
                    flush=True,
                )
        queue = next_round

    truncated = shutdown.is_set() or budget.halted

    accepted_cidrs = trie.coalesce(cfg.trie.accept_threshold)
    per_provider: dict[str, int] = {}
    per_asn: dict[str, int] = {}
    for n in trie.accepted_prefixes(cfg.trie.accept_threshold):
        prov = (n.provider or "unknown").split(":", 1)[0]
        per_provider[prov] = per_provider.get(prov, 0) + 1
        asn_key = str(n.asn) if n.asn else "unknown"
        per_asn[asn_key] = per_asn.get(asn_key, 0) + 1

    stats = {
        "total_probes": total_probes,
        "total_hits": total_hits,
        "hit_rate": total_hits / total_probes if total_probes else 0.0,
        "mb_spent": budget.spent_mb,
        "accepted_count_pre_coalesce": len(trie.accepted_prefixes(cfg.trie.accept_threshold)),
        "accepted_count_post_coalesce": len(accepted_cidrs),
        "rejected_count": len(trie.rejected_prefixes(cfg.trie.reject_threshold)),
        "uncertain_count": len(
            trie.uncertain_prefixes(cfg.trie.reject_threshold, cfg.trie.accept_threshold)
        ),
        "trie_total": len(trie),
    }

    result = L3ScanResult(
        run_id=run_id,
        accepted_cidrs=accepted_cidrs,
        per_provider=per_provider,
        per_asn=per_asn,
        stats=stats,
        truncated=truncated,
    )
    db.finish_run(run_id, asdict(result), status="partial" if truncated else "completed")
    _write_l3_reports(cfg, result, trie)
    print(
        f"[scan_l3] done: {len(accepted_cidrs)} CIDRs accepted, "
        f"{total_probes} probes, {budget.spent_mb:.1f} MB. truncated={truncated}",
        flush=True,
    )
    return result


def _write_l3_reports(cfg: Config, result: L3ScanResult, trie: Trie) -> None:
    out_json = cfg.reports_dir / ("phase1a-scan_l3-partial.json" if result.truncated else "phase1a-scan_l3.json")
    out_md = cfg.reports_dir / ("phase1a-scan_l3-partial.md" if result.truncated else "phase1a-scan_l3.md")
    out_json.write_text(json.dumps(asdict(result), indent=2, default=str))
    out_md.write_text(_render_l3_markdown(result, trie))
    print(f"[scan_l3] => {out_md.resolve()}", flush=True)
    print(f"[scan_l3] => {out_json.resolve()}", flush=True)


def _render_l3_markdown(result: L3ScanResult, trie: Trie) -> str:
    lines: list[str] = []
    lines.append("# Phase 1a — L3 IP-range reconstruction\n")
    if result.truncated:
        lines.append("> **Partial run** — halted by SIGINT or byte budget.\n")
    s = result.stats
    lines.append("## Stats")
    lines.append(f"- Total probes: **{s['total_probes']}**")
    lines.append(f"- Total hits: **{s['total_hits']}** (hit rate {100 * s['hit_rate']:.1f}%)")
    lines.append(f"- Data spent: **{s['mb_spent']:.1f} MB**")
    lines.append(
        f"- Prefixes: {s['accepted_count_pre_coalesce']} accepted / "
        f"{s['uncertain_count']} uncertain / {s['rejected_count']} rejected "
        f"(out of {s['trie_total']})"
    )
    lines.append(
        f"- Coalesced CIDRs: **{s['accepted_count_post_coalesce']}**\n"
    )

    lines.append("## Reconstructed whitelist (coalesced CIDRs)")
    for c in result.accepted_cidrs:
        lines.append(f"- `{c}`")

    lines.append("\n## Per-provider breakdown (pre-coalesce prefix counts)")
    for prov, n in sorted(result.per_provider.items(), key=lambda kv: -kv[1]):
        lines.append(f"- {prov}: {n}")

    lines.append("\n## Uncertain prefixes (top 20 by posterior)")
    uncertain = sorted(
        trie.uncertain_prefixes(0.25, 0.75), key=lambda n: -n.posterior
    )[:20]
    for n in uncertain:
        lines.append(
            f"- `{n.prefix}` posterior={n.posterior:.2f} ({n.n_hits}/{n.n_probes}) provider={n.provider}"
        )

    lines.append("\n## Evidence — sampled accepted prefixes (top 20)")
    accepted = sorted(
        trie.accepted_prefixes(0.75), key=lambda n: -n.posterior
    )[:20]
    for n in accepted:
        lines.append(
            f"- `{n.prefix}` posterior={n.posterior:.2f} ({n.n_hits}/{n.n_probes}) provider={n.provider}"
        )

    return "\n".join(lines) + "\n"
