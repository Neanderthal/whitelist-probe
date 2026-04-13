from __future__ import annotations

import statistics
from dataclasses import dataclass, field

from whitelist_probe.config import Config
from whitelist_probe.storage import Db

CATEGORY_MAP: dict[str, str] = {
    # social
    "facebook.com": "social",
    "fb.com": "social",
    "twitter.com": "social",
    "x.com": "social",
    "instagram.com": "social",
    "tiktok.com": "social",
    "linkedin.com": "social",
    "reddit.com": "social",
    "vk.com": "social",
    "pinterest.com": "social",
    "snapchat.com": "social",
    "threads.net": "social",
    # messaging
    "whatsapp.com": "messaging",
    "telegram.org": "messaging",
    "t.me": "messaging",
    "signal.org": "messaging",
    "discord.com": "messaging",
    "discord.gg": "messaging",
    "viber.com": "messaging",
    "wechat.com": "messaging",
    "slack.com": "messaging",
    # video
    "youtube.com": "video",
    "youtu.be": "video",
    "netflix.com": "video",
    "twitch.tv": "video",
    "vimeo.com": "video",
    "dailymotion.com": "video",
    "rutube.ru": "video",
    "primevideo.com": "video",
    "hulu.com": "video",
    # news
    "bbc.com": "news",
    "bbc.co.uk": "news",
    "nytimes.com": "news",
    "wsj.com": "news",
    "reuters.com": "news",
    "cnn.com": "news",
    "theguardian.com": "news",
    "washingtonpost.com": "news",
    "ft.com": "news",
    "dw.com": "news",
    "aljazeera.com": "news",
    "foxnews.com": "news",
    "bloomberg.com": "news",
    "ap.org": "news",
    "economist.com": "news",
    # cloud / infrastructure
    "aws.amazon.com": "cloud",
    "amazonaws.com": "cloud",
    "cloud.google.com": "cloud",
    "googleapis.com": "cloud",
    "azure.microsoft.com": "cloud",
    "azureedge.net": "cloud",
    "cloudflare.com": "cloud",
    "fastly.com": "cloud",
    "digitalocean.com": "cloud",
    "akamai.com": "cloud",
    "akamaized.net": "cloud",
    "heroku.com": "cloud",
    # tech / dev
    "github.com": "tech",
    "gitlab.com": "tech",
    "bitbucket.org": "tech",
    "stackoverflow.com": "tech",
    "stackexchange.com": "tech",
    "arxiv.org": "tech",
    "python.org": "tech",
    "pypi.org": "tech",
    "npmjs.com": "tech",
    "docker.com": "tech",
    "docker.io": "tech",
    "hashicorp.com": "tech",
    "mozilla.org": "tech",
    "rust-lang.org": "tech",
    "kernel.org": "tech",
    # payment
    "paypal.com": "payment",
    "stripe.com": "payment",
    "visa.com": "payment",
    "mastercard.com": "payment",
    "americanexpress.com": "payment",
    "wise.com": "payment",
    # reference
    "wikipedia.org": "reference",
    "wiktionary.org": "reference",
    "britannica.com": "reference",
    "archive.org": "reference",
    # search
    "google.com": "search",
    "bing.com": "search",
    "duckduckgo.com": "search",
    "yandex.ru": "search",
    "yandex.com": "search",
    "baidu.com": "search",
    # shopping
    "amazon.com": "shopping",
    "ebay.com": "shopping",
    "alibaba.com": "shopping",
    "aliexpress.com": "shopping",
    "walmart.com": "shopping",
    "wildberries.ru": "shopping",
    "ozon.ru": "shopping",
    # email
    "gmail.com": "email",
    "mail.google.com": "email",
    "outlook.live.com": "email",
    "hotmail.com": "email",
    "proton.me": "email",
    "protonmail.com": "email",
    "yahoo.com": "email",
    "mail.ru": "email",
    # banking (samples)
    "jpmorganchase.com": "banking",
    "bankofamerica.com": "banking",
    "hsbc.com": "banking",
    "sberbank.ru": "banking",
    "tinkoff.ru": "banking",
    "revolut.com": "banking",
    # gaming
    "steampowered.com": "gaming",
    "steamcommunity.com": "gaming",
    "epicgames.com": "gaming",
    "xbox.com": "gaming",
    "playstation.com": "gaming",
    "nintendo.com": "gaming",
    # education
    "coursera.org": "education",
    "edx.org": "education",
    "khanacademy.org": "education",
    "duolingo.com": "education",
    "mit.edu": "education",
    "harvard.edu": "education",
    # maps / navigation
    "maps.google.com": "maps",
    "openstreetmap.org": "maps",
    "mapquest.com": "maps",
}


@dataclass(slots=True)
class CategoryRate:
    category: str
    reached: int
    total: int

    @property
    def rate(self) -> float:
        return self.reached / self.total if self.total else 0.0


@dataclass(slots=True)
class Insights:
    filter_model: str = "unknown"
    openness_score: float = 0.0
    openness_stars: int = 0
    availability_by_tier: dict[str, float] = field(default_factory=dict)
    availability_by_category: list[CategoryRate] = field(default_factory=list)
    top_reachable: list[tuple[str, str, int]] = field(default_factory=list)   # domain, cat, rank
    top_unreachable: list[tuple[str, str, int]] = field(default_factory=list)
    asn_diversity: int = 0
    unique_providers: int = 0
    avg_ips_per_reachable_domain: float = 0.0
    rtt_median_ms: dict[str, float | None] = field(default_factory=dict)
    plain_summary: str = ""
    totals: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "filter_model": self.filter_model,
            "openness_score": self.openness_score,
            "openness_stars": self.openness_stars,
            "availability_by_tier": self.availability_by_tier,
            "availability_by_category": [
                {"category": c.category, "reached": c.reached, "total": c.total, "rate": c.rate}
                for c in self.availability_by_category
            ],
            "top_reachable": [{"domain": d, "category": c, "rank": r} for d, c, r in self.top_reachable],
            "top_unreachable": [
                {"domain": d, "category": c, "rank": r} for d, c, r in self.top_unreachable
            ],
            "asn_diversity": self.asn_diversity,
            "unique_providers": self.unique_providers,
            "avg_ips_per_reachable_domain": self.avg_ips_per_reachable_domain,
            "rtt_median_ms": self.rtt_median_ms,
            "plain_summary": self.plain_summary,
            "totals": self.totals,
        }


def _categorize(domain: str) -> str:
    if domain in CATEGORY_MAP:
        return CATEGORY_MAP[domain]
    parts = domain.rsplit(".", 2)
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if candidate in CATEGORY_MAP:
            return CATEGORY_MAP[candidate]
    return "other"


def _reachable_by_l3(accepted_cidrs: list[str], domain_ips: list[tuple[str, int, str]]) -> dict[str, bool]:
    try:
        import pytricia  # type: ignore[import-not-found]
    except ImportError:
        pytricia = None  # type: ignore[assignment]
    if pytricia is None:
        cidr_set = set(accepted_cidrs)
        return {d: ip in cidr_set for d, _r, ip in domain_ips}
    pt = pytricia.PyTricia(128)
    for c in accepted_cidrs:
        pt[c] = True
    reach_by_domain: dict[str, bool] = {}
    for d, _r, ip in domain_ips:
        if reach_by_domain.get(d):
            continue
        reach_by_domain[d] = ip in pt
    return reach_by_domain


def _reachable_by_sni(whitelisted_snis: list[str], domains: list[str]) -> dict[str, bool]:
    sni_set = {s.lower() for s in whitelisted_snis}
    return {d: (d.lower() in sni_set) for d in domains}


def _reachable_by_dns(per_domain_classification: dict[str, str], domains: list[str]) -> dict[str, bool]:
    return {d: per_domain_classification.get(d) == "consistent" for d in domains}


def _tier_slices(domains: list[str]) -> dict[str, list[str]]:
    return {
        "top-100": domains[:100],
        "top-1k": domains[100:1000],
        "top-10k": domains[1000:10000],
    }


def _compute_tier_rates(
    slices: dict[str, list[str]], per_domain: dict[str, bool]
) -> dict[str, float]:
    out: dict[str, float] = {}
    for name, sl in slices.items():
        known = [d for d in sl if d in per_domain]
        if not known:
            continue
        out[name] = sum(1 for d in known if per_domain[d]) / len(known)
    return out


def _compute_category_rates(per_domain: dict[str, bool]) -> list[CategoryRate]:
    tally: dict[str, list[int]] = {}
    for d, reach in per_domain.items():
        cat = _categorize(d)
        if cat == "other":
            continue
        bucket = tally.setdefault(cat, [0, 0])
        bucket[1] += 1
        if reach:
            bucket[0] += 1
    rows = [CategoryRate(cat, r, t) for cat, (r, t) in tally.items() if t >= 2]
    rows.sort(key=lambda c: (-c.rate, c.category))
    return rows


def _openness_score(tier_rates: dict[str, float]) -> float:
    w100 = tier_rates.get("top-100", 0.0) * 0.5
    w1k = tier_rates.get("top-1k", 0.0) * 0.3
    w10k = tier_rates.get("top-10k", 0.0) * 0.2
    return round(w100 + w1k + w10k, 3)


def _stars(score: float) -> int:
    if score >= 0.85:
        return 5
    if score >= 0.65:
        return 4
    if score >= 0.40:
        return 3
    if score >= 0.20:
        return 2
    if score > 0.0:
        return 1
    return 0


def _qualitative_description(score: float) -> str:
    if score >= 0.85:
        return "essentially open — most popular sites reachable"
    if score >= 0.65:
        return "broad reachability with selective blocks"
    if score >= 0.40:
        return "partial reachability — a significant fraction of popular sites is blocked"
    if score >= 0.20:
        return "restrictive whitelist — only a minority of popular sites reachable"
    if score > 0.0:
        return "severely restricted — almost nothing from the top-10k reachable"
    return "no reachability detected (or scan incomplete)"


def _plain_summary(
    filter_model: str,
    score: float,
    tier_rates: dict[str, float],
    cat_rates: list[CategoryRate],
    reachable_sample: list[tuple[str, str, int]],
    unreachable_sample: list[tuple[str, str, int]],
) -> str:
    quality = _qualitative_description(score)
    tiers_line = ", ".join(
        f"{name}: {100 * r:.0f}%" for name, r in tier_rates.items()
    ) or "n/a"
    open_cats = [c.category for c in cat_rates if c.rate >= 0.8 and c.total >= 3][:6]
    closed_cats = [c.category for c in cat_rates if c.rate <= 0.2 and c.total >= 3][:6]

    lines: list[str] = []
    lines.append(
        f"Your uplink is **{quality}** (openness score {score:.2f}). "
        f"Filter model is `{filter_model}`."
    )
    lines.append(f"Popularity-tier reachability: {tiers_line}.")
    if open_cats:
        lines.append(f"Categories that appear mostly open: {', '.join(open_cats)}.")
    if closed_cats:
        lines.append(f"Categories that appear mostly blocked: {', '.join(closed_cats)}.")
    if reachable_sample:
        names = ", ".join(d for d, _c, _r in reachable_sample[:5])
        lines.append(f"Examples of sites that work: {names}.")
    if unreachable_sample:
        names = ", ".join(d for d, _c, _r in unreachable_sample[:5])
        lines.append(f"Examples of sites that don't: {names}.")
    return " ".join(lines)


def _load_umbrella_if_cached(cfg: Config, limit: int) -> list[str]:
    """Read the cached Umbrella CSV if present; otherwise return []."""
    import csv
    import gzip

    cache = cfg.data_dir / "umbrella-top-1m.csv.gz"
    if not cache.exists():
        return []
    try:
        with gzip.open(cache, "rt") as fh:
            reader = csv.reader(fh)
            domains: list[str] = []
            for i, row in enumerate(reader):
                if i >= limit:
                    break
                if len(row) >= 2:
                    domains.append(row[1].strip())
        return domains
    except (OSError, csv.Error):
        return []


def compute_insights(
    cfg: Config,
    db: Db,
    phase0: dict | None,
    phase1a: dict | None,
    phase1b: dict | None,
    phase1c: dict | None,
) -> Insights:
    filter_model = (phase0 or {}).get("filter_model", "unknown")

    domain_ips = db.iter_domain_ips(limit=200_000)
    domains_by_rank: list[tuple[str, int]] = []
    seen_d: set[str] = set()
    for d, rank, _ip in sorted(domain_ips, key=lambda r: (r[1] or 10**9)):
        if d in seen_d:
            continue
        seen_d.add(d)
        domains_by_rank.append((d, rank or 0))
    ordered_domains = [d for d, _r in domains_by_rank]

    if not ordered_domains:
        ordered_domains = _load_umbrella_if_cached(cfg, limit=10_000)
        domains_by_rank = [(d, i + 1) for i, d in enumerate(ordered_domains)]

    per_domain: dict[str, bool] = {}
    if phase1a and phase1a.get("accepted_cidrs"):
        per_domain = _reachable_by_l3(phase1a["accepted_cidrs"], domain_ips)
    elif phase1b and phase1b.get("whitelisted_snis"):
        per_domain = _reachable_by_sni(phase1b["whitelisted_snis"], ordered_domains or list(seen_d))
    elif phase1c and phase1c.get("per_domain"):
        cls_map = phase1c["per_domain"]
        per_domain = _reachable_by_dns(cls_map, ordered_domains or list(cls_map.keys()))

    tiers = _tier_slices(ordered_domains)
    tier_rates = _compute_tier_rates(tiers, per_domain)
    cat_rates = _compute_category_rates(per_domain)
    score = _openness_score(tier_rates)

    def _rank_for(d: str) -> int:
        for dd, rr in domains_by_rank:
            if dd == d:
                return rr
        return 0

    reachable_sample: list[tuple[str, str, int]] = []
    unreachable_sample: list[tuple[str, str, int]] = []
    for d in ordered_domains[:1000]:
        r = per_domain.get(d)
        if r is None:
            continue
        cat = _categorize(d)
        if r and len(reachable_sample) < 15:
            reachable_sample.append((d, cat, _rank_for(d)))
        elif not r and len(unreachable_sample) < 15:
            unreachable_sample.append((d, cat, _rank_for(d)))

    per_provider = (phase1a or {}).get("per_provider", {}) or {}
    per_asn = (phase1a or {}).get("per_asn", {}) or {}
    asn_diversity = len([k for k in per_asn if k and k != "unknown"])
    unique_providers = len([k for k in per_provider if k])

    avg_ips = 0.0
    if phase1a and domain_ips:
        dom_counts: dict[str, int] = {}
        for d, _r, _ip in domain_ips:
            dom_counts[d] = dom_counts.get(d, 0) + 1
        reachable_counts = [dom_counts[d] for d in dom_counts if per_domain.get(d)]
        if reachable_counts:
            avg_ips = round(statistics.fmean(reachable_counts), 2)

    rtt = db.latency_medians()

    summary = _plain_summary(
        filter_model, score, tier_rates, cat_rates, reachable_sample, unreachable_sample
    )

    totals = {
        "domains_evaluated": len(per_domain),
        "reachable_domains": sum(1 for v in per_domain.values() if v),
        "unreachable_domains": sum(1 for v in per_domain.values() if not v),
        "accepted_cidrs": len((phase1a or {}).get("accepted_cidrs", []) or []),
        "whitelisted_snis": len((phase1b or {}).get("whitelisted_snis", []) or []),
        "dns_manipulated": sum(
            1
            for v in (phase1c or {}).get("per_domain", {}).values()
            if v in ("nxdomain_hijack", "nodata_hijack", "poisoned")
        ),
    }

    return Insights(
        filter_model=filter_model,
        openness_score=score,
        openness_stars=_stars(score),
        availability_by_tier=tier_rates,
        availability_by_category=cat_rates,
        top_reachable=reachable_sample,
        top_unreachable=unreachable_sample,
        asn_diversity=asn_diversity,
        unique_providers=unique_providers,
        avg_ips_per_reachable_domain=avg_ips,
        rtt_median_ms=rtt,
        plain_summary=summary,
        totals=totals,
    )


def render_insights_markdown(ins: Insights) -> str:
    lines: list[str] = []
    lines.append("## Insights\n")
    stars = "*" * ins.openness_stars + "." * (5 - ins.openness_stars)
    lines.append(
        f"**Openness: {ins.openness_score:.2f} / 1.00** `[{stars}]` "
        f"({ins.openness_stars}/5 stars)\n"
    )
    lines.append(f"> {ins.plain_summary}\n")

    if ins.availability_by_tier:
        lines.append("### Reachability by popularity tier")
        lines.append("| Tier | Reachable |")
        lines.append("|---|---|")
        for name in ("top-100", "top-1k", "top-10k"):
            if name in ins.availability_by_tier:
                lines.append(f"| {name} | {100 * ins.availability_by_tier[name]:.0f}% |")
        lines.append("")

    if ins.availability_by_category:
        lines.append("### Reachability by category")
        lines.append("| Category | Reachable | Sample size |")
        lines.append("|---|---|---|")
        for c in ins.availability_by_category:
            bar_len = int(round(c.rate * 10))
            bar = "#" * bar_len + "-" * (10 - bar_len)
            lines.append(
                f"| {c.category} | `{bar}` {100 * c.rate:.0f}% ({c.reached}/{c.total}) | {c.total} |"
            )
        lines.append("")

    if ins.top_reachable:
        lines.append("### Examples that work")
        for d, cat, rank in ins.top_reachable[:10]:
            r = f"#{rank}" if rank else ""
            lines.append(f"- `{d}` ({cat}) {r}")
        lines.append("")
    if ins.top_unreachable:
        lines.append("### Examples that don't")
        for d, cat, rank in ins.top_unreachable[:10]:
            r = f"#{rank}" if rank else ""
            lines.append(f"- `{d}` ({cat}) {r}")
        lines.append("")

    lines.append("### Filter granularity & scope")
    lines.append(f"- Unique providers touched: **{ins.unique_providers}**")
    lines.append(f"- ASN diversity (accepted): **{ins.asn_diversity}**")
    if ins.avg_ips_per_reachable_domain:
        lines.append(
            f"- Average IPs per reachable domain: **{ins.avg_ips_per_reachable_domain}** "
            f"(higher = the whitelist covers full CDN ranges, not just the nearest edge)"
        )
    lines.append("")

    if ins.rtt_median_ms:
        lines.append("### Timing — median RTT per probe verdict")
        for v, ms in sorted(ins.rtt_median_ms.items(), key=lambda kv: (kv[1] is None, kv[1] or 0)):
            if ms is None:
                continue
            lines.append(f"- `{v}`: {ms:.0f} ms")
        lines.append(
            "  > A large gap between `open`/`closed` (reachable) and `filtered` latencies "
            "often reveals the filter hop."
        )
        lines.append("")

    t = ins.totals
    lines.append("### Totals")
    lines.append(f"- Domains evaluated: **{t.get('domains_evaluated', 0):,}**")
    lines.append(
        f"- Reachable / unreachable: "
        f"**{t.get('reachable_domains', 0):,}** / **{t.get('unreachable_domains', 0):,}**"
    )
    if t.get("accepted_cidrs"):
        lines.append(f"- Accepted CIDRs: {t['accepted_cidrs']:,}")
    if t.get("whitelisted_snis"):
        lines.append(f"- Whitelisted SNIs: {t['whitelisted_snis']:,}")
    if t.get("dns_manipulated"):
        lines.append(f"- DNS-manipulated domains: {t['dns_manipulated']:,}")
    lines.append("")

    return "\n".join(lines)
