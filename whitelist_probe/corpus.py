from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import json
import random
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import httpx

from whitelist_probe.probe import resolve_bulk

UMBRELLA_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

CLOUD_SOURCES = {
    "aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "gcp": "https://www.gstatic.com/ipranges/cloud.json",
    "azure": None,
    "cloudflare": "https://www.cloudflare.com/ips-v4",
    "cloudflare6": "https://www.cloudflare.com/ips-v6",
    "fastly": "https://api.fastly.com/public-ip-list",
}


@dataclass(slots=True)
class PrefixEntry:
    prefix: str
    provider: str
    category: str = "cloud"


async def fetch_umbrella(data_dir: Path, top_n: int) -> list[str]:
    cache = data_dir / "umbrella-top-1m.csv.gz"
    if not cache.exists() or cache.stat().st_size < 1000:
        async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
            r = await client.get(UMBRELLA_URL)
            r.raise_for_status()
            with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                name = next((n for n in zf.namelist() if n.endswith(".csv")), None)
                if not name:
                    raise RuntimeError("umbrella archive missing csv")
                csv_bytes = zf.read(name)
        with gzip.open(cache, "wb") as fh:
            fh.write(csv_bytes)
    domains: list[str] = []
    with gzip.open(cache, "rt") as fh:
        reader = csv.reader(fh)
        for i, row in enumerate(reader):
            if i >= top_n:
                break
            if len(row) >= 2:
                domains.append(row[1].strip())
    return domains


async def fetch_cloud_ranges(data_dir: Path, providers: list[str]) -> list[PrefixEntry]:
    cache_dir = data_dir / "cloud-ranges"
    cache_dir.mkdir(parents=True, exist_ok=True)
    entries: list[PrefixEntry] = []
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        for p in providers:
            url = CLOUD_SOURCES.get(p)
            if not url:
                continue
            cache = cache_dir / f"{p}.raw"
            try:
                if not cache.exists() or cache.stat().st_size < 100:
                    r = await client.get(url)
                    r.raise_for_status()
                    cache.write_bytes(r.content)
            except httpx.HTTPError as e:
                print(f"[corpus] fetch {p} failed: {e}", flush=True)
                continue
            entries.extend(_parse_cloud(p, cache.read_bytes()))
        # Cloudflare v6 auxiliary
        if "cloudflare" in providers:
            url6 = CLOUD_SOURCES["cloudflare6"]
            cache6 = cache_dir / "cloudflare6.raw"
            try:
                if not cache6.exists() or cache6.stat().st_size < 10:
                    r = await client.get(url6)
                    r.raise_for_status()
                    cache6.write_bytes(r.content)
                entries.extend(_parse_cloud("cloudflare", cache6.read_bytes()))
            except httpx.HTTPError:
                pass
    return entries


def _parse_cloud(provider: str, raw: bytes) -> list[PrefixEntry]:
    text = raw.decode("utf-8", "ignore")
    out: list[PrefixEntry] = []
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError:
            return out
        if provider == "aws":
            for p in doc.get("prefixes", []):
                if p.get("ip_prefix"):
                    out.append(PrefixEntry(p["ip_prefix"], "aws"))
            for p in doc.get("ipv6_prefixes", []):
                if p.get("ipv6_prefix"):
                    out.append(PrefixEntry(p["ipv6_prefix"], "aws"))
        elif provider == "gcp":
            for p in doc.get("prefixes", []):
                if p.get("ipv4Prefix"):
                    out.append(PrefixEntry(p["ipv4Prefix"], "gcp"))
                if p.get("ipv6Prefix"):
                    out.append(PrefixEntry(p["ipv6Prefix"], "gcp"))
        elif provider == "fastly":
            for cidr in doc.get("addresses", []) or []:
                out.append(PrefixEntry(cidr, "fastly"))
            for cidr in doc.get("ipv6_addresses", []) or []:
                out.append(PrefixEntry(cidr, "fastly"))
        else:
            for cidr in doc.get("prefixes", []) or []:
                if isinstance(cidr, str):
                    out.append(PrefixEntry(cidr, provider))
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ipaddress.ip_network(line, strict=False)
            except ValueError:
                continue
            out.append(PrefixEntry(line, provider))
    return out


def sample_ips_from_prefix(prefix: str, k: int, rng: random.Random) -> list[str]:
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return []
    if net.num_addresses <= 2:
        return [str(net.network_address)]
    size = min(int(net.num_addresses) - 2, 1 << 24)  # cap giant /8s
    # skip network+broadcast for v4
    offset_max = size if net.version == 6 else int(net.num_addresses) - 2
    offsets = rng.sample(range(1, max(offset_max, 2)), k=min(k, max(offset_max - 1, 1)))
    return [str(net.network_address + off) for off in offsets]


def expand_cloud_to_ips(entries: Iterable[PrefixEntry], k: int, seed: int = 0) -> list[tuple[str, str]]:
    rng = random.Random(seed)
    out: list[tuple[str, str]] = []
    for e in entries:
        for ip in sample_ips_from_prefix(e.prefix, k, rng):
            out.append((ip, e.provider))
    return out


async def build_l3_corpus(
    data_dir: Path,
    *,
    umbrella_top_n: int,
    cloud_providers: list[str],
    dns_resolvers: list[str],
    samples_per_cloud_prefix: int = 3,
    dns_concurrent: int = 200,
    dns_timeout: float = 5.0,
) -> dict:
    domains = await fetch_umbrella(data_dir, umbrella_top_n)
    cloud = await fetch_cloud_ranges(data_dir, cloud_providers)
    print(
        f"[corpus] umbrella={len(domains)} cloud_prefixes={len(cloud)}; "
        f"resolving domains via {dns_resolvers}",
        flush=True,
    )
    dns_results = await resolve_bulk(
        domains, resolvers=dns_resolvers, concurrent=dns_concurrent, timeout=dns_timeout
    )
    domain_ips: list[tuple[str, str]] = []
    for d, ips in dns_results.items():
        for ip in ips:
            domain_ips.append((ip, f"domain:{d}"))
    cloud_ips = expand_cloud_to_ips(cloud, samples_per_cloud_prefix)
    seen: set[str] = set()
    merged: list[tuple[str, str]] = []
    for ip, src in domain_ips + cloud_ips:
        if ip in seen:
            continue
        seen.add(ip)
        merged.append((ip, src))
    return {
        "domains": domains,
        "cloud_prefixes": [e.__dict__ for e in cloud],
        "ips": merged,
        "dns_hit_domains": len(dns_results),
    }
