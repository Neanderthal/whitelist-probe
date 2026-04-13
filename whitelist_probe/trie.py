from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(slots=True)
class PrefixNode:
    prefix: str
    alpha: float            # Beta(alpha, beta) posterior params (alpha-1 = hits weight)
    beta: float
    n_probes: int = 0
    n_hits: int = 0
    provider: str | None = None
    asn: int | None = None
    children_split: bool = False

    @property
    def posterior(self) -> float:
        return self.alpha / (self.alpha + self.beta)

    @property
    def depth(self) -> int:
        return int(self.prefix.split("/", 1)[1])

    def update(self, hits: int, probes: int) -> None:
        self.n_hits += hits
        self.n_probes += probes
        self.alpha += hits
        self.beta += probes - hits


def prior_for(provider: str | None, cfg) -> float:
    if not provider:
        return cfg.prior_default
    p = provider.lower()
    if p in ("aws", "gcp", "azure"):
        return cfg.prior_cloud
    if p in ("cloudflare", "fastly"):
        return cfg.prior_cdn
    if p.startswith("domain:"):
        return cfg.prior_cloud
    if p in ("isp", "transit"):
        return cfg.prior_isp
    if p == "residential":
        return cfg.prior_residential
    if p == "bogon":
        return cfg.prior_bogon
    return cfg.prior_default


def make_node(prefix: str, provider: str | None, cfg, asn: int | None = None) -> PrefixNode:
    pr = prior_for(provider, cfg)
    # Weak prior (pseudo-count = 2) so a few probes dominate it.
    alpha = max(1e-3, pr * 2.0)
    beta = max(1e-3, (1.0 - pr) * 2.0)
    return PrefixNode(prefix=prefix, alpha=alpha, beta=beta, provider=provider, asn=asn)


class Trie:
    """In-memory map of prefix → PrefixNode, plus helpers.

    We use a flat dict keyed by canonical prefix string. pytricia is used only
    when we need longest-prefix-match queries (i.e., mapping an IP back to the
    prefix it was sampled from).
    """

    def __init__(self) -> None:
        self.nodes: dict[str, PrefixNode] = {}
        self._pytricia: object | None = None

    def _ensure_pytricia(self) -> None:
        if self._pytricia is not None:
            return
        try:
            import pytricia  # type: ignore[import-not-found]
        except ImportError:
            self._pytricia = {}
            return
        pt = pytricia.PyTricia(128)
        for pfx in self.nodes:
            pt[pfx] = pfx
        self._pytricia = pt

    def add(self, node: PrefixNode) -> None:
        self.nodes[node.prefix] = node
        self._pytricia = None

    def get(self, prefix: str) -> PrefixNode | None:
        return self.nodes.get(prefix)

    def lookup_ip(self, ip: str) -> PrefixNode | None:
        self._ensure_pytricia()
        pt = self._pytricia
        if pt is None or isinstance(pt, dict):
            return None
        try:
            pfx = pt.get_key(ip)  # pyright: ignore[reportAttributeAccessIssue]
        except (KeyError, ValueError):
            return None
        if pfx is None:
            return None
        return self.nodes.get(pfx)

    def bisect(self, prefix: str) -> tuple[str, str] | None:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return None
        new_len = net.prefixlen + 1
        if net.version == 4 and new_len > 32:
            return None
        if net.version == 6 and new_len > 128:
            return None
        subnets = list(net.subnets(new_prefix=new_len))
        if len(subnets) != 2:
            return None
        return str(subnets[0]), str(subnets[1])

    def coalesce(self, accept_threshold: float) -> list[str]:
        """Bottom-up merge: if both siblings exceed threshold, collapse to parent."""
        accepted = {p for p, n in self.nodes.items() if n.posterior >= accept_threshold}
        # Sort by depth descending so we merge deepest first.
        sorted_prefixes = sorted(accepted, key=lambda p: -int(p.split("/", 1)[1]))
        merged: set[str] = set(accepted)
        for p in sorted_prefixes:
            if p not in merged:
                continue
            net = ipaddress.ip_network(p, strict=False)
            if net.prefixlen == 0:
                continue
            parent = net.supernet(new_prefix=net.prefixlen - 1)
            sibling = None
            for sub in parent.subnets(new_prefix=net.prefixlen):
                if str(sub) != p:
                    sibling = str(sub)
                    break
            if sibling and sibling in merged:
                merged.discard(p)
                merged.discard(sibling)
                merged.add(str(parent))
        # Collapse transitively: one more pass if any merges happened at depth d,
        # parents at depth d-1 may now themselves be paired.
        changed = True
        while changed:
            changed = False
            by_depth: dict[int, list[str]] = {}
            for p in merged:
                d = int(p.split("/", 1)[1])
                by_depth.setdefault(d, []).append(p)
            for d in sorted(by_depth.keys(), reverse=True):
                if d == 0:
                    continue
                pairs: dict[str, list[str]] = {}
                for p in by_depth[d]:
                    parent = str(ipaddress.ip_network(p, strict=False).supernet(new_prefix=d - 1))
                    pairs.setdefault(parent, []).append(p)
                for parent, kids in pairs.items():
                    if len(kids) == 2:
                        merged.discard(kids[0])
                        merged.discard(kids[1])
                        merged.add(parent)
                        changed = True
        return sorted(merged, key=lambda p: (ipaddress.ip_network(p, strict=False).version, ipaddress.ip_network(p, strict=False).network_address))

    def accepted_prefixes(self, accept_threshold: float) -> list[PrefixNode]:
        return [n for n in self.nodes.values() if n.posterior >= accept_threshold]

    def rejected_prefixes(self, reject_threshold: float) -> list[PrefixNode]:
        return [n for n in self.nodes.values() if n.posterior <= reject_threshold]

    def uncertain_prefixes(self, lo: float, hi: float) -> list[PrefixNode]:
        return [n for n in self.nodes.values() if lo < n.posterior < hi]

    def __iter__(self) -> Iterator[PrefixNode]:
        return iter(self.nodes.values())

    def __len__(self) -> int:
        return len(self.nodes)


@dataclass(slots=True)
class SprtResult:
    decision: str  # 'reject' | 'accept' | 'continue'
    log_lr: float


def sprt_step(n_hits: int, n_probes: int, p0: float, p1: float, alpha: float = 0.05, beta: float = 0.05) -> SprtResult:
    """Wald's sequential probability ratio test.

    H0: hit-rate = p0 (not whitelisted)
    H1: hit-rate = p1 (whitelisted)
    """
    import math

    if n_probes == 0:
        return SprtResult(decision="continue", log_lr=0.0)
    p0 = max(min(p0, 0.99), 1e-6)
    p1 = max(min(p1, 0.99), 1e-6)
    log_lr = n_hits * math.log(p1 / p0) + (n_probes - n_hits) * math.log((1 - p1) / (1 - p0))
    A = math.log((1 - beta) / alpha)
    B = math.log(beta / (1 - alpha))
    if log_lr >= A:
        return SprtResult(decision="accept", log_lr=log_lr)
    if log_lr <= B:
        return SprtResult(decision="reject", log_lr=log_lr)
    return SprtResult(decision="continue", log_lr=log_lr)
