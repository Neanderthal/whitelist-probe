from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(slots=True)
class RateCfg:
    qps: float = 30.0
    concurrent: int = 50
    jitter_ms: int = 50


@dataclass(slots=True)
class TimeoutsCfg:
    tcp_connect: float = 3.0
    tls_handshake: float = 5.0
    dns_query: float = 5.0
    mtr_total: float = 30.0


@dataclass(slots=True)
class BudgetCfg:
    warn_mb: int = 500
    halt_mb: int = 1000
    max_runtime_hours: int = 36


@dataclass(slots=True)
class ScopeCfg:
    skip_reserved: bool = True
    ports: list[int] = field(default_factory=lambda: [443, 80])
    enable_ipv6: bool = True


@dataclass(slots=True)
class CorpusCfg:
    umbrella_top_n: int = 100_000
    sni_cap: int = 50_000
    cloud_providers: list[str] = field(
        default_factory=lambda: ["aws", "gcp", "azure", "cloudflare", "fastly"]
    )
    bulk_dns_resolvers: list[str] = field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])


@dataclass(slots=True)
class Phase0Cfg:
    known_allowed: list[str] = field(default_factory=list)
    known_allowed_domains: list[str] = field(default_factory=list)
    likely_blocked_domains: list[str] = field(default_factory=list)
    public_resolvers: list[str] = field(default_factory=list)
    anchor_ips: list[str] = field(default_factory=list)


@dataclass(slots=True)
class StealthCfg:
    qps: float = 5.0
    concurrent: int = 10
    jitter_ms: int = 200
    session_minutes: float = 15.0
    session_gap_min_minutes: float = 30.0
    session_gap_max_minutes: float = 60.0
    probe_style: str = "tls_http"
    ports: list[int] = field(default_factory=lambda: [443])


@dataclass(slots=True)
class TrieCfg:
    posterior_lower: float = 0.25
    posterior_upper: float = 0.75
    accept_threshold: float = 0.75
    reject_threshold: float = 0.25
    probes_per_prefix: int = 3
    max_bisect_depth: int = 29
    prior_cloud: float = 0.85
    prior_cdn: float = 0.80
    prior_isp: float = 0.30
    prior_residential: float = 0.20
    prior_bogon: float = 0.01
    prior_default: float = 0.40


@dataclass(slots=True)
class Config:
    rate: RateCfg = field(default_factory=RateCfg)
    timeouts: TimeoutsCfg = field(default_factory=TimeoutsCfg)
    budget: BudgetCfg = field(default_factory=BudgetCfg)
    scope: ScopeCfg = field(default_factory=ScopeCfg)
    corpus: CorpusCfg = field(default_factory=CorpusCfg)
    phase0: Phase0Cfg = field(default_factory=Phase0Cfg)
    trie: TrieCfg = field(default_factory=TrieCfg)
    stealth: StealthCfg = field(default_factory=StealthCfg)
    stealth_enabled: bool = False
    probe_style: str = "tcp"  # "tcp" | "tls_http"
    project_root: Path = field(default_factory=lambda: Path.cwd())
    run_timestamp: str = ""  # set by CLI; if empty, reports_dir == reports_base_dir

    @property
    def data_dir(self) -> Path:
        return self.project_root / "data"

    @property
    def reports_base_dir(self) -> Path:
        return self.project_root / "reports"

    @property
    def reports_dir(self) -> Path:
        if self.run_timestamp:
            return self.reports_base_dir / self.run_timestamp
        return self.reports_base_dir

    @property
    def db_path(self) -> Path:
        return self.data_dir / "probes.db"


def _merge(dc_cls, raw: dict | None, base):
    if not raw:
        return base
    fields = {f.name for f in dc_cls.__dataclass_fields__.values()}
    current = {name: getattr(base, name) for name in fields}
    updates = {k: v for k, v in raw.items() if k in fields}
    return dc_cls(**{**current, **updates})


def load_config(path: Path | None = None) -> Config:
    project_root = _find_project_root(path)
    toml_path = project_root / "config.toml"
    raw: dict = {}
    if toml_path.exists():
        raw = tomllib.loads(toml_path.read_text())
    cfg = Config(project_root=project_root)
    cfg.rate = _merge(RateCfg, raw.get("rate"), cfg.rate)
    cfg.timeouts = _merge(TimeoutsCfg, raw.get("timeouts"), cfg.timeouts)
    cfg.budget = _merge(BudgetCfg, raw.get("budget"), cfg.budget)
    cfg.scope = _merge(ScopeCfg, raw.get("scope"), cfg.scope)
    cfg.corpus = _merge(CorpusCfg, raw.get("corpus"), cfg.corpus)
    cfg.phase0 = _merge(Phase0Cfg, raw.get("phase0"), cfg.phase0)
    cfg.trie = _merge(TrieCfg, raw.get("trie"), cfg.trie)
    cfg.stealth = _merge(StealthCfg, raw.get("stealth"), cfg.stealth)
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.reports_base_dir.mkdir(parents=True, exist_ok=True)
    return cfg


def _find_project_root(hint: Path | None) -> Path:
    if hint is not None:
        return hint.resolve()
    here = Path(__file__).resolve().parent.parent
    if (here / "pyproject.toml").exists():
        return here
    return Path.cwd()
