from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from whitelist_probe.calibrate import CalibrationProfile
from whitelist_probe.config import Config
from whitelist_probe.probe import (
    DnsResult,
    Hop,
    dns_query,
    ipv6_available,
    public_egress_ip,
    resolve_bulk,
    tcp_connect,
    tls_handshake,
    traceroute_tcp,
)
from whitelist_probe.safety import RateGate, RateLimiter
from whitelist_probe.storage import Db


@dataclass(slots=True)
class Phase0Verdict:
    filter_model: str = "unknown"
    filter_location: str = "unknown"
    carrier: dict = field(default_factory=dict)
    recommended_phase1: str = "all"
    confidence: float = 0.0
    evidence: dict = field(default_factory=dict)


def _print_verdict_summary(label: str, results: list[dict]) -> None:
    counts: dict[str, int] = {}
    for r in results:
        v = r.get("verdict", "?")
        counts[v] = counts.get(v, 0) + 1
    print(f"[phase0]{label}: {counts}", flush=True)


def _parse_host_port(s: str) -> tuple[str, int]:
    if ":" in s and not s.startswith("["):
        host, _, port = s.rpartition(":")
        return host, int(port)
    return s, 443


async def _probe_ip_set(
    cfg: Config, db: Db, run_id: str, targets: list[str], label: str, limiter: RateLimiter
) -> list[dict]:
    out: list[dict] = []
    for t in targets:
        ip, port = _parse_host_port(t)
        async with RateGate(limiter):
            r = await tcp_connect(ip, port, timeout=cfg.timeouts.tcp_connect)
        db.record_probe(
            run_id,
            ip=ip,
            port=port,
            proto="tcp",
            verdict=r.verdict,
            latency_ms=r.latency_ms,
            extra={"label": label, "error": r.error},
        )
        out.append({"target": t, "verdict": r.verdict, "latency_ms": r.latency_ms})
    return out


async def _dns_diff(
    cfg: Config,
    db: Db,
    run_id: str,
    domains: list[str],
    resolvers: list[str],
    limiter: RateLimiter,
) -> dict:
    matrix: dict[str, dict[str, dict]] = {}
    for domain in domains:
        matrix[domain] = {}
        for rv in resolvers:
            async with RateGate(limiter):
                r: DnsResult = await dns_query(rv, domain, "A", cfg.timeouts.dns_query)
            db.record_dns(run_id, domain, rv, r.rcode, r.answers)
            matrix[domain][rv] = {
                "verdict": r.verdict,
                "rcode": r.rcode,
                "answers": r.answers,
            }
    # classify
    classification: dict[str, str] = {}
    for domain, per in matrix.items():
        public = [per[rv] for rv in resolvers if rv != resolvers[0]]  # treat first as carrier-candidate
        carrier = per[resolvers[0]]
        ext_answers: set[str] = set()
        for p in public:
            ext_answers.update(p["answers"])
        car_answers = set(carrier["answers"])
        if carrier["verdict"] == "nxdomain" and any(p["verdict"] == "ok" and p["answers"] for p in public):
            classification[domain] = "nxdomain_hijack"
        elif car_answers and ext_answers and car_answers.isdisjoint(ext_answers):
            classification[domain] = "poisoned"
        elif carrier["verdict"] == "ok" and not car_answers and any(p["answers"] for p in public):
            classification[domain] = "nodata_hijack"
        elif carrier["verdict"] == "ok" and len(car_answers.intersection(ext_answers)) > 0:
            classification[domain] = "consistent"
        else:
            classification[domain] = "inconclusive"
    return {"matrix": matrix, "classification": classification}


async def _mtr_trace(
    cfg: Config, targets: list[str], limiter: RateLimiter
) -> dict[str, list[Hop]]:
    out: dict[str, list[Hop]] = {}
    for t in targets:
        ip, port = _parse_host_port(t)
        async with RateGate(limiter):
            hops = await traceroute_tcp(ip, port, max_hops=20, timeout=cfg.timeouts.mtr_total)
        out[t] = hops
    return out


def _filter_location_from_traces(
    allowed: dict[str, list[Hop]], blocked: dict[str, list[Hop]]
) -> str:
    allowed_hops = [len(h) for h in allowed.values() if h]
    blocked_hops = [len(h) for h in blocked.values() if h]
    if not allowed_hops or not blocked_hops:
        return "unknown"
    avg_blocked = sum(blocked_hops) / len(blocked_hops)
    avg_allowed = sum(allowed_hops) / len(allowed_hops)
    if avg_blocked <= 1.5:
        return "phone"
    if avg_blocked <= 4:
        return "carrier_edge"
    if avg_blocked < avg_allowed - 1:
        return "carrier_core"
    return "upstream"


async def _sni_variation_test(
    cfg: Config,
    db: Db,
    run_id: str,
    anchor_ip: str,
    snis: list[str],
    limiter: RateLimiter,
) -> dict[str, str]:
    results: dict[str, str] = {}
    for sni in snis:
        async with RateGate(limiter):
            r = await tls_handshake(anchor_ip, 443, sni, timeout=cfg.timeouts.tls_handshake)
        db.record_probe(
            run_id,
            ip=anchor_ip,
            port=443,
            proto="tls",
            sni=sni,
            verdict=r.verdict,
            latency_ms=r.latency_ms,
            extra={"label": "sni_variation"},
        )
        results[sni] = r.verdict
    return results


async def _bare_ip_test(
    cfg: Config, db: Db, run_id: str, ip: str, limiter: RateLimiter
) -> dict:
    async with RateGate(limiter):
        tcp = await tcp_connect(ip, 443, timeout=cfg.timeouts.tcp_connect)
    db.record_probe(
        run_id,
        ip=ip,
        port=443,
        proto="tcp",
        verdict=tcp.verdict,
        latency_ms=tcp.latency_ms,
        extra={"label": "bare_ip"},
    )
    async with RateGate(limiter):
        tls = await tls_handshake(ip, 443, ip, timeout=cfg.timeouts.tls_handshake)
    db.record_probe(
        run_id,
        ip=ip,
        port=443,
        proto="tls",
        sni=ip,
        verdict=tls.verdict,
        latency_ms=tls.latency_ms,
        extra={"label": "bare_ip_sni_is_ip"},
    )
    return {"tcp": tcp.verdict, "tls_with_ip_sni": tls.verdict}


def _asn_lookup(ip: str | None) -> dict:
    if not ip:
        return {"asn": None, "as_name": None}
    import warnings

    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=SyntaxWarning)
            import pyasn  # type: ignore[import-not-found]
    except ImportError:
        return {"asn": None, "as_name": None, "error": "pyasn not installed"}
    for name in ("ipasn.dat", "ipasn_20240501.dat"):
        try:
            asn_db = pyasn.pyasn(name)
            asn, prefix = asn_db.lookup(ip)
            return {"asn": asn, "prefix": prefix}
        except Exception:  # noqa: BLE001
            continue
    return {"asn": None, "as_name": None, "note": "no pyasn db file found"}


def _decide_model(ev: dict) -> tuple[str, str, float]:
    blocked_tcp = ev.get("blocked_controls", [])
    allowed_tcp = ev.get("allowed_controls", [])
    dns_class = ev.get("dns", {}).get("classification", {})
    sni_test = ev.get("sni_variation", {})
    ipv6 = ev.get("ipv6", {})

    allowed_reachable = sum(1 for r in allowed_tcp if r.get("verdict") in ("open", "closed"))
    blocked_filtered = sum(1 for r in blocked_tcp if r.get("verdict") == "filtered")
    blocked_reachable = sum(1 for r in blocked_tcp if r.get("verdict") in ("open", "closed"))

    manipulated = sum(1 for c in dns_class.values() if c in ("nxdomain_hijack", "poisoned", "nodata_hijack"))
    sni_accept = sum(1 for v in sni_test.values() if v == "handshake_ok")
    sni_reject = sum(1 for v in sni_test.values() if v in ("tcp_rst", "tls_alert", "silent_drop"))

    ipv6_bypass = ipv6.get("bypass", False)

    has_dns = manipulated >= 2
    has_sni = sni_accept > 0 and sni_reject > 0
    has_l3 = blocked_filtered >= max(1, len(blocked_tcp) // 2) and allowed_reachable >= 1

    if has_l3 and has_sni:
        model = "mixed"
        rec = "all"
    elif has_sni:
        model = "SNI"
        rec = "sni"
    elif has_dns and not has_l3:
        model = "DNS"
        rec = "dns"
    elif has_l3:
        model = "L3"
        rec = "l3"
    elif ipv6_bypass:
        model = "ipv6_bypass"
        rec = "l3"
    elif blocked_reachable == len(blocked_tcp) and blocked_tcp:
        model = "none"
        rec = "l3"
    else:
        model = "unknown"
        rec = "all"

    total = (len(blocked_tcp) + len(allowed_tcp) + len(dns_class) + len(sni_test)) or 1
    confidence = min(
        1.0,
        (allowed_reachable + blocked_filtered + manipulated + sni_accept + sni_reject) / total,
    )
    return model, rec, confidence


async def run_characterize(cfg: Config, db: Db) -> Phase0Verdict:
    run_id = db.start_run("characterize", asdict(cfg.phase0))
    limiter = RateLimiter(cfg.rate.qps, cfg.rate.concurrent, cfg.rate.jitter_ms)
    verdict = Phase0Verdict()

    print("[phase0] 1/9 egress identity...", flush=True)
    egress = public_egress_ip()
    asn_info = _asn_lookup(egress)
    verdict.carrier = {"public_ip": egress, **asn_info}
    print(f"[phase0]     egress={egress} asn={asn_info}", flush=True)

    print(f"[phase0] 2/9 probing {len(cfg.phase0.known_allowed)} known-allowed anchors...", flush=True)
    allowed_ctrl = await _probe_ip_set(
        cfg, db, run_id, cfg.phase0.known_allowed, "allowed_control", limiter
    )
    _print_verdict_summary("     allowed_ctrl", allowed_ctrl)

    print(
        f"[phase0] 3/9 DNS-resolving {len(cfg.phase0.likely_blocked_domains)} likely-blocked domains...",
        flush=True,
    )
    blocked_domain_ips = await resolve_bulk(
        cfg.phase0.likely_blocked_domains,
        resolvers=[cfg.corpus.bulk_dns_resolvers[0]],
        concurrent=20,
        timeout=cfg.timeouts.dns_query,
    )
    blocked_targets: list[str] = []
    for ips in blocked_domain_ips.values():
        if ips:
            blocked_targets.append(f"{ips[0]}:443")
    print(
        f"[phase0] 4/9 probing {len(blocked_targets)} blocked-control IPs...", flush=True
    )
    blocked_ctrl = await _probe_ip_set(cfg, db, run_id, blocked_targets, "blocked_control", limiter)
    _print_verdict_summary("     blocked_ctrl", blocked_ctrl)

    print("[phase0] 5/9 mtr triangulation (may be slow if mtr missing — instant skip)...", flush=True)
    tr_targets_allowed = cfg.phase0.known_allowed[:3]
    tr_targets_blocked = blocked_targets[:3]
    mtr_allowed = await _mtr_trace(cfg, tr_targets_allowed, limiter)
    mtr_blocked = await _mtr_trace(cfg, tr_targets_blocked, limiter)
    filter_location = _filter_location_from_traces(mtr_allowed, mtr_blocked)
    verdict.filter_location = filter_location
    print(f"[phase0]     filter_location={filter_location}", flush=True)

    print("[phase0] 6/9 SNI variation test...", flush=True)
    anchor = cfg.phase0.anchor_ips[0] if cfg.phase0.anchor_ips else "1.1.1.1"
    sni_test = await _sni_variation_test(
        cfg,
        db,
        run_id,
        anchor,
        ["cloudflare.com", *cfg.phase0.likely_blocked_domains[:4]],
        limiter,
    )
    print(f"[phase0]     snis={sni_test}", flush=True)

    print("[phase0] 7/9 DNS resolver diff (carrier vs public)...", flush=True)
    carrier_resolver = _detect_carrier_resolver() or cfg.phase0.public_resolvers[0]
    resolvers_order = [
        carrier_resolver,
        *[r for r in cfg.phase0.public_resolvers if r != carrier_resolver],
    ]
    print(f"[phase0]     carrier_resolver={carrier_resolver}", flush=True)
    dns_report = await _dns_diff(
        cfg,
        db,
        run_id,
        cfg.phase0.likely_blocked_domains + cfg.phase0.known_allowed_domains,
        resolvers_order,
        limiter,
    )
    _manip = sum(
        1
        for c in dns_report["classification"].values()
        if c in ("nxdomain_hijack", "poisoned", "nodata_hijack")
    )
    print(f"[phase0]     manipulated={_manip}/{len(dns_report['classification'])}", flush=True)

    print("[phase0] 8/9 IPv6 reachability check...", flush=True)
    ipv6_ev: dict = {"available": ipv6_available()}
    if ipv6_ev["available"]:
        try:
            v6_targets = await resolve_bulk(
                cfg.phase0.likely_blocked_domains[:3],
                resolvers=[cfg.corpus.bulk_dns_resolvers[0]],
                concurrent=5,
                timeout=cfg.timeouts.dns_query,
            )
            v6_ips: list[str] = []
            for dom, _ips in v6_targets.items():
                r6 = await dns_query(
                    cfg.corpus.bulk_dns_resolvers[0], dom, "AAAA", cfg.timeouts.dns_query
                )
                if r6.verdict == "ok":
                    v6_ips.extend(r6.answers)
            ipv6_probes: list[dict] = []
            for ip in v6_ips[:3]:
                async with RateGate(limiter):
                    r = await tcp_connect(ip, 443, timeout=cfg.timeouts.tcp_connect)
                db.record_probe(
                    run_id,
                    ip=ip,
                    port=443,
                    proto="tcp6",
                    verdict=r.verdict,
                    latency_ms=r.latency_ms,
                    extra={"label": "ipv6_probe"},
                )
                ipv6_probes.append({"ip": ip, "verdict": r.verdict})
            ipv6_ev["probes"] = ipv6_probes
            ipv6_ev["bypass"] = any(p["verdict"] in ("open", "closed") for p in ipv6_probes)
        except Exception as e:  # noqa: BLE001
            ipv6_ev["error"] = str(e)
    print(
        f"[phase0]     ipv6_available={ipv6_ev.get('available')} bypass={ipv6_ev.get('bypass')}",
        flush=True,
    )

    print("[phase0] 9/9 bare-IP test (blocked IP with raw TCP + IP-as-SNI)...", flush=True)
    bare: dict = {}
    if blocked_targets:
        ip, _ = _parse_host_port(blocked_targets[0])
        bare = await _bare_ip_test(cfg, db, run_id, ip, limiter)
    print(f"[phase0]     bare={bare}", flush=True)

    evidence = {
        "allowed_controls": allowed_ctrl,
        "blocked_controls": blocked_ctrl,
        "blocked_domain_ips": {k: v for k, v in blocked_domain_ips.items()},
        "mtr_allowed": {k: [h.__dict__ for h in v] for k, v in mtr_allowed.items()},
        "mtr_blocked": {k: [h.__dict__ for h in v] for k, v in mtr_blocked.items()},
        "sni_variation": sni_test,
        "dns": dns_report,
        "ipv6": ipv6_ev,
        "bare_ip": bare,
        "carrier_resolver_guess": carrier_resolver,
    }
    model, rec, conf = _decide_model(evidence)
    verdict.filter_model = model
    verdict.recommended_phase1 = rec
    verdict.confidence = conf
    verdict.evidence = evidence

    profile = _build_calibration(allowed_ctrl, blocked_ctrl)
    db.set_kv("calibration_profile", profile.to_dict())

    db.finish_run(run_id, asdict(verdict))
    _write_phase0_reports(cfg, verdict)
    print(
        f"[phase0] done: model={verdict.filter_model} location={verdict.filter_location} "
        f"recommended={verdict.recommended_phase1} confidence={verdict.confidence:.2f}",
        flush=True,
    )
    return verdict


def _build_calibration(allowed_ctrl: list[dict], blocked_ctrl: list[dict]) -> CalibrationProfile:
    from whitelist_probe.probe import TcpResult

    prof = CalibrationProfile()
    for r in allowed_ctrl:
        prof.add("allowed", TcpResult(verdict=r["verdict"], latency_ms=r["latency_ms"]))
    for r in blocked_ctrl:
        prof.add("blocked", TcpResult(verdict=r["verdict"], latency_ms=r["latency_ms"]))
    return prof


def _detect_carrier_resolver() -> str | None:
    try:
        text = Path("/etc/resolv.conf").read_text()
    except OSError:
        return None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("nameserver "):
            ns = line.split(None, 1)[1].strip()
            if ns and not ns.startswith("127.") and ns not in ("::1",):
                return ns
    return None


def _write_phase0_reports(cfg: Config, verdict: Phase0Verdict) -> None:
    out_json = cfg.reports_dir / "phase0-characterize.json"
    out_md = cfg.reports_dir / "phase0-characterize.md"
    out_json.write_text(json.dumps(asdict(verdict), indent=2, default=str))
    out_md.write_text(_render_phase0_markdown(verdict))
    print(f"[phase0] => {out_md.resolve()}", flush=True)
    print(f"[phase0] => {out_json.resolve()}", flush=True)


def _render_phase0_markdown(v: Phase0Verdict) -> str:
    lines: list[str] = []
    lines.append("# Phase 0 — Characterize\n")
    lines.append(f"- **Filter model**: `{v.filter_model}`")
    lines.append(f"- **Filter location**: `{v.filter_location}`")
    lines.append(f"- **Recommended Phase 1**: `{v.recommended_phase1}`")
    lines.append(f"- **Confidence**: {v.confidence:.2f}")
    lines.append(f"- **Carrier**: `{v.carrier}`\n")

    lines.append("## Control probes (known allowed)")
    for r in v.evidence.get("allowed_controls", []):
        lines.append(f"- `{r['target']}` → `{r['verdict']}` ({r['latency_ms']:.0f} ms)")

    lines.append("\n## Control probes (likely blocked)")
    for r in v.evidence.get("blocked_controls", []):
        lines.append(f"- `{r['target']}` → `{r['verdict']}` ({r['latency_ms']:.0f} ms)")

    lines.append("\n## SNI variation test")
    for sni, verdict in v.evidence.get("sni_variation", {}).items():
        lines.append(f"- SNI `{sni}` → `{verdict}`")

    lines.append("\n## DNS diff")
    dns_class = v.evidence.get("dns", {}).get("classification", {})
    buckets: dict[str, list[str]] = {}
    for dom, cls in dns_class.items():
        buckets.setdefault(cls, []).append(dom)
    for cls, doms in buckets.items():
        lines.append(f"- `{cls}`: {', '.join(doms)}")

    lines.append("\n## IPv6")
    ipv6 = v.evidence.get("ipv6", {})
    if ipv6.get("available"):
        lines.append(f"- IPv6 available: yes. Bypass observed: {ipv6.get('bypass', False)}")
        for p in ipv6.get("probes", []):
            lines.append(f"  - `{p['ip']}` → `{p['verdict']}`")
    else:
        lines.append("- IPv6 not available.")

    lines.append("\n## Bare-IP test")
    bare = v.evidence.get("bare_ip", {})
    if bare:
        lines.append(f"- tcp: `{bare.get('tcp')}` / tls(sni=ip): `{bare.get('tls_with_ip_sni')}`")

    lines.append("\n## MTR filter-hop triangulation")
    for t, hops in v.evidence.get("mtr_blocked", {}).items():
        hc = len(hops) if hops else 0
        lines.append(f"- blocked `{t}`: dies after {hc} hops")
    for t, hops in v.evidence.get("mtr_allowed", {}).items():
        hc = len(hops) if hops else 0
        lines.append(f"- allowed `{t}`: {hc} hops")

    return "\n".join(lines) + "\n"
