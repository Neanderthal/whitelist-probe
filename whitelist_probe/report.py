from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from whitelist_probe.config import Config
from whitelist_probe.insights import compute_insights, render_insights_markdown
from whitelist_probe.storage import Db


@dataclass(slots=True)
class AggregateInputs:
    phase0: dict | None = None
    phase1a: dict | None = None
    phase1b: dict | None = None
    phase1c: dict | None = None


def _read_json_if_exists(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return None


def _pick_latest(reports_dir: Path, base: str) -> Path | None:
    a = reports_dir / f"{base}.json"
    b = reports_dir / f"{base}-partial.json"
    candidates = [p for p in (a, b) if p.exists()]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def collect(cfg: Config) -> AggregateInputs:
    rd = cfg.reports_dir
    return AggregateInputs(
        phase0=_read_json_if_exists(rd / "phase0-characterize.json"),
        phase1a=_read_json_if_exists(p) if (p := _pick_latest(rd, "phase1a-scan_l3")) else None,
        phase1b=_read_json_if_exists(p) if (p := _pick_latest(rd, "phase1b-scan_sni")) else None,
        phase1c=_read_json_if_exists(p) if (p := _pick_latest(rd, "phase1c-scan_dns")) else None,
    )


def render(_cfg: Config, inputs: AggregateInputs, insights_md: str = "") -> str:
    lines: list[str] = []
    lines.append("# Whitelist reconstruction report\n")

    p0 = inputs.phase0
    if p0:
        lines.append("## Summary")
        lines.append(f"- **Filter model**: `{p0.get('filter_model')}`")
        lines.append(f"- **Filter location**: `{p0.get('filter_location')}`")
        lines.append(f"- **Recommended Phase 1**: `{p0.get('recommended_phase1')}`")
        lines.append(f"- **Confidence**: {p0.get('confidence', 0):.2f}")
        lines.append(f"- **Carrier**: `{p0.get('carrier')}`\n")
    else:
        lines.append("## Summary\n")
        lines.append("_Phase 0 has not been run. Run `uv run -m whitelist_probe characterize` first._\n")

    if insights_md:
        lines.append(insights_md)

    if p0:
        lines.append("## Phase 0 evidence")
        ev = p0.get("evidence", {})
        lines.append(f"- Allowed-control success rate: {_rate(ev.get('allowed_controls', []), 'open')}")
        lines.append(f"- Blocked-control filtered rate: {_rate(ev.get('blocked_controls', []), 'filtered')}")
        sni = ev.get("sni_variation", {})
        if sni:
            ok = sum(1 for v in sni.values() if v == "handshake_ok")
            lines.append(f"- SNI variation: {ok}/{len(sni)} accepted")
        dns_cls = ev.get("dns", {}).get("classification", {})
        if dns_cls:
            manip = sum(1 for v in dns_cls.values() if v in ("nxdomain_hijack", "poisoned", "nodata_hijack"))
            lines.append(f"- DNS manipulation: {manip}/{len(dns_cls)} domains manipulated")
        lines.append("")

    lines.append("## Reconstructed whitelist\n")

    if inputs.phase1a:
        lines.append("### L3 (CIDR set)")
        cidrs = inputs.phase1a.get("accepted_cidrs", [])
        stats = inputs.phase1a.get("stats", {})
        lines.append(
            f"- {len(cidrs)} coalesced CIDRs from {stats.get('total_probes', 0)} probes, "
            f"{stats.get('mb_spent', 0):.1f} MB\n"
        )
        lines.append("```")
        for c in cidrs[:200]:
            lines.append(c)
        if len(cidrs) > 200:
            lines.append(f"... {len(cidrs) - 200} more in phase1a-scan_l3.json")
        lines.append("```\n")
        pp = inputs.phase1a.get("per_provider", {})
        if pp:
            lines.append("Per-provider counts (pre-coalesce):")
            for p, n in sorted(pp.items(), key=lambda kv: -kv[1]):
                lines.append(f"- {p}: {n}")
            lines.append("")

    if inputs.phase1b:
        lines.append("### SNI (hostname whitelist)")
        snis = inputs.phase1b.get("whitelisted_snis", [])
        buckets = inputs.phase1b.get("etld1_buckets", {})
        lines.append(f"- {len(snis)} accepted SNIs, {len(buckets)} eTLD+1 buckets\n")
        lines.append("Top buckets:")
        for b, n in sorted(buckets.items(), key=lambda kv: -kv[1])[:30]:
            lines.append(f"- {b}: {n}")
        lines.append("")

    if inputs.phase1c:
        lines.append("### DNS (manipulation map)")
        counts = inputs.phase1c.get("counts", {})
        lines.append(f"- classifications: {counts}")
        samples = inputs.phase1c.get("samples", {})
        for cls in ("nxdomain_hijack", "nodata_hijack", "poisoned"):
            if cls not in samples:
                continue
            lines.append(f"\n**{cls}** examples:")
            for s in samples[cls][:5]:
                lines.append(f"- `{s['domain']}`")
        lines.append("")

    if not any((inputs.phase1a, inputs.phase1b, inputs.phase1c)):
        lines.append("_No Phase 1 results yet. Run `uv run -m whitelist_probe scan`._\n")

    lines.append("\n## Confidence & caveats\n")
    lines.append(
        "- Posterior probabilities are Beta-Binomial estimates over a small probe budget. "
        "Prefixes with few probes or close-to-threshold posteriors should be treated as uncertain."
    )
    lines.append(
        "- Anycast / CDN edge reachability does not imply the entire advertised range is whitelisted — "
        "you only confirmed reachability to the nearest PoP."
    )
    lines.append(
        "- A partial run (SIGINT or byte-budget halt) produces a best-effort report from whatever "
        "probes completed; re-run to resume."
    )
    return "\n".join(lines) + "\n"


def _rate(items: list[dict], target_verdict: str) -> str:
    if not items:
        return "n/a"
    n = sum(1 for i in items if i.get("verdict") == target_verdict)
    return f"{n}/{len(items)} ({100*n/len(items):.0f}%)"


def run_report(cfg: Config, db: Db) -> Path:
    inputs = collect(cfg)
    insights = compute_insights(
        cfg, db, inputs.phase0, inputs.phase1a, inputs.phase1b, inputs.phase1c
    )
    insights_md = render_insights_markdown(insights)
    md = render(cfg, inputs, insights_md=insights_md)
    out = cfg.reports_dir / "whitelist-report.md"
    out.write_text(md)
    status_json = cfg.reports_dir / "whitelist-report.json"
    status_json.write_text(
        json.dumps(
            {
                "phase0": inputs.phase0,
                "phase1a": inputs.phase1a,
                "phase1b": inputs.phase1b,
                "phase1c": inputs.phase1c,
                "insights": insights.to_dict(),
            },
            indent=2,
            default=str,
        )
    )
    db.set_kv("last_report_path", str(out))
    return out
