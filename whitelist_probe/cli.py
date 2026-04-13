from __future__ import annotations

import argparse
import asyncio
import shutil
import sys
from datetime import datetime
from pathlib import Path

from whitelist_probe.config import Config, load_config
from whitelist_probe.storage import Db, open_db


def _configure(args: argparse.Namespace) -> Config:
    cfg = load_config()
    if getattr(args, "quick", False):
        # apply quick preset first; explicit flags below can still override
        if args.budget_mb is None:
            args.budget_mb = 50
        if args.umbrella_top_n is None:
            args.umbrella_top_n = 1000
        if args.sni_cap is None:
            args.sni_cap = 500
    if getattr(args, "stealth", False):
        cfg.stealth_enabled = True
        cfg.probe_style = cfg.stealth.probe_style
        cfg.rate.qps = cfg.stealth.qps
        cfg.rate.concurrent = cfg.stealth.concurrent
        cfg.rate.jitter_ms = cfg.stealth.jitter_ms
    if args.qps is not None:
        cfg.rate.qps = args.qps
    if args.concurrent is not None:
        cfg.rate.concurrent = args.concurrent
    if args.budget_mb is not None:
        cfg.budget.halt_mb = args.budget_mb
        cfg.budget.warn_mb = max(1, int(args.budget_mb * 0.5))
    if args.umbrella_top_n is not None:
        cfg.corpus.umbrella_top_n = args.umbrella_top_n
    if args.sni_cap is not None:
        cfg.corpus.sni_cap = args.sni_cap
    cmd = getattr(args, "cmd", None)
    # status/reset don't write reports — no new dir needed
    if cmd in ("status", "reset"):
        return cfg
    # report standalone: reuse the latest run folder that has phase data
    if cmd == "report":
        cfg.run_timestamp = _resolve_report_timestamp(cfg)
    else:
        cfg.run_timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    cfg.reports_dir.mkdir(parents=True, exist_ok=True)
    _update_latest_symlink(cfg)
    return cfg


_PHASE_JSON_NAMES = (
    "phase0-characterize.json",
    "phase1a-scan_l3.json",
    "phase1a-scan_l3-partial.json",
    "phase1b-scan_sni.json",
    "phase1b-scan_sni-partial.json",
    "phase1c-scan_dns.json",
    "phase1c-scan_dns-partial.json",
)


def _has_phase_data(d: Path) -> bool:
    return any((d / name).exists() for name in _PHASE_JSON_NAMES)


def _resolve_report_timestamp(cfg: Config) -> str:
    """Return timestamp of the most recent run folder that has phase data."""
    subdirs = sorted(
        (
            d
            for d in cfg.reports_base_dir.iterdir()
            if d.is_dir() and d.name != "latest" and _has_phase_data(d)
        ),
        key=lambda d: d.stat().st_mtime,
        reverse=True,
    )
    if subdirs:
        return subdirs[0].name
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def _update_latest_symlink(cfg: Config) -> None:
    latest = cfg.reports_base_dir / "latest"
    if latest.is_symlink() or latest.exists():
        latest.unlink()
    latest.symlink_to(cfg.run_timestamp)


async def _cmd_characterize(cfg: Config, _args: argparse.Namespace) -> int:
    from whitelist_probe.characterize import run_characterize

    with open_db(cfg.db_path) as db:
        v = await run_characterize(cfg, db)
    print(f"=> recommended phase1: {v.recommended_phase1}")
    return 0


def _resolve_mode(db: Db, requested: str | None) -> str:
    if requested and requested != "auto":
        return requested
    v = db.latest_verdict("characterize")
    if v:
        return v.get("recommended_phase1", "all")
    return "all"


async def _cmd_scan(cfg: Config, args: argparse.Namespace) -> int:
    from whitelist_probe.scan_dns import run_scan_dns
    from whitelist_probe.scan_l3 import run_scan_l3
    from whitelist_probe.scan_sni import run_scan_sni

    with open_db(cfg.db_path) as db:
        mode = _resolve_mode(db, getattr(args, "mode", None))
        print(f"[cli] scan mode: {mode}")
        if mode in ("l3", "all"):
            await run_scan_l3(cfg, db)
        if mode in ("sni", "all"):
            await run_scan_sni(cfg, db)
        if mode in ("dns", "all"):
            await run_scan_dns(cfg, db)
    return 0


async def _cmd_report(cfg: Config, _args: argparse.Namespace) -> int:
    from whitelist_probe.report import run_report

    with open_db(cfg.db_path) as db:
        out = run_report(cfg, db)
    json_sidecar = cfg.reports_dir / "whitelist-report.json"
    print(f"[report] => {out.resolve()}")
    print(f"[report] => {json_sidecar.resolve()}")
    return 0


async def _cmd_auto(cfg: Config, args: argparse.Namespace) -> int:
    rc = await _cmd_characterize(cfg, args)
    if rc != 0:
        return rc
    rc = await _cmd_scan(cfg, args)
    if rc != 0:
        return rc
    return await _cmd_report(cfg, args)


def _cmd_status(cfg: Config, _args: argparse.Namespace) -> int:
    with open_db(cfg.db_path) as db:
        for phase in ("characterize", "scan_l3", "scan_sni", "scan_dns"):
            run = db.latest_run(phase)
            if not run:
                print(f"{phase}: no runs")
                continue
            counts = db.run_counts(run["run_id"])
            print(
                f"{phase}: run_id={run['run_id']} status={run['status']} "
                f"started={run['started_at']} probes={counts}"
            )
    return 0


def _cmd_reset(cfg: Config, args: argparse.Namespace) -> int:
    if not args.yes:
        print("Refusing to reset without --yes. This deletes data/ and reports/.")
        return 2
    for d in (cfg.data_dir, cfg.reports_base_dir):
        if d.exists():
            shutil.rmtree(d)
            print(f"removed {d}")
        d.mkdir(parents=True, exist_ok=True)
    return 0


# Map aliases back to canonical command names
_CMD_ALIASES: dict[str, str] = {
    "char": "characterize", "c0": "characterize",
    "s": "scan",
    "r": "report",
    "a": "auto",
    "st": "status",
}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wlp",
        description=(
            "Reconstruct the internet whitelist your carrier is enforcing — "
            "black-box, from the client side, over a mobile tether."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "commands:\n"
            "  auto        characterize → scan → report  (recommended starting point)\n"
            "  char        phase 0 only: detect filter type (~5 min, ~5 MB)\n"
            "  scan        phase 1 only: reconstruct the whitelist\n"
            "  report      re-render the report from the last scan\n"
            "  status      show what has run so far\n"
            "  reset       wipe all data and reports\n"
            "\n"
            "quick examples:\n"
            "  wlp auto                 full run, default settings\n"
            "  wlp --quick auto         fast test: 50 MB cap, 1 000 domains\n"
            "  wlp --stealth auto       low-visibility: 5 qps, TLS probes, session gaps\n"
            "  wlp -b 200 char          phase 0 only, 200 MB budget\n"
            "  wlp scan -m sni          force SNI scan\n"
            "  wlp report               re-generate report from last scan\n"
        ),
    )
    p.add_argument(
        "-q", "--qps", type=float, default=None, metavar="N",
        help="probes per second  [default: 30]",
    )
    p.add_argument(
        "-c", "--concurrent", type=int, default=None, metavar="N",
        help="max simultaneous connections  [default: 50]",
    )
    p.add_argument(
        "-b", "--budget-mb", type=int, default=None, metavar="MB",
        help="mobile data cap — hard stop when reached  [default: 1000 MB]",
    )
    p.add_argument(
        "-n", "--domains", type=int, default=None, dest="umbrella_top_n", metavar="N",
        help="how many popular domains to probe  [default: 100 000]",
    )
    p.add_argument(
        "-C", "--sni-limit", type=int, default=None, dest="sni_cap", metavar="N",
        help="max hostnames to test in SNI scan  [default: 50 000]",
    )
    p.add_argument(
        "-s", "--stealth", action="store_true",
        help="low-visibility mode: slower rate, real browser TLS, session gaps",
    )
    p.add_argument(
        "--quick", action="store_true",
        help="fast-test preset: --budget-mb 50  --domains 1000  --sni-limit 500",
    )

    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    sub.add_parser("auto",         help="characterize + scan + report")
    sub.add_parser("characterize", help="phase 0 — detect filter type  (~5 min, ~5 MB)")
    _scan = sub.add_parser("scan", help="phase 1 — reconstruct the whitelist")
    _scan.add_argument(
        "-m", "--mode",
        choices=["auto", "l3", "sni", "dns", "all"],
        default="auto",
        metavar="MODE",
        help="which scan to run: auto (default), l3, sni, dns, all",
    )
    sub.add_parser("report", help="render report from the last scan")
    sub.add_parser("status", help="show latest run per phase")
    _reset = sub.add_parser("reset", help="wipe data/ and reports/")
    _reset.add_argument("--yes", action="store_true", help="confirm destructive wipe")

    return p


def _expand_aliases(argv: list[str]) -> list[str]:
    """Replace a short alias with its canonical subcommand name before argparse sees it."""
    # Flags that consume the next token as their value — skip those tokens.
    value_flags = {"-q", "-c", "-b", "-n", "-C",
                   "--qps", "--concurrent", "--budget-mb", "--domains", "--sni-limit"}
    result = list(argv)
    skip_next = False
    for i, arg in enumerate(result):
        if skip_next:
            skip_next = False
            continue
        if arg in value_flags:
            skip_next = True
            continue
        if not arg.startswith("-"):
            result[i] = _CMD_ALIASES.get(arg, arg)
            break  # first positional is the subcommand; stop here
    return result


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    argv = _expand_aliases(list(sys.argv[1:]) if argv is None else list(argv))
    args = parser.parse_args(argv)
    cfg = _configure(args)

    if args.cmd == "status":
        return _cmd_status(cfg, args)
    if args.cmd == "reset":
        return _cmd_reset(cfg, args)

    handler = {
        "characterize": _cmd_characterize,
        "scan": _cmd_scan,
        "report": _cmd_report,
        "auto": _cmd_auto,
    }[args.cmd]
    try:
        return asyncio.run(handler(cfg, args))
    except KeyboardInterrupt:
        print("\n[cli] interrupted — partial report should be in reports/", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
