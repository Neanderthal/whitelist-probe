from __future__ import annotations

import argparse
from pathlib import Path

from whitelist_probe.cli import (
    _CMD_ALIASES,
    _build_parser,
    _configure,
    _expand_aliases,
    _has_phase_data,
    _resolve_report_timestamp,
    _update_latest_symlink,
)
from whitelist_probe.config import Config


def _make_args(**overrides) -> argparse.Namespace:
    """Build an argparse Namespace with the same fields as a parsed CLI call."""
    base = dict(
        qps=None,
        concurrent=None,
        budget_mb=None,
        umbrella_top_n=None,
        sni_cap=None,
        stealth=False,
        quick=False,
        cmd="auto",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _isolate_cfg(monkeypatch, tmp_path: Path) -> None:
    """Redirect _configure's load_config() to use an isolated tmp_path as project root."""
    from whitelist_probe import cli as cli_mod

    def fake_load_config():
        from whitelist_probe.config import Config
        cfg = Config(project_root=tmp_path)
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        cfg.reports_base_dir.mkdir(parents=True, exist_ok=True)
        return cfg

    monkeypatch.setattr(cli_mod, "load_config", fake_load_config)


# ---------- alias expansion ----------


def test_expand_aliases_short_form():
    assert _expand_aliases(["s", "-m", "l3"]) == ["scan", "-m", "l3"]
    assert _expand_aliases(["r"]) == ["report"]
    assert _expand_aliases(["a"]) == ["auto"]
    assert _expand_aliases(["char"]) == ["characterize"]
    assert _expand_aliases(["st"]) == ["status"]


def test_expand_aliases_leaves_canonical_names_alone():
    assert _expand_aliases(["scan", "-m", "sni"]) == ["scan", "-m", "sni"]
    assert _expand_aliases(["auto"]) == ["auto"]


def test_expand_aliases_with_global_flags_before_subcommand():
    assert _expand_aliases(["-b", "50", "a"]) == ["-b", "50", "auto"]
    assert _expand_aliases(["--budget-mb", "50", "s", "-m", "l3"]) == [
        "--budget-mb", "50", "scan", "-m", "l3"
    ]
    assert _expand_aliases(["-q", "5", "-c", "10", "r"]) == [
        "-q", "5", "-c", "10", "report"
    ]


def test_expand_aliases_with_boolean_flags():
    assert _expand_aliases(["--quick", "a"]) == ["--quick", "auto"]
    assert _expand_aliases(["-s", "--quick", "char"]) == ["-s", "--quick", "characterize"]


def test_expand_aliases_empty_argv():
    assert _expand_aliases([]) == []


def test_expand_aliases_does_not_rewrite_later_positionals():
    # Only the first positional (the subcommand) gets mapped.
    # A later "s" as a value of some arg should not become "scan".
    assert _expand_aliases(["s", "s"]) == ["scan", "s"]


def test_cmd_aliases_all_point_to_real_commands():
    parser = _build_parser()
    # Parse each canonical command; if argparse accepts it, it's real.
    valid_cmds = set()
    for canonical in _CMD_ALIASES.values():
        parser.parse_args([canonical] + (["--yes"] if canonical == "reset" else []))
        valid_cmds.add(canonical)
    assert "characterize" in valid_cmds
    assert "scan" in valid_cmds
    assert "report" in valid_cmds
    assert "auto" in valid_cmds
    assert "status" in valid_cmds


# ---------- parser shape ----------


def test_parser_accepts_short_and_long_flags():
    parser = _build_parser()
    a = parser.parse_args(["-b", "50", "-n", "1000", "-C", "200", "auto"])
    assert a.budget_mb == 50
    assert a.umbrella_top_n == 1000
    assert a.sni_cap == 200

    b = parser.parse_args(
        ["--budget-mb", "50", "--domains", "1000", "--sni-limit", "200", "auto"]
    )
    assert b.budget_mb == 50
    assert b.umbrella_top_n == 1000
    assert b.sni_cap == 200


def test_parser_scan_mode_short_and_long():
    parser = _build_parser()
    assert parser.parse_args(["scan", "-m", "sni"]).mode == "sni"
    assert parser.parse_args(["scan", "--mode", "l3"]).mode == "l3"
    # Default is auto
    assert parser.parse_args(["scan"]).mode == "auto"


# ---------- _configure: --quick preset ----------


def test_quick_preset_applies_when_no_explicit_flags(tmp_path: Path, monkeypatch):
    _isolate_cfg(monkeypatch, tmp_path)
    args = _make_args(quick=True, cmd="auto")
    cfg = _configure(args)
    assert cfg.budget.halt_mb == 50
    assert cfg.corpus.umbrella_top_n == 1000
    assert cfg.corpus.sni_cap == 500


def test_quick_preset_does_not_override_explicit_flags(tmp_path: Path, monkeypatch):
    _isolate_cfg(monkeypatch, tmp_path)
    args = _make_args(quick=True, budget_mb=200, cmd="auto")
    cfg = _configure(args)
    assert cfg.budget.halt_mb == 200    # explicit wins
    assert cfg.corpus.umbrella_top_n == 1000  # quick fills remainder
    assert cfg.corpus.sni_cap == 500


def test_stealth_flag_toggles_bundle(tmp_path: Path, monkeypatch):
    _isolate_cfg(monkeypatch, tmp_path)
    args = _make_args(stealth=True, cmd="auto")
    cfg = _configure(args)
    assert cfg.stealth_enabled is True
    assert cfg.rate.qps == cfg.stealth.qps
    assert cfg.probe_style == cfg.stealth.probe_style


def test_configure_creates_timestamped_subdir(tmp_path: Path, monkeypatch):
    _isolate_cfg(monkeypatch, tmp_path)
    args = _make_args(cmd="auto")
    cfg = _configure(args)
    assert cfg.run_timestamp != ""
    assert cfg.reports_dir.exists()
    assert cfg.reports_dir.parent == cfg.reports_base_dir
    # latest symlink points at the new run dir
    latest = cfg.reports_base_dir / "latest"
    assert latest.is_symlink()
    assert latest.resolve() == cfg.reports_dir.resolve()


def test_configure_status_does_not_create_subdir(tmp_path: Path, monkeypatch):
    _isolate_cfg(monkeypatch, tmp_path)
    args = _make_args(cmd="status")
    cfg = _configure(args)
    # status keeps run_timestamp empty and never creates subdir or symlink
    assert cfg.run_timestamp == ""
    assert not (cfg.reports_base_dir / "latest").exists()


def test_configure_reset_does_not_create_subdir(tmp_path: Path, monkeypatch):
    _isolate_cfg(monkeypatch, tmp_path)
    args = _make_args(cmd="reset", yes=False)
    cfg = _configure(args)
    assert cfg.run_timestamp == ""


# ---------- report-folder resolution ----------


def test_has_phase_data_true_when_phase0_present(tmp_path: Path):
    (tmp_path / "phase0-characterize.json").write_text("{}")
    assert _has_phase_data(tmp_path) is True


def test_has_phase_data_false_when_empty(tmp_path: Path):
    assert _has_phase_data(tmp_path) is False


def test_has_phase_data_picks_up_partial_files(tmp_path: Path):
    (tmp_path / "phase1a-scan_l3-partial.json").write_text("{}")
    assert _has_phase_data(tmp_path) is True


def test_resolve_report_timestamp_picks_newest_with_data(tmp_path: Path):
    cfg = Config(project_root=tmp_path)
    cfg.reports_base_dir.mkdir(parents=True, exist_ok=True)
    # Empty newer folder + older one with data → pick older
    empty = cfg.reports_base_dir / "2026-04-14_12-00-00"
    empty.mkdir()
    data = cfg.reports_base_dir / "2026-04-13_12-00-00"
    data.mkdir()
    (data / "phase0-characterize.json").write_text("{}")
    # Make `data` older on disk, otherwise sort order picks `empty`
    import os
    import time
    old_time = time.time() - 3600
    os.utime(data, (old_time, old_time))
    os.utime(empty, (time.time(), time.time()))
    # even though `empty` is newer by mtime, it lacks phase data
    assert _resolve_report_timestamp(cfg) == "2026-04-13_12-00-00"


def test_resolve_report_timestamp_falls_back_to_fresh(tmp_path: Path):
    cfg = Config(project_root=tmp_path)
    cfg.reports_base_dir.mkdir(parents=True, exist_ok=True)
    ts = _resolve_report_timestamp(cfg)
    # No prior runs — returns a fresh YYYY-MM-DD_HH-MM-SS stamp
    assert len(ts) == 19
    assert ts[4] == "-" and ts[10] == "_"


def test_update_latest_symlink_creates_and_replaces(tmp_path: Path):
    cfg = Config(project_root=tmp_path, run_timestamp="2026-04-14_12-00-00")
    cfg.reports_base_dir.mkdir(parents=True, exist_ok=True)
    (cfg.reports_base_dir / cfg.run_timestamp).mkdir()
    _update_latest_symlink(cfg)
    latest = cfg.reports_base_dir / "latest"
    assert latest.is_symlink()
    assert latest.resolve().name == "2026-04-14_12-00-00"

    # Now switch timestamp — old symlink should be replaced
    cfg.run_timestamp = "2026-04-15_08-00-00"
    (cfg.reports_base_dir / cfg.run_timestamp).mkdir()
    _update_latest_symlink(cfg)
    assert latest.resolve().name == "2026-04-15_08-00-00"
