from __future__ import annotations

from pathlib import Path

from whitelist_probe.config import Config, load_config


def test_reports_dir_without_timestamp_is_base(tmp_path: Path) -> None:
    cfg = Config(project_root=tmp_path)
    assert cfg.reports_dir == tmp_path / "reports"
    assert cfg.reports_base_dir == tmp_path / "reports"


def test_reports_dir_uses_timestamp_subfolder(tmp_path: Path) -> None:
    cfg = Config(project_root=tmp_path, run_timestamp="2026-04-14_12-00-00")
    assert cfg.reports_dir == tmp_path / "reports" / "2026-04-14_12-00-00"
    assert cfg.reports_base_dir == tmp_path / "reports"


def test_data_and_db_path_derive_from_project_root(tmp_path: Path) -> None:
    cfg = Config(project_root=tmp_path)
    assert cfg.data_dir == tmp_path / "data"
    assert cfg.db_path == tmp_path / "data" / "probes.db"


def test_defaults_are_sane() -> None:
    cfg = Config()
    assert cfg.rate.qps == 30.0
    assert cfg.rate.concurrent == 50
    assert cfg.budget.halt_mb == 1000
    assert cfg.corpus.umbrella_top_n == 100_000
    assert cfg.corpus.sni_cap == 50_000
    assert cfg.stealth_enabled is False
    assert cfg.probe_style == "tcp"


def test_load_config_merges_toml_values(tmp_path: Path) -> None:
    toml = tmp_path / "config.toml"
    toml.write_text(
        "[rate]\nqps = 7\nconcurrent = 3\n\n[budget]\nhalt_mb = 42\n"
    )
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n")
    cfg = load_config(tmp_path)
    assert cfg.rate.qps == 7
    assert cfg.rate.concurrent == 3
    assert cfg.budget.halt_mb == 42
    # Unspecified sections keep their defaults
    assert cfg.corpus.umbrella_top_n == 100_000


def test_load_config_creates_base_reports_dir(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n")
    cfg = load_config(tmp_path)
    assert cfg.reports_base_dir.exists()
    assert cfg.data_dir.exists()
    # Timestamped subfolder is NOT created by load_config — that's CLI's job
    assert cfg.run_timestamp == ""


def test_load_config_without_toml_uses_defaults(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n")
    cfg = load_config(tmp_path)
    assert cfg.rate.qps == 30.0
    assert cfg.budget.halt_mb == 1000
