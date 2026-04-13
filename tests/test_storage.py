from __future__ import annotations

from pathlib import Path

from whitelist_probe.storage import Db, open_db


def test_db_open_creates_file_and_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "probes.db"
    db = Db.open(db_path)
    try:
        assert db_path.exists()
        # Schema present — querying an expected table doesn't raise
        db.conn.execute("SELECT 1 FROM runs LIMIT 1").fetchall()
        db.conn.execute("SELECT 1 FROM probes LIMIT 1").fetchall()
    finally:
        db.close()


def test_open_db_context_manager(tmp_path: Path) -> None:
    with open_db(tmp_path / "probes.db") as db:
        assert isinstance(db, Db)


def test_start_and_finish_run_roundtrip(tmp_path: Path) -> None:
    with open_db(tmp_path / "probes.db") as db:
        run_id = db.start_run("scan_l3", {"qps": 30})
        assert len(run_id) == 12
        run = db.latest_run("scan_l3")
        assert run is not None
        assert run["run_id"] == run_id
        assert run["status"] == "running"

        db.finish_run(run_id, {"accepted_cidrs": ["1.2.3.0/24"]}, status="completed")
        run = db.latest_run("scan_l3")
        assert run["status"] == "completed"


def test_latest_verdict_returns_parsed_json(tmp_path: Path) -> None:
    with open_db(tmp_path / "probes.db") as db:
        run_id = db.start_run("characterize", {})
        db.finish_run(run_id, {"filter_model": "SNI", "recommended_phase1": "sni"})
        v = db.latest_verdict("characterize")
        assert v == {"filter_model": "SNI", "recommended_phase1": "sni"}


def test_latest_verdict_none_when_no_runs(tmp_path: Path) -> None:
    with open_db(tmp_path / "probes.db") as db:
        assert db.latest_verdict("characterize") is None


def test_record_probe_and_run_counts(tmp_path: Path) -> None:
    with open_db(tmp_path / "probes.db") as db:
        run_id = db.start_run("scan_l3", {})
        db.record_probe(run_id, ip="1.1.1.1", port=443, proto="tcp", verdict="open")
        db.record_probe(run_id, ip="1.1.1.2", port=443, proto="tcp", verdict="open")
        db.record_probe(run_id, ip="1.1.1.3", port=443, proto="tcp", verdict="filtered")
        counts = db.run_counts(run_id)
        assert counts == {"open": 2, "filtered": 1}


def test_checkpoint_roundtrip(tmp_path: Path) -> None:
    import json
    with open_db(tmp_path / "probes.db") as db:
        run_id = db.start_run("scan_l3", {})
        db.checkpoint(run_id, probes_done=100, bytes_spent=12345, state={"cursor": "A"})
        cp = db.get_checkpoint(run_id)
        assert cp is not None
        assert cp["probes_done"] == 100
        assert cp["bytes_spent"] == 12345
        assert json.loads(cp["state_blob"]) == {"cursor": "A"}


def test_checkpoint_upserts_on_same_run(tmp_path: Path) -> None:
    with open_db(tmp_path / "probes.db") as db:
        run_id = db.start_run("scan_l3", {})
        db.checkpoint(run_id, probes_done=100, bytes_spent=100)
        db.checkpoint(run_id, probes_done=200, bytes_spent=200)
        cp = db.get_checkpoint(run_id)
        assert cp is not None
        assert cp["probes_done"] == 200    # latest wins


def test_kv_set_and_get(tmp_path: Path) -> None:
    with open_db(tmp_path / "probes.db") as db:
        db.set_kv("last_calibration", {"rtt_ms": 42})
        assert db.get_kv("last_calibration") == {"rtt_ms": 42}
        assert db.get_kv("missing") is None


def test_domain_ips_roundtrip(tmp_path: Path) -> None:
    with open_db(tmp_path / "probes.db") as db:
        db.record_domain_ips([
            ("google.com", 1, "142.250.1.1", "google"),
            ("google.com", 1, "142.250.1.2", "google"),
            ("cloudflare.com", 1, "104.16.0.1", "cloudflare"),
        ])
        rows = db.iter_domain_ips()
        assert len(rows) == 3
        domains = {r[0] for r in rows}
        assert domains == {"google.com", "cloudflare.com"}
