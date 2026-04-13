from __future__ import annotations

import json
import sqlite3
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    phase TEXT NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    config_json TEXT,
    verdict_json TEXT,
    status TEXT NOT NULL DEFAULT 'running'
);

CREATE TABLE IF NOT EXISTS probes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    ts REAL NOT NULL,
    ip TEXT,
    port INTEGER,
    proto TEXT,
    sni TEXT,
    resolver TEXT,
    domain TEXT,
    verdict TEXT,
    latency_ms REAL,
    ttl INTEGER,
    extra_json TEXT,
    FOREIGN KEY (run_id) REFERENCES runs(run_id)
);
CREATE INDEX IF NOT EXISTS idx_probes_run ON probes(run_id);
CREATE INDEX IF NOT EXISTS idx_probes_ip ON probes(ip);

CREATE TABLE IF NOT EXISTS prefixes (
    prefix TEXT PRIMARY KEY,
    posterior REAL NOT NULL,
    n_probes INTEGER NOT NULL,
    n_hits INTEGER NOT NULL,
    asn INTEGER,
    last_seen REAL,
    status TEXT NOT NULL DEFAULT 'pending'
);

CREATE TABLE IF NOT EXISTS sni_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    sni TEXT NOT NULL,
    anchor_ip TEXT NOT NULL,
    verdict TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sni_run ON sni_results(run_id);
CREATE INDEX IF NOT EXISTS idx_sni_sni ON sni_results(sni);

CREATE TABLE IF NOT EXISTS dns_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    resolver TEXT NOT NULL,
    rcode TEXT,
    answer_json TEXT,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dns_run ON dns_results(run_id);
CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_results(domain);

CREATE TABLE IF NOT EXISTS checkpoints (
    run_id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    probes_done INTEGER NOT NULL,
    bytes_spent INTEGER NOT NULL,
    state_blob TEXT
);

CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_ips (
    domain TEXT NOT NULL,
    rank INTEGER,
    ip TEXT NOT NULL,
    source TEXT,
    PRIMARY KEY (domain, ip)
);
CREATE INDEX IF NOT EXISTS idx_domain_ips_rank ON domain_ips(rank);
"""


@dataclass(slots=True)
class Db:
    path: Path
    conn: sqlite3.Connection

    @classmethod
    def open(cls, path: Path) -> Db:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
        conn.executescript(SCHEMA)
        return cls(path=path, conn=conn)

    def close(self) -> None:
        self.conn.close()

    def start_run(self, phase: str, config: dict[str, Any]) -> str:
        run_id = uuid.uuid4().hex[:12]
        self.conn.execute(
            "INSERT INTO runs(run_id, phase, started_at, config_json, status) VALUES (?, ?, ?, ?, 'running')",
            (run_id, phase, time.time(), json.dumps(config, default=str)),
        )
        return run_id

    def finish_run(self, run_id: str, verdict: dict[str, Any] | None, status: str = "completed") -> None:
        self.conn.execute(
            "UPDATE runs SET ended_at=?, verdict_json=?, status=? WHERE run_id=?",
            (time.time(), json.dumps(verdict, default=str) if verdict else None, status, run_id),
        )

    def record_probe(
        self,
        run_id: str,
        *,
        ip: str | None = None,
        port: int | None = None,
        proto: str | None = None,
        sni: str | None = None,
        resolver: str | None = None,
        domain: str | None = None,
        verdict: str | None = None,
        latency_ms: float | None = None,
        ttl: int | None = None,
        extra: dict | None = None,
    ) -> None:
        self.conn.execute(
            """INSERT INTO probes(run_id, ts, ip, port, proto, sni, resolver, domain,
                                   verdict, latency_ms, ttl, extra_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                run_id,
                time.time(),
                ip,
                port,
                proto,
                sni,
                resolver,
                domain,
                verdict,
                latency_ms,
                ttl,
                json.dumps(extra, default=str) if extra else None,
            ),
        )

    def record_sni(self, run_id: str, sni: str, anchor_ip: str, verdict: str) -> None:
        self.conn.execute(
            "INSERT INTO sni_results(run_id, sni, anchor_ip, verdict, ts) VALUES (?,?,?,?,?)",
            (run_id, sni, anchor_ip, verdict, time.time()),
        )

    def record_dns(
        self, run_id: str, domain: str, resolver: str, rcode: str | None, answer: list[str] | None
    ) -> None:
        self.conn.execute(
            "INSERT INTO dns_results(run_id, domain, resolver, rcode, answer_json, ts) VALUES (?,?,?,?,?,?)",
            (
                run_id,
                domain,
                resolver,
                rcode,
                json.dumps(answer) if answer is not None else None,
                time.time(),
            ),
        )

    def upsert_prefix(
        self, prefix: str, posterior: float, n_probes: int, n_hits: int, asn: int | None, status: str
    ) -> None:
        self.conn.execute(
            """INSERT INTO prefixes(prefix, posterior, n_probes, n_hits, asn, last_seen, status)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(prefix) DO UPDATE SET
                 posterior=excluded.posterior,
                 n_probes=excluded.n_probes,
                 n_hits=excluded.n_hits,
                 asn=COALESCE(excluded.asn, prefixes.asn),
                 last_seen=excluded.last_seen,
                 status=excluded.status""",
            (prefix, posterior, n_probes, n_hits, asn, time.time(), status),
        )

    def checkpoint(self, run_id: str, probes_done: int, bytes_spent: int, state: dict | None = None) -> None:
        self.conn.execute(
            """INSERT INTO checkpoints(run_id, ts, probes_done, bytes_spent, state_blob)
               VALUES (?,?,?,?,?)
               ON CONFLICT(run_id) DO UPDATE SET
                 ts=excluded.ts,
                 probes_done=excluded.probes_done,
                 bytes_spent=excluded.bytes_spent,
                 state_blob=excluded.state_blob""",
            (
                run_id,
                time.time(),
                probes_done,
                bytes_spent,
                json.dumps(state, default=str) if state else None,
            ),
        )

    def get_checkpoint(self, run_id: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM checkpoints WHERE run_id=?", (run_id,)).fetchone()
        if not row:
            return None
        return dict(row)

    def latest_run(self, phase: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM runs WHERE phase=? ORDER BY started_at DESC LIMIT 1",
            (phase,),
        ).fetchone()
        return dict(row) if row else None

    def latest_verdict(self, phase: str) -> dict | None:
        row = self.conn.execute(
            "SELECT verdict_json FROM runs WHERE phase=? AND verdict_json IS NOT NULL "
            "ORDER BY started_at DESC LIMIT 1",
            (phase,),
        ).fetchone()
        if not row or not row["verdict_json"]:
            return None
        return json.loads(row["verdict_json"])

    def set_kv(self, key: str, value: Any) -> None:
        self.conn.execute(
            "INSERT INTO kv(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value, default=str)),
        )

    def get_kv(self, key: str) -> Any:
        row = self.conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else None

    def run_counts(self, run_id: str) -> dict[str, int]:
        c = self.conn.execute(
            "SELECT verdict, COUNT(*) AS n FROM probes WHERE run_id=? GROUP BY verdict", (run_id,)
        ).fetchall()
        return {r["verdict"] or "unknown": r["n"] for r in c}

    def record_domain_ips(self, items: list[tuple[str, int, str, str | None]]) -> None:
        """Bulk insert of (domain, rank, ip, source). Idempotent via PRIMARY KEY."""
        if not items:
            return
        self.conn.executemany(
            "INSERT OR IGNORE INTO domain_ips(domain, rank, ip, source) VALUES (?,?,?,?)",
            items,
        )

    def iter_domain_ips(self, limit: int | None = None) -> list[tuple[str, int, str]]:
        q = "SELECT domain, rank, ip FROM domain_ips ORDER BY rank ASC"
        if limit:
            q += f" LIMIT {int(limit)}"
        return [(r["domain"], r["rank"], r["ip"]) for r in self.conn.execute(q).fetchall()]

    def latency_medians(self) -> dict[str, float | None]:
        """Median latency per verdict across all probes with latency recorded."""
        rows = self.conn.execute(
            "SELECT verdict, latency_ms FROM probes WHERE latency_ms IS NOT NULL"
        ).fetchall()
        by_verdict: dict[str, list[float]] = {}
        for r in rows:
            by_verdict.setdefault(r["verdict"] or "unknown", []).append(r["latency_ms"])
        out: dict[str, float | None] = {}
        for v, samples in by_verdict.items():
            samples.sort()
            n = len(samples)
            out[v] = samples[n // 2] if n else None
        return out


@contextmanager
def open_db(path: Path) -> Iterator[Db]:
    db = Db.open(path)
    try:
        yield db
    finally:
        db.close()
