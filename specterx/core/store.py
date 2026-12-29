"""SQLite persistence.

Every run is recorded so SpecterX can:
  * survive a crash mid-engagement without losing findings,
  * diff two runs ("what changed since yesterday?"),
  * feed the reporter without holding everything in memory.

Schema is intentionally flat and denormalised — this is an assessment artifact,
not an OLTP system.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from .models import Finding, Host, Service, Severity, Confidence


_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    started   REAL,
    finished  REAL,
    targets   TEXT,
    meta      TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id    INTEGER,
    address   TEXT,
    hostname  TEXT,
    is_up     INTEGER,
    os_guess  TEXT,
    meta      TEXT
);
CREATE TABLE IF NOT EXISTS services (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id    INTEGER,
    address   TEXT,
    port      INTEGER,
    proto     TEXT,
    name      TEXT,
    product   TEXT,
    version   TEXT,
    banner    TEXT,
    cpe       TEXT,
    extra     TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      INTEGER,
    fingerprint TEXT,
    address     TEXT,
    port        INTEGER,
    title       TEXT,
    severity    INTEGER,
    confidence  INTEGER,
    category    TEXT,
    service     TEXT,
    description TEXT,
    evidence    TEXT,
    remediation TEXT,
    cvss        REAL,
    refs        TEXT,
    exploit     TEXT,
    module      TEXT,
    ts          REAL
);
"""


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(_SCHEMA)
        self.run_id: int | None = None

    # ---- run lifecycle ----
    def start_run(self, targets: list[str], meta: dict[str, Any] | None = None) -> int:
        cur = self.db.execute(
            "INSERT INTO runs (started, targets, meta) VALUES (?, ?, ?)",
            (time.time(), json.dumps(targets), json.dumps(meta or {})),
        )
        self.db.commit()
        self.run_id = cur.lastrowid
        return self.run_id

    def finish_run(self) -> None:
        if self.run_id is not None:
            self.db.execute("UPDATE runs SET finished=? WHERE id=?",
                            (time.time(), self.run_id))
            self.db.commit()

    # ---- writes ----
    def save_host(self, host: Host) -> None:
        self.db.execute(
            "INSERT INTO hosts (run_id, address, hostname, is_up, os_guess, meta) "
            "VALUES (?,?,?,?,?,?)",
            (self.run_id, host.address, host.hostname, int(host.is_up),
             host.os_guess, json.dumps(host.meta)),
        )
        for svc in host.services.values():
            self.save_service(host.address, svc)
        for f in host.findings:
            self.save_finding(f)
        self.db.commit()

    def save_service(self, address: str, svc: Service) -> None:
        self.db.execute(
            "INSERT INTO services (run_id, address, port, proto, name, product, "
            "version, banner, cpe, extra) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (self.run_id, address, svc.port, svc.proto, svc.name, svc.product,
             svc.version, svc.banner, svc.cpe, json.dumps(svc.extra)),
        )

    def save_finding(self, f: Finding) -> None:
        self.db.execute(
            "INSERT INTO findings (run_id, fingerprint, address, port, title, "
            "severity, confidence, category, service, description, evidence, "
            "remediation, cvss, refs, exploit, module, ts) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.run_id, f.fingerprint, f.target, f.port, f.title,
             int(f.severity), int(f.confidence), f.category, f.service,
             f.description, f.evidence, f.remediation, f.cvss,
             json.dumps(f.references), json.dumps(f.exploit_hints), f.module, f.ts),
        )

    # ---- reads / diff ----
    def finding_fingerprints(self, run_id: int) -> set[str]:
        rows = self.db.execute(
            "SELECT fingerprint FROM findings WHERE run_id=?", (run_id,))
        return {r["fingerprint"] for r in rows}

    def previous_run_id(self, before: int | None = None) -> int | None:
        before = before if before is not None else (self.run_id or 10**12)
        row = self.db.execute(
            "SELECT id FROM runs WHERE id<? AND finished IS NOT NULL "
            "ORDER BY id DESC LIMIT 1", (before,)).fetchone()
        return row["id"] if row else None

    def diff_against_previous(self) -> dict[str, list[str]]:
        """Return {'new': [...], 'fixed': [...]} fingerprints vs the prior run."""
        if self.run_id is None:
            return {"new": [], "fixed": []}
        prev = self.previous_run_id(self.run_id)
        if prev is None:
            return {"new": [], "fixed": []}
        cur = self.finding_fingerprints(self.run_id)
        old = self.finding_fingerprints(prev)
        return {"new": sorted(cur - old), "fixed": sorted(old - cur)}

    def close(self) -> None:
        self.db.close()
