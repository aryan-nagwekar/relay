"""Transactional credential versions and redacted audit events."""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
from uuid import uuid4

from cryptography.fernet import Fernet


class StoreError(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code


def local_cipher(path):
    path = Path(path)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as file:
            file.write(Fernet.generate_key())
    if path.stat().st_mode & 0o077:
        raise PermissionError("Key file must be private")
    return Fernet(path.read_bytes())


class Store:
    def __init__(self, database, key, clock=time.time, emit=print):
        self.database = database
        self.cipher = local_cipher(key)
        self.clock = clock
        self.emit = emit
        with closing(sqlite3.connect(database)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS versions (
                    name TEXT, version INTEGER, ciphertext BLOB NOT NULL,
                    accept_until REAL, revoked INTEGER NOT NULL DEFAULT 0,
                    overlap_started REAL, PRIMARY KEY (name, version)
                );
                CREATE TABLE IF NOT EXISTS audit (
                    id TEXT PRIMARY KEY, at REAL, actor TEXT, event TEXT,
                    name TEXT, version INTEGER, outcome TEXT, overlap_ms INTEGER
                );
            """)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.database, timeout=15)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def latest(db, name):
        return db.execute(
            "SELECT * FROM versions WHERE name=? ORDER BY version DESC LIMIT 1", (name,)
        ).fetchone()

    def record(self, db, actor, event, name, version, outcome, overlap_ms=None):
        row = {
            "id": uuid4().hex, "at": self.clock(), "actor": actor, "event": event,
            "name": name, "version": version, "outcome": outcome, "overlap_ms": overlap_ms,
        }
        db.execute("INSERT INTO audit VALUES (:id,:at,:actor,:event,:name,:version,:outcome,:overlap_ms)", row)
        if self.emit:
            self.emit(json.dumps(row))
        return row["id"]

    def denied(self, actor, name):
        with self.transaction() as db:
            self.record(db, actor, "policy", name, None, "denied")

    def put_version(self, db, name, version):
        password = secrets.token_urlsafe(32)
        cipher = self.cipher.encrypt(password.encode("ascii"))
        db.execute(
            "INSERT INTO versions (name, version, ciphertext) VALUES (?, ?, ?)", (name, version, cipher)
        )

    def create(self, actor, name):
        with self.transaction() as db:
            if self.latest(db, name):
                raise StoreError(409, "secret_exists")
            self.put_version(db, name, 1)
            audit = self.record(db, actor, "create", name, 1, "created")
        return {"version": 1, "audit_id": audit}

    def read(self, actor, name):
        with self.transaction() as db:
            row = self.latest(db, name)
            if row is None:
                self.record(db, actor, "read", name, None, "not_found")
            else:
                password = self.cipher.decrypt(row["ciphertext"]).decode("ascii")
                audit = self.record(db, actor, "read", name, row["version"], "allowed")
                return {"version": row["version"], "password": password, "audit_id": audit}
        raise StoreError(404, "secret_not_found")

    def rotate(self, actor, name, overlap_seconds):
        with self.transaction() as db:
            current = self.latest(db, name)
            if current is None:
                raise StoreError(404, "secret_not_found")
            if db.execute(
                "SELECT 1 FROM versions WHERE name=? AND accept_until IS NOT NULL AND revoked=0", (name,)
            ).fetchone():
                raise StoreError(409, "retire_previous_version_first")
            now = self.clock()
            deadline = now + overlap_seconds
            db.execute(
                "UPDATE versions SET accept_until=?, overlap_started=? WHERE name=? AND version=?",
                (deadline, now, name, current["version"]),
            )
            version = current["version"] + 1
            self.put_version(db, name, version)
            audit = self.record(db, actor, "rotate", name, version, "overlap_started")
        return {"version": version, "accept_previous_until": deadline, "audit_id": audit}

    def revoke(self, actor, name, version):
        with self.transaction() as db:
            row = db.execute(
                "SELECT * FROM versions WHERE name=? AND version=?", (name, version)
            ).fetchone()
            if row is None:
                raise StoreError(404, "version_not_found")
            if row["revoked"]:
                return {"version": version, "status": "revoked"}
            if row["accept_until"] is None:
                raise StoreError(409, "cannot_revoke_current_version")
            elapsed = min(self.clock(), row["accept_until"]) - row["overlap_started"]
            overlap_ms = round(max(elapsed, 0) * 1000)
            db.execute("UPDATE versions SET revoked=1 WHERE name=? AND version=?", (name, version))
            audit = self.record(db, actor, "revoke", name, version, "revoked", overlap_ms)
        return {"version": version, "audit_id": audit}

    def authenticate_database(self, name, version, password):
        with self.transaction() as db:
            row = db.execute(
                "SELECT * FROM versions WHERE name=? AND version=?", (name, version)
            ).fetchone()
            if row is None or not secrets.compare_digest(
                self.cipher.decrypt(row["ciphertext"]), password.encode("utf-8")
            ):
                outcome = "invalid"
            elif row["revoked"]:
                outcome = "revoked"
            elif row["accept_until"] is not None and self.clock() >= row["accept_until"]:
                outcome = "expired"
            else:
                outcome = "allowed"
            audit = self.record(db, "synthetic-db", "authenticate", name, version, outcome)
            if outcome == "revoked" and self.emit:
                self.emit(json.dumps({"level": "alert", "message": "revoked version used",
                                      "name": name, "version": version, "audit_id": audit}))
        return outcome == "allowed", audit

    def lookup(self, audit_id):
        with closing(sqlite3.connect(self.database)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM audit WHERE id=?", (audit_id,)).fetchone()
        if row is None:
            raise StoreError(404, "audit_not_found")
        return dict(row)

    def metrics(self):
        with closing(sqlite3.connect(self.database)) as db:
            rotations, failures, duration, alerts = db.execute("""
                SELECT COUNT(CASE WHEN event='rotate' THEN 1 END),
                       COUNT(CASE WHEN event='policy' OR outcome='not_found'
                                      OR (event='authenticate' AND outcome!='allowed') THEN 1 END),
                       COALESCE(SUM(overlap_ms), 0),
                       COUNT(CASE WHEN event='authenticate' AND outcome='revoked' THEN 1 END)
                FROM audit
            """).fetchone()
        return {"rotations": rotations, "failed_accesses": failures,
                "overlap_duration_ms_total": duration, "revoked_version_alerts": alerts}
