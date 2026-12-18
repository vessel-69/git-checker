"""SQLite-backed state: ref snapshots, finding lifecycle and dedupe."""

from __future__ import annotations

import calendar
import json
import sqlite3
import time
from pathlib import Path
from typing import Any


class State:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS findings (
                fingerprint TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                entity TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                category TEXT NOT NULL,
                certainty TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                repo TEXT,
                fork TEXT,
                branch TEXT,
                commit_sha TEXT,
                path TEXT,
                line INTEGER,
                evidence TEXT,
                details_json TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                last_run_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                resolved_at TEXT,
                persistent INTEGER NOT NULL DEFAULT 0,
                persistent_until TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
            CREATE INDEX IF NOT EXISTS idx_findings_scope ON findings(target_id, entity);

            CREATE TABLE IF NOT EXISTS refs (
                target_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                ref TEXT NOT NULL,
                sha TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                present INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (target_id, scope, ref)
            );

            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        # Migration for state DBs created before ref presence tracking.
        cols = {row["name"] for row in self.conn.execute("PRAGMA table_info(refs)").fetchall()}
        if "present" not in cols:
            self.conn.execute("ALTER TABLE refs ADD COLUMN present INTEGER NOT NULL DEFAULT 1")
        self.conn.commit()

    def close(self) -> None:
        try:
            self.conn.commit()
        finally:
            self.conn.close()

    # -- ref snapshots -----------------------------------------------------
    def get_refs(self, target_id: str, scope: str) -> dict[str, str]:
        rows = self.conn.execute(
            "SELECT ref, sha FROM refs WHERE target_id=? AND scope=?", (target_id, scope)
        ).fetchall()
        return {row["ref"]: row["sha"] for row in rows}

    def get_refs_state(self, target_id: str, scope: str) -> tuple[dict[str, str], set[str]]:
        """Return (last-known sha per ref, refs present in the last snapshot).

        Rows for deleted branches are retained (present=0) so a later
        delete-and-recreate with rewritten history is still comparable with the
        last known head.
        """
        rows = self.conn.execute(
            "SELECT ref, sha, present FROM refs WHERE target_id=? AND scope=?", (target_id, scope)
        ).fetchall()
        all_refs = {row["ref"]: row["sha"] for row in rows}
        present = {row["ref"] for row in rows if row["present"]}
        return all_refs, present

    def set_refs(self, target_id: str, scope: str, refs: dict[str, str], now_iso: str) -> None:
        existing, present = self.get_refs_state(target_id, scope)
        with self.conn:
            for ref in set(existing.keys()) - set(refs.keys()):
                if ref in present:
                    self.conn.execute(
                        "UPDATE refs SET present=0, updated_at=? WHERE target_id=? AND scope=? AND ref=?",
                        (now_iso, target_id, scope, ref),
                    )
            for ref, sha in refs.items():
                if existing.get(ref) == sha and ref in present:
                    continue
                self.conn.execute(
                    """
                    INSERT INTO refs(target_id, scope, ref, sha, updated_at, present)
                    VALUES(?,?,?,?,?,1)
                    ON CONFLICT(target_id, scope, ref)
                    DO UPDATE SET sha=excluded.sha, updated_at=excluded.updated_at, present=1
                    """,
                    (target_id, scope, ref, sha, now_iso),
                )

    # -- findings ----------------------------------------------------------
    def upsert_findings(
        self,
        findings: list[dict[str, Any]],
        run_id: str,
        now_iso: str,
        ttl_days: int,
    ) -> set[str]:
        """Persist findings; return fingerprints that are newly active."""
        new_fps: set[str] = set()
        now_ts = time.time()
        with self.conn:
            for f in findings:
                fp = f["fingerprint"]
                row = self.conn.execute(
                    "SELECT first_seen, status, persistent_until FROM findings WHERE fingerprint=?",
                    (fp,),
                ).fetchone()
                persistent = 1 if f.get("persistent") else 0
                until_iso = None
                if persistent:
                    until_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts + ttl_days * 86400))
                if row is None:
                    new_fps.add(fp)
                    self.conn.execute(
                        """
                        INSERT INTO findings(
                            fingerprint, target_id, entity, rule_id, category, certainty,
                            severity, title, repo, fork, branch, commit_sha, path, line,
                            evidence, details_json, first_seen, last_seen, last_run_id,
                            status, resolved_at, persistent, persistent_until
                        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'active', NULL, ?, ?)
                        """,
                        (
                            fp,
                            f["target_id"],
                            f.get("entity") or f.get("fork") or f["target_id"],
                            f["rule_id"],
                            f["category"],
                            f["certainty"],
                            f["severity"],
                            f["title"],
                            f.get("repo"),
                            f.get("fork"),
                            f.get("branch"),
                            f.get("commit"),
                            f.get("path"),
                            f.get("line"),
                            f.get("evidence", ""),
                            json.dumps(f.get("details") or {}, sort_keys=True),
                            now_iso,
                            now_iso,
                            run_id,
                            persistent,
                            until_iso,
                        ),
                    )
                else:
                    if row["status"] != "active":
                        # Reappeared after resolution: keep original first_seen
                        # and count as new only if it had been resolved.
                        new_fps.add(fp)
                    # Extend persistent window on re-detection.
                    self.conn.execute(
                        """
                        UPDATE findings SET
                            entity=?, category=?, certainty=?, severity=?, title=?,
                            repo=?, fork=?, branch=?, commit_sha=?, path=?, line=?,
                            evidence=?, details_json=?, last_seen=?, last_run_id=?,
                            status='active', resolved_at=NULL,
                            persistent=?, persistent_until=?
                        WHERE fingerprint=?
                        """,
                        (
                            f.get("entity") or f.get("fork") or f["target_id"],
                            f["category"],
                            f["certainty"],
                            f["severity"],
                            f["title"],
                            f.get("repo"),
                            f.get("fork"),
                            f.get("branch"),
                            f.get("commit"),
                            f.get("path"),
                            f.get("line"),
                            f.get("evidence", ""),
                            json.dumps(f.get("details") or {}, sort_keys=True),
                            now_iso,
                            run_id,
                            persistent,
                            until_iso,
                            fp,
                        ),
                    )
        return new_fps

    def finalize_findings(
        self,
        seen_fps: set[str],
        run_id: str,
        entity_ok: set[tuple[str, str]],
        now_iso: str,
    ) -> None:
        """Resolve active findings that were not seen, but only in fully
        re-scanned scopes. Findings in failed scopes stay active."""
        now_ts = time.time()
        rows = self.conn.execute(
            "SELECT fingerprint, target_id, entity, persistent, persistent_until "
            "FROM findings WHERE status='active' AND last_run_id != ?",
            (run_id,),
        ).fetchall()
        with self.conn:
            for row in rows:
                fp = row["fingerprint"]
                if fp in seen_fps:
                    continue
                if row["persistent"] and row["persistent_until"]:
                    try:
                        until_ts = calendar.timegm(time.strptime(row["persistent_until"], "%Y-%m-%dT%H:%M:%SZ"))
                    except Exception:
                        until_ts = 0
                    if until_ts > now_ts:
                        continue
                scope_ok = (row["target_id"], row["entity"]) in entity_ok or (row["target_id"], "") in entity_ok
                if scope_ok:
                    self.conn.execute(
                        "UPDATE findings SET status='resolved', resolved_at=? WHERE fingerprint=?",
                        (now_iso, fp),
                    )

    def active_findings(self, target_ids: set[str] | None = None) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM findings WHERE status='active'").fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            if target_ids is not None and row["target_id"] not in target_ids:
                continue
            f = {
                "fingerprint": row["fingerprint"],
                "target_id": row["target_id"],
                "entity": row["entity"],
                "rule_id": row["rule_id"],
                "category": row["category"],
                "certainty": row["certainty"],
                "severity": row["severity"],
                "title": row["title"],
                "repo": row["repo"],
                "fork": row["fork"],
                "branch": row["branch"],
                "commit": row["commit_sha"],
                "path": row["path"],
                "line": row["line"],
                "evidence": row["evidence"],
                "details": json.loads(row["details_json"] or "{}"),
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            }
            out.append(f)
        return out

    def resolve_missing_entities(self, target_id: str, keep_entities: set[str], now_iso: str) -> None:
        """Resolve active findings for entities (e.g. deleted forks) that are
        no longer in scope. Only call when the entity enumeration was complete.
        Persistent history-rewrite events keep their TTL before resolving."""
        now_ts = time.time()
        rows = self.conn.execute(
            "SELECT fingerprint, entity, persistent, persistent_until FROM findings "
            "WHERE target_id=? AND status='active'",
            (target_id,),
        ).fetchall()
        with self.conn:
            for row in rows:
                if row["entity"] in keep_entities:
                    continue
                if row["persistent"] and row["persistent_until"]:
                    try:
                        until_ts = calendar.timegm(
                            time.strptime(row["persistent_until"], "%Y-%m-%dT%H:%M:%SZ")
                        )
                    except Exception:
                        until_ts = 0
                    if until_ts > now_ts:
                        continue
                self.conn.execute(
                    "UPDATE findings SET status='resolved', resolved_at=? WHERE fingerprint=?",
                    (now_iso, row["fingerprint"]),
                )

    # -- key/value metadata -------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
