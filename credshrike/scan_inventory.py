"""Domain-wide file scan inventory, modified-period filtering, and folder priority.

Provides three capabilities shared across CLI, orchestrator, and Web UI:

1. **Modified-period filtering** (``modified_after`` / ``modified_before``):
   accepts ISO dates (``2025-01-01``), full ISO timestamps, or relative spans
   (``30d``, ``90d``, ``6m``, ``1y``) so operators can focus on recent changes
   OR forgotten legacy files (or any date window between the two).
2. **Priority folder scheduling** (``folder_priority_score``):
   ranks directory paths into 4 tiers (0=Critical, 1=High, 2=Normal, 3=Low)
   so BFS walkers expand high-value business/IT folders first and noisy
   archive/media/log folders last.
3. **Domain File Inventory** (``ScanInventory``):
   a flat, indexed SQLite table at ``<run_dir>/scan_inventory.db`` storing
   every discovered file across hosts & shares with its size, modified time,
   folder priority, triage classification, and live scan status, plus CSV
   export and zero-LLM inventory-only support.
"""

from __future__ import annotations

import csv
import io
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

# --------------------------------------------------------------------------- #
# 1. Modified-period date parsing & filtering
# --------------------------------------------------------------------------- #
_REL_SPAN_RE = re.compile(r"^\s*(\d+)\s*([dwmy])\s*$", re.IGNORECASE)
_DATE_ONLY_RE = re.compile(r"^\s*(\d{4})-(\d{2})-(\d{2})\s*$")


def parse_date_bound(spec: str, *, end_of_day: bool = False,
                     now: Optional[float] = None) -> Optional[float]:
    """Parse a date bound into a UTC POSIX timestamp, or None when empty.

    Accepted formats:
      - ``YYYY-MM-DD`` (00:00:00Z by default, or 23:59:59Z when end_of_day=True)
      - ISO-8601 timestamp (e.g. ``2025-06-01T12:00:00Z``)
      - Relative span from ``now``: ``30d`` (days), ``12w`` (weeks),
        ``6m`` (30-day months), ``1y`` (365-day years)
    """
    raw = (spec or "").strip()
    if not raw:
        return None
    base_now = time.time() if now is None else float(now)

    m_rel = _REL_SPAN_RE.match(raw)
    if m_rel:
        qty = int(m_rel.group(1))
        unit = m_rel.group(2).lower()
        days = {"d": qty, "w": qty * 7, "m": qty * 30, "y": qty * 365}[unit]
        return base_now - (days * 86400.0)

    m_date = _DATE_ONLY_RE.match(raw)
    if m_date:
        y, mo, d = int(m_date.group(1)), int(m_date.group(2)), int(m_date.group(3))
        dt = datetime(y, mo, d, tzinfo=timezone.utc)
        if end_of_day:
            dt = dt + timedelta(hours=23, minutes=59, seconds=59)
        return dt.timestamp()

    cleaned = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"invalid date bound '{spec}' — use YYYY-MM-DD, ISO-8601, or relative like 30d/6m/1y"
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _parse_written_epoch(written: Optional[str]) -> Optional[float]:
    raw = (written or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def parse_period_bounds(
    after: str = "",
    before: str = "",
    *,
    now: Optional[float] = None,
) -> tuple[Optional[float], Optional[float]]:
    """Pre-parse ``after`` and ``before`` date bounds once for fast repeated checks."""
    after_ts = parse_date_bound(after, end_of_day=False, now=now) if (after or "").strip() else None
    before_ts = parse_date_bound(before, end_of_day=True, now=now) if (before or "").strip() else None
    return after_ts, before_ts


def file_matches_modified_period(
    written: Optional[str],
    *,
    after: str = "",
    before: str = "",
    now: Optional[float] = None,
) -> tuple[bool, str]:
    """Return ``(keep, skip_reason)`` for a file's ``written`` timestamp.

    Files without a parseable timestamp are kept (fail-safe) so mock transports
    or legacy NAS shares without mtime metadata are never silently dropped.
    """
    if not (after or "").strip() and not (before or "").strip():
        return True, ""
    ts = _parse_written_epoch(written)
    if ts is None:
        return True, ""
    after_ts, before_ts = parse_period_bounds(after, before, now=now)
    if after_ts is not None and ts < after_ts:
        return False, f"modified before {after.strip()}"
    if before_ts is not None and ts > before_ts:
        return False, f"modified after {before.strip()}"
    return True, ""


def _matches_parsed_period(
    written: Optional[str],
    after_ts: Optional[float],
    before_ts: Optional[float],
) -> bool:
    if after_ts is None and before_ts is None:
        return True
    ts = _parse_written_epoch(written)
    if ts is None:
        return True
    if after_ts is not None and ts < after_ts:
        return False
    if before_ts is not None and ts > before_ts:
        return False
    return True


# --------------------------------------------------------------------------- #
# 2. High-risk folder priority scoring (0=Critical .. 3=Low)
# --------------------------------------------------------------------------- #
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")

_P0_CRITICAL_TOKENS = frozenset({
    "password", "passwords", "passwd", "pwd", "cred", "creds",
    "credential", "credentials", "secret", "secrets", "key", "keys",
    "cert", "certs", "certificate", "certificates", "vpn", "vault",
    "token", "tokens", "ssh", "private", "confidential", "payroll",
    "salary", "salaries", "ssn", "tax", "keystore", "kdbx",
})

_P1_HIGH_TOKENS = frozenset({
    "it", "admin", "admins", "administrator", "infra", "infrastructure",
    "devops", "deploy", "deployment", "deployments", "script", "scripts",
    "config", "configs", "configuration", "backup", "backups", "db",
    "database", "databases", "sql", "finance", "hr", "accounting",
    "onboarding", "network", "ops", "secops", "security", "sysadmin",
    "helpdesk", "service", "services", "prod", "production", "internal",
    "automation", "ansible", "terraform", "k8s", "kube", "azure", "aws",
})

_P3_LOW_TOKENS = frozenset({
    "archive", "archives", "archived", "old", "temp", "tmp", "cache",
    "logs", "log", "media", "photo", "photos", "picture", "pictures",
    "image", "images", "video", "videos", "music", "audio", "software",
    "install", "installer", "installers", "iso", "isos", "wsus", "sccm",
    "node_modules", "vendor", "dist", "build", "recycle", "trash",
    "templates", "wallpapers", "fonts", "drivers",
})

PRIORITY_LABELS = {
    0: "P0-Critical",
    1: "P1-High",
    2: "P2-Normal",
    3: "P3-Low",
}


def folder_priority_score(dir_path: str) -> int:
    """Rank a folder path into 0 (Critical), 1 (High), 2 (Normal), or 3 (Low).

    Critical and High keywords take precedence over Low keywords (for example,
    ``Archive/IT_Passwords`` stays P0-Critical rather than being demoted).
    """
    norm = (dir_path or "").replace("\\", "/").strip("/").lower()
    if not norm:
        return 2
    tokens = {t for t in _TOKEN_SPLIT_RE.split(norm) if t}
    if tokens & _P0_CRITICAL_TOKENS:
        return 0
    if tokens & _P1_HIGH_TOKENS:
        return 1
    if tokens & _P3_LOW_TOKENS:
        return 3
    return 2


def folder_priority_label(tier: int) -> str:
    return PRIORITY_LABELS.get(int(tier), "P2-Normal")


# --------------------------------------------------------------------------- #
# 3. Domain-wide flat SQLite File Inventory (<run_dir>/scan_inventory.db)
# --------------------------------------------------------------------------- #
_INV_DDL = """
CREATE TABLE IF NOT EXISTS files (
    host TEXT NOT NULL,
    share TEXT NOT NULL,
    path TEXT NOT NULL,
    ext TEXT NOT NULL DEFAULT '',
    size INTEGER NOT NULL DEFAULT 0,
    written TEXT NOT NULL DEFAULT '',
    folder_priority INTEGER NOT NULL DEFAULT 2,
    triage_kind TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    note TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL,
    PRIMARY KEY (host, share, path)
);
CREATE INDEX IF NOT EXISTS idx_inv_status ON files(status);
CREATE INDEX IF NOT EXISTS idx_inv_prio ON files(folder_priority, host, share);
CREATE INDEX IF NOT EXISTS idx_inv_ext ON files(ext);
"""

_TERMINAL_STATUSES = frozenset({
    "found", "clean", "dedup", "artifact", "unreadable",
    "skipped_period", "skipped_gpo", "skipped_ext", "skipped_triage",
})


_SCANNABLE_STATUSES = ("pending", "found", "clean", "dedup", "artifact")
_COMMIT_BATCH_SIZE = 64
_COMMIT_INTERVAL_S = 0.35


def resolve_inventory_db(path_or_dir: str, audit_dir: str = "runs") -> str:
    """Resolve ``--from-inventory`` (a run dir, a .db path, or ``latest``)
    to an existing ``scan_inventory.db`` file path."""
    raw = (path_or_dir or "").strip()
    if not raw:
        raise FileNotFoundError("empty inventory path")
    if raw.lower() == "latest":
        candidates: list[tuple[float, str]] = []
        if os.path.isdir(audit_dir):
            for name in os.listdir(audit_dir):
                if not name.startswith("domain_"):
                    continue
                db = os.path.join(audit_dir, name, "scan_inventory.db")
                if os.path.isfile(db):
                    candidates.append((os.path.getmtime(db), db))
        if not candidates:
            raise FileNotFoundError(
                f"no scan_inventory.db found under {audit_dir}/ — run "
                "`credshrike agent --preset inventory ...` first"
            )
        candidates.sort(key=lambda x: x[0], reverse=True)
        return candidates[0][1]
    if os.path.isdir(raw):
        db = os.path.join(raw, "scan_inventory.db")
        if os.path.isfile(db):
            return db
        raise FileNotFoundError(f"no scan_inventory.db inside directory: {raw}")
    if os.path.isfile(raw):
        return raw
    raise FileNotFoundError(f"inventory database not found: {raw}")


def _parent_folder(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip("/")
    return norm.rsplit("/", 1)[0] if "/" in norm else "/"


class ScanInventory:
    """Thread-safe SQLite catalog of all files discovered across a domain run.

    Uses deferred batched commits (flushed automatically every 64 writes,
    every 350 ms, and on every read/summary/close) so high-speed directory
    walking never stalls on per-file disk fsyncs.
    """

    def __init__(self, db_path: str):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.db_path = db_path
        self._lock = threading.RLock()
        self._dirty = 0
        self._last_commit = time.monotonic()
        self._db = sqlite3.connect(db_path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("PRAGMA busy_timeout=5000")
        self._db.executescript(_INV_DDL)
        self._db.commit()

    def _maybe_commit(self, *, force: bool = False) -> None:
        if self._dirty <= 0:
            return
        now = time.monotonic()
        if force or self._dirty >= _COMMIT_BATCH_SIZE or (now - self._last_commit) >= _COMMIT_INTERVAL_S:
            self._db.commit()
            self._dirty = 0
            self._last_commit = now

    def flush(self) -> None:
        with self._lock:
            self._maybe_commit(force=True)

    def close(self) -> None:
        with self._lock:
            try:
                self._maybe_commit(force=True)
            except sqlite3.Error:
                pass
            try:
                self._db.close()
            except sqlite3.Error:
                pass

    def record_file(
        self,
        host: str,
        share: str,
        path: str,
        *,
        size: int = 0,
        written: str = "",
        folder_priority: Optional[int] = None,
        triage_kind: str = "relay",
        status: str = "pending",
        note: str = "",
    ) -> None:
        norm_p = (path or "").replace("\\", "/").strip("/")
        if not norm_p:
            return
        ext = ("." + norm_p.rsplit(".", 1)[-1].lower()) if "." in norm_p.rsplit("/", 1)[-1] else ""
        if folder_priority is None:
            parent = norm_p.rsplit("/", 1)[0] if "/" in norm_p else ""
            folder_priority = folder_priority_score(parent)
        now = time.time()
        with self._lock:
            cur = self._db.execute(
                "SELECT status FROM files WHERE host=? AND share=? AND path=?",
                (host, share, norm_p),
            ).fetchone()
            if cur is not None and cur[0] in _TERMINAL_STATUSES and status == "pending":
                return
            self._db.execute(
                """
                INSERT INTO files (host, share, path, ext, size, written,
                                   folder_priority, triage_kind, status, note, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(host, share, path) DO UPDATE SET
                    ext=excluded.ext,
                    size=CASE WHEN excluded.size > 0 THEN excluded.size ELSE files.size END,
                    written=CASE WHEN excluded.written != '' THEN excluded.written ELSE files.written END,
                    folder_priority=excluded.folder_priority,
                    triage_kind=CASE WHEN excluded.triage_kind != '' THEN excluded.triage_kind ELSE files.triage_kind END,
                    status=excluded.status,
                    note=CASE WHEN excluded.note != '' THEN excluded.note ELSE files.note END,
                    updated_at=excluded.updated_at
                """,
                (host, share, norm_p, ext, int(size or 0), written or "",
                 int(folder_priority), triage_kind or "", status or "pending",
                 (note or "")[:300], now),
            )
            self._dirty += 1
            self._maybe_commit()

    def update_status(self, host: str, share: str, path: str,
                      status: str, note: str = "") -> None:
        norm_p = (path or "").replace("\\", "/").strip("/")
        if not norm_p:
            return
        now = time.time()
        with self._lock:
            cur = self._db.execute(
                "UPDATE files SET status=?, note=?, updated_at=? "
                "WHERE host=? AND share=? AND path=?",
                (status, (note or "")[:300], now, host, share, norm_p),
            )
            if cur.rowcount == 0:
                self.record_file(host, share, norm_p, status=status, note=note)
            else:
                self._dirty += 1
                self._maybe_commit()

    def _top_folders_from_rows(self, rows: list[tuple], limit: int = 12) -> list[dict[str, Any]]:
        buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
        for host, share, path, prio, st in rows:
            folder = _parent_folder(path)
            key = (host, share, folder)
            b = buckets.get(key)
            if b is None:
                b = {
                    "host": host, "share": share, "folder": folder,
                    "folder_priority": int(prio),
                    "priority_label": folder_priority_label(prio),
                    "files": 0, "pending": 0,
                }
                buckets[key] = b
            b["files"] += 1
            if st == "pending":
                b["pending"] += 1
            if int(prio) < b["folder_priority"]:
                b["folder_priority"] = int(prio)
                b["priority_label"] = folder_priority_label(prio)
        ranked = sorted(
            buckets.values(),
            key=lambda x: (x["folder_priority"], -x["files"], x["host"], x["share"], x["folder"]),
        )
        return ranked[:limit]

    def summary(self) -> dict[str, Any]:
        with self._lock:
            self._maybe_commit(force=True)
            total = self._db.execute("SELECT COUNT(*) FROM files").fetchone()[0]
            by_status = {
                row[0]: row[1]
                for row in self._db.execute(
                    "SELECT status, COUNT(*) FROM files GROUP BY status"
                ).fetchall()
            }
            by_priority = {
                folder_priority_label(row[0]): row[1]
                for row in self._db.execute(
                    "SELECT folder_priority, COUNT(*) FROM files "
                    "WHERE status IN ('pending','found','clean','dedup','artifact') "
                    "GROUP BY folder_priority ORDER BY folder_priority"
                ).fetchall()
            }
            by_ext = {
                (row[0] or "(no ext)"): row[1]
                for row in self._db.execute(
                    "SELECT ext, COUNT(*) FROM files "
                    "WHERE status IN ('pending','found','clean','dedup','artifact') "
                    "GROUP BY ext ORDER BY COUNT(*) DESC LIMIT 15"
                ).fetchall()
            }
            by_host = {
                row[0]: row[1]
                for row in self._db.execute(
                    "SELECT host, COUNT(*) FROM files "
                    "WHERE status IN ('pending','found','clean','dedup','artifact') "
                    "GROUP BY host ORDER BY COUNT(*) DESC"
                ).fetchall()
            }
            folder_rows = self._db.execute(
                "SELECT host, share, path, folder_priority, status FROM files "
                "WHERE status IN ('pending','found','clean','dedup','artifact')"
            ).fetchall()
            top_folders = self._top_folders_from_rows(folder_rows, limit=12)
            to_scan = sum(by_status.get(st, 0) for st in _SCANNABLE_STATUSES)
            return {
                "db_path": self.db_path,
                "total_files": total,
                "to_scan": to_scan,
                "pending": by_status.get("pending", 0),
                "by_status": by_status,
                "by_priority": by_priority,
                "by_ext": by_ext,
                "by_host": by_host,
                "top_folders": top_folders,
            }

    def _select_rows(
        self,
        *,
        status: str = "",
        priority: Optional[int] = None,
        max_priority: Optional[int] = None,
        ext: str = "",
        host: str = "",
        share: str = "",
        q: str = "",
        modified_after: str = "",
        modified_before: str = "",
    ) -> list[tuple]:
        clauses: list[str] = []
        args: list[Any] = []
        if status:
            clauses.append("status = ?")
            args.append(status)
        if priority is not None and str(priority) != "":
            clauses.append("folder_priority = ?")
            args.append(int(priority))
        if max_priority is not None and str(max_priority) != "":
            clauses.append("folder_priority <= ?")
            args.append(int(max_priority))
        if ext:
            e_raw = ext.strip().lower()
            if e_raw == "(no ext)":
                clauses.append("ext = ''")
            else:
                e = e_raw if e_raw.startswith(".") else "." + e_raw
                clauses.append("ext = ?")
                args.append(e)
        if host:
            clauses.append("LOWER(host) LIKE ?")
            args.append(f"%{host.strip().lower()}%")
        if share:
            clauses.append("LOWER(share) LIKE ?")
            args.append(f"%{share.strip().lower()}%")
        if q:
            clauses.append("(LOWER(path) LIKE ? OR LOWER(share) LIKE ? OR LOWER(host) LIKE ?)")
            like = f"%{q.strip().lower()}%"
            args.extend([like, like, like])
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT host, share, path, ext, size, written, folder_priority, "
            "triage_kind, status, note FROM files"
            + where
            + " ORDER BY folder_priority ASC, host ASC, share ASC, path ASC"
        )
        after_ts, before_ts = parse_period_bounds(modified_after, modified_before)
        with self._lock:
            self._maybe_commit(force=True)
            rows = self._db.execute(sql, args).fetchall()
        if after_ts is None and before_ts is None:
            return rows
        return [r for r in rows if _matches_parsed_period(r[5], after_ts, before_ts)]

    @staticmethod
    def _row_to_dict(r: tuple) -> dict[str, Any]:
        return {
            "host": r[0], "share": r[1], "path": r[2], "ext": r[3],
            "size": r[4], "written": r[5], "folder_priority": r[6],
            "priority_label": folder_priority_label(r[6]),
            "triage_kind": r[7], "status": r[8], "note": r[9],
        }

    def query(
        self,
        *,
        status: str = "",
        priority: Optional[int] = None,
        max_priority: Optional[int] = None,
        ext: str = "",
        host: str = "",
        share: str = "",
        q: str = "",
        modified_after: str = "",
        modified_before: str = "",
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        rows = self._select_rows(
            status=status, priority=priority, max_priority=max_priority,
            ext=ext, host=host, share=share, q=q,
            modified_after=modified_after, modified_before=modified_before,
        )
        lo = max(0, int(offset))
        hi = lo + max(1, min(int(limit), 50000))
        return [self._row_to_dict(r) for r in rows[lo:hi]]

    def filtered_summary(
        self,
        *,
        status: str = "",
        priority: Optional[int] = None,
        max_priority: Optional[int] = None,
        ext: str = "",
        host: str = "",
        share: str = "",
        q: str = "",
        modified_after: str = "",
        modified_before: str = "",
    ) -> dict[str, Any]:
        """Exact breakdown for the currently active filter set (including
        live Modified Period slicing) so the UI shows how many pending files
        will be sent to the LLM before launching an AI scan."""
        rows = self._select_rows(
            status=status, priority=priority, max_priority=max_priority,
            ext=ext, host=host, share=share, q=q,
            modified_after=modified_after, modified_before=modified_before,
        )
        by_status: dict[str, int] = {}
        by_prio_num: dict[int, int] = {}
        by_ext: dict[str, int] = {}
        by_host: dict[str, int] = {}
        folder_input: list[tuple] = []
        pending_count = 0
        artifact_count = 0
        for r in rows:
            h, sh, p, e, _sz, _wr, prio, _tk, st, _nt = r
            by_status[st] = by_status.get(st, 0) + 1
            if st == "pending":
                pending_count += 1
            if st == "artifact":
                artifact_count += 1
            if st in _SCANNABLE_STATUSES:
                by_prio_num[prio] = by_prio_num.get(prio, 0) + 1
                ek = e or "(no ext)"
                by_ext[ek] = by_ext.get(ek, 0) + 1
                by_host[h] = by_host.get(h, 0) + 1
                folder_input.append((h, sh, p, prio, st))
        by_priority = {
            folder_priority_label(k): by_prio_num[k]
            for k in sorted(by_prio_num)
        }
        top_ext = dict(sorted(by_ext.items(), key=lambda kv: (-kv[1], kv[0]))[:15])
        top_host = dict(sorted(by_host.items(), key=lambda kv: (-kv[1], kv[0])))
        return {
            "matching_total": len(rows),
            "matching_pending": pending_count,
            "matching_artifacts": artifact_count,
            "by_status": by_status,
            "by_priority": by_priority,
            "by_ext": top_ext,
            "by_host": top_host,
            "top_folders": self._top_folders_from_rows(folder_input, limit=12),
        }

    def export_pending_by_host_share(
        self,
        *,
        priority: Optional[int] = None,
        max_priority: Optional[int] = None,
        ext: str = "",
        host: str = "",
        share: str = "",
        q: str = "",
        modified_after: str = "",
        modified_before: str = "",
        include_artifacts: bool = True,
        include_statuses: tuple[str, ...] = ("pending",),
    ) -> dict[str, Any]:
        """Group matching candidate files by host and share in P0->P3 order
        so an AI sweep can consume an existing inventory with ZERO SMB walks."""
        rows = self._select_rows(
            priority=priority, max_priority=max_priority,
            ext=ext, host=host, share=share, q=q,
            modified_after=modified_after, modified_before=modified_before,
        )
        want_statuses = set(include_statuses)
        by_host: dict[str, dict[str, Any]] = {}
        total_files = 0
        total_artifacts = 0
        for r in rows:
            h, sh, p, _e, sz, wr, prio, tk, st, note = r
            if st in want_statuses:
                h_slot = by_host.setdefault(h, {"shares": {}, "best_priority": 9})
                h_slot["best_priority"] = min(h_slot["best_priority"], int(prio))
                s_slot = h_slot["shares"].setdefault(
                    sh, {"files": [], "artifacts": [], "best_priority": 9}
                )
                s_slot["best_priority"] = min(s_slot["best_priority"], int(prio))
                s_slot["files"].append({
                    "path": p, "size": int(sz or 0), "written": wr or "",
                    "priority": int(prio), "triage_kind": tk or "relay",
                })
                total_files += 1
            elif include_artifacts and st == "artifact":
                h_slot = by_host.setdefault(h, {"shares": {}, "best_priority": 9})
                h_slot["best_priority"] = min(h_slot["best_priority"], int(prio))
                s_slot = h_slot["shares"].setdefault(
                    sh, {"files": [], "artifacts": [], "best_priority": 9}
                )
                s_slot["best_priority"] = min(s_slot["best_priority"], int(prio))
                s_slot["artifacts"].append({
                    "path": p, "size": int(sz or 0), "written": wr or "",
                    "priority": int(prio), "reason": note or "",
                })
                total_artifacts += 1

        hosts_order = sorted(
            by_host.keys(),
            key=lambda h: (by_host[h]["best_priority"], h.lower()),
        )
        for h in hosts_order:
            shares_dict = by_host[h]["shares"]
            by_host[h]["shares_order"] = sorted(
                shares_dict.keys(),
                key=lambda s: (shares_dict[s]["best_priority"], s.lower()),
            )
            for s in by_host[h]["shares_order"]:
                shares_dict[s]["files"].sort(
                    key=lambda f: (f["priority"], f["path"].lower())
                )
        return {
            "hosts_order": hosts_order,
            "by_host": by_host,
            "total_files": total_files,
            "total_artifacts": total_artifacts,
        }

    def export_csv(
        self,
        *,
        status: str = "",
        priority: Optional[int] = None,
        max_priority: Optional[int] = None,
        ext: str = "",
        host: str = "",
        share: str = "",
        q: str = "",
        modified_after: str = "",
        modified_before: str = "",
    ) -> str:
        rows = self.query(
            status=status, priority=priority, max_priority=max_priority,
            ext=ext, host=host, share=share, q=q,
            modified_after=modified_after, modified_before=modified_before,
            limit=50000, offset=0,
        )
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "host", "share", "path", "ext", "size", "written",
            "priority", "triage_kind", "status", "note",
        ])
        for r in rows:
            writer.writerow([
                r["host"], r["share"], r["path"], r["ext"], r["size"],
                r["written"], r["priority_label"], r["triage_kind"],
                r["status"], r["note"],
            ])
        return buf.getvalue()
