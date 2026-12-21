"""Experience consolidation & distilled AI playbook for CredShrike.

Turns historical scan runs (ShareLedger verdicts + operator TP/FP feedback)
into a compact, OPSEC-sanitized ``playbook.yaml`` that improves future scans
across 4 injection points without breaking prompt caching:

  1. Pre-LLM triage overlay  : approved extra_discard_names / extra_relay_exts
                               and promoted_regexes (patterns.py)
  2. Static system prefix    : compact '# Learned Assessment Playbook' section
                               injected ONCE per session/share (cache-friendly)
  3. Selective batch hints   : per-extension 1-line hints injected ONLY when
                               a micro-batch actually contains that file type
  4. Post-LLM soft tagging   : flags likely false positives without deleting

OPSEC rule: raw client secrets, passwords, usernames, and PII are NEVER stored
in experience.db or playbook.yaml. Every saved note/rule passes through
CredShrike's own PasteGuard Masker first.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

DEFAULT_FILE_TYPE_HINTS: dict[str, str] = {
    ".xlsx": "Rows often pair Username/Account/System columns with Password/PIN/Key columns without explicit 'password=' keywords. Check secondary sheets and comments too.",
    ".xlsm": "Macro-enabled workbook: inspect credentials across sheets, comments, and embedded config tables.",
    ".xlsb": "Binary Excel workbook: inspect tabular rows for account/password pairs, PINs, API keys, and financial/PII tables.",
    ".xls": "Legacy Excel workbook: inspect tabular rows for account/password pairs, service credentials, and financial/PII records.",
    ".pdf": "Look for onboarding sheets, IT handover docs, VPN setup guides, credential tables, invoices, and encrypted-PDF markers.",
    ".docx": "Inspect credential tables (pipe-separated rows), headers/footers, comments, and runbook commands.",
    ".doc": "Legacy Word document text runs: look for hardcoded passwords, VPN/Wi-Fi details, and network handover info.",
    ".ps1": "Watch for PSCredential, ConvertTo-SecureString (check sibling files for AES keys/.cred blobs), Invoke-Command, and net use /user:.",
}

_PLACEHOLDER_SECRETS = {
    "changeme", "changeme123", "password", "password123", "p@ssw0rd",
    "your_password", "your_api_key", "<password>", "<your_key>", "example",
    "test1234", "placeholder", "xxxxxx",
}


def default_experience_dir() -> Path:
    override = os.environ.get("CREDSHRIKE_EXPERIENCE_DIR")
    if override:
        return Path(override)
    return Path.home() / ".credshrike"


def default_db_path() -> Path:
    return default_experience_dir() / "experience.db"


def default_playbook_path(domain: str = "") -> Path:
    if domain:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", domain.strip().lower())
        return Path("runs") / ".experience" / f"{safe}.yaml"
    return default_experience_dir() / "playbook.yaml"


def sanitize_experience_text(text: str) -> str:
    """Pass any rule or operator note through PasteGuard (PII + secrets) before
    persisting to global experience so real client values never leak across
    engagements."""
    raw = (text or "").strip()
    if not raw:
        return ""
    try:
        from .masking import Masker
        masker = Masker(pii=True, secrets=True, same_length_entities=[])
        masked, _hits = masker.mask_text(raw)
        return masked
    except Exception:  # noqa: BLE001 — fail closed on obvious secret tokens
        return re.sub(r"(?i)(password|secret|token|apikey)\s*[:=]\s*\S+", r"\1=[REDACTED]", raw)


def _norm_ext(path: str) -> str:
    name = (path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return ("." + name.rsplit(".", 1)[-1]) if "." in name else ""


def _basename(path: str) -> str:
    return (path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()


# --------------------------------------------------------------------------- #
# Distilled Playbook (playbook.yaml)
# --------------------------------------------------------------------------- #
@dataclass
class Playbook:
    version: int = 1
    scope: str = "global"
    updated_at: str = ""
    extra_discard_names: list[dict] = field(default_factory=list)
    extra_relay_exts: list[str] = field(default_factory=list)
    priority_path_hints: list[str] = field(default_factory=list)
    avoid_false_positives: list[dict] = field(default_factory=list)
    watch_patterns: list[dict] = field(default_factory=list)
    file_type_hints: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_FILE_TYPE_HINTS))
    promoted_regexes: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Optional[dict]) -> "Playbook":
        data = data or {}
        triage = data.get("triage") or {}
        rules = data.get("prompt_rules") or {}
        hints = dict(DEFAULT_FILE_TYPE_HINTS)
        for k, v in (data.get("file_type_hints") or {}).items():
            if k and v:
                hints[str(k).lower()] = str(v)
        return cls(
            version=int(data.get("version") or 1),
            scope=str(data.get("scope") or "global"),
            updated_at=str(data.get("updated_at") or ""),
            extra_discard_names=list(triage.get("extra_discard_names") or []),
            extra_relay_exts=list(triage.get("extra_relay_exts") or []),
            priority_path_hints=list(triage.get("priority_path_hints") or []),
            avoid_false_positives=list(rules.get("avoid_false_positives") or []),
            watch_patterns=list(rules.get("watch_patterns") or []),
            file_type_hints=hints,
            promoted_regexes=dict(data.get("promoted_regexes") or {}),
        )

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "scope": self.scope,
            "updated_at": self.updated_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "triage": {
                "extra_discard_names": self.extra_discard_names,
                "extra_relay_exts": self.extra_relay_exts,
                "priority_path_hints": self.priority_path_hints,
            },
            "prompt_rules": {
                "avoid_false_positives": self.avoid_false_positives,
                "watch_patterns": self.watch_patterns,
            },
            "file_type_hints": self.file_type_hints,
            "promoted_regexes": self.promoted_regexes,
        }

    @classmethod
    def load(cls, path: Optional[str | Path] = None) -> "Playbook":
        target = Path(path) if path else default_playbook_path()
        if not target.is_file():
            return cls()
        try:
            with open(target, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            return cls.from_dict(data)
        except Exception:  # noqa: BLE001
            return cls()

    def save(self, path: Optional[str | Path] = None) -> Path:
        target = Path(path) if path else default_playbook_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        self.updated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with open(target, "w", encoding="utf-8") as fh:
            yaml.safe_dump(self.to_dict(), fh, sort_keys=False, allow_unicode=True)
        return target

    # -- Injection point 1: Pre-LLM triage overlay -------------------------- #
    def approved_discard_names(self) -> set[str]:
        return {
            str(item["name"]).strip().lower()
            for item in self.extra_discard_names
            if isinstance(item, dict) and item.get("approved") and item.get("name")
        }

    # -- Injection point 2: Static system prompt prefix (cache-friendly) ---- #
    def render_system_block(self, max_per_section: int = 10) -> str:
        fp_rules = [r for r in self.avoid_false_positives
                    if isinstance(r, dict) and r.get("enabled", True) and r.get("rule")][:max_per_section]
        tp_rules = [r for r in self.watch_patterns
                    if isinstance(r, dict) and r.get("enabled", True) and r.get("rule")][:max_per_section]
        if not fp_rules and not tp_rules:
            return ""
        lines = [
            "\n# Learned Assessment Playbook (distilled from prior verified runs)",
            "Apply these verified heuristics while preserving strict evidence rigor:",
        ]
        if fp_rules:
            lines.append("## Avoid known false positives")
            for r in fp_rules:
                rid = r.get("id") or "fp"
                lines.append(f"- [{rid}] {r['rule']}")
        if tp_rules:
            lines.append("## High-value patterns to watch closely")
            for r in tp_rules:
                rid = r.get("id") or "tp"
                lines.append(f"- [{rid}] {r['rule']}")
        return "\n".join(lines) + "\n"

    # -- Injection point 3: Selective per-batch file-type hints ------------- #
    def render_batch_hints(self, paths: list[str], max_hints: int = 3) -> str:
        seen: list[str] = []
        for p in paths:
            ext = _norm_ext(p)
            if ext and ext in self.file_type_hints and ext not in seen:
                seen.append(ext)
                if len(seen) >= max_hints:
                    break
        if not seen:
            return ""
        lines = ["Format-specific analysis hints for this batch:"]
        for ext in seen:
            lines.append(f"- ({ext}) {self.file_type_hints[ext]}")
        return "\n".join(lines) + "\n"

    # -- Injection point 4: Post-LLM soft calibration (never deletes) ------- #
    def annotate_findings(self, findings: list[dict]) -> list[dict]:
        approved_fps = self.approved_discard_names()
        for f in findings:
            if not isinstance(f, dict):
                continue
            hints: list[str] = []
            bname = _basename(f.get("path") or "")
            if bname and bname in approved_fps:
                hints.append(f"known noisy file ({bname})")
            secret = str(f.get("secret") or "").strip().lower()
            if secret and secret in _PLACEHOLDER_SECRETS:
                hints.append("common placeholder value")
            if hints:
                f["triage_hint"] = "likely_fp: " + "; ".join(hints)
        return findings


def load_active_playbook(policy=None, domain: str = "") -> Optional[Playbook]:
    """Load the active playbook (global + optional domain overlay) when enabled."""
    if policy is not None and not getattr(policy, "use_playbook", True):
        return None
    custom_path = getattr(policy, "playbook_path", "") if policy is not None else ""
    pb = Playbook.load(custom_path or None)
    if domain:
        dom_path = default_playbook_path(domain)
        if dom_path.is_file():
            dom_pb = Playbook.load(dom_path)
            pb.extra_discard_names.extend(dom_pb.extra_discard_names)
            pb.extra_relay_exts = sorted(set(pb.extra_relay_exts) | set(dom_pb.extra_relay_exts))
            pb.avoid_false_positives.extend(dom_pb.avoid_false_positives)
            pb.watch_patterns.extend(dom_pb.watch_patterns)
            pb.file_type_hints.update(dom_pb.file_type_hints)
            pb.promoted_regexes.update(dom_pb.promoted_regexes)
    return pb


# --------------------------------------------------------------------------- #
# Experience SQLite Store (runs consolidation + operator feedback)
# --------------------------------------------------------------------------- #
class ExperienceStore:
    """Local SQLite store aggregating ShareLedger outcomes and operator TP/FP
    feedback (never stores raw secret values)."""

    def __init__(self, db_path: Optional[str | Path] = None):
        self.path = Path(db_path) if db_path else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    verdict TEXT NOT NULL,         -- tp | fp | missed
                    run_dir TEXT DEFAULT '',
                    host TEXT DEFAULT '',
                    share TEXT DEFAULT '',
                    path TEXT NOT NULL,
                    basename TEXT NOT NULL,
                    ext TEXT NOT NULL,
                    category TEXT DEFAULT '',
                    reason_tag TEXT DEFAULT '',
                    note TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS file_observations (
                    run_key TEXT NOT NULL,
                    host TEXT NOT NULL,
                    share TEXT NOT NULL,
                    path TEXT NOT NULL,
                    basename TEXT NOT NULL,
                    ext TEXT NOT NULL,
                    verdict TEXT NOT NULL,         -- FOUND | CLEAN | SKIPPED | ...
                    PRIMARY KEY (run_key, host, share, path)
                );
            """)

    def record_feedback(self, *, verdict: str, path: str, run_dir: str = "",
                        host: str = "", share: str = "", category: str = "",
                        reason_tag: str = "", note: str = "") -> int:
        v = verdict.strip().lower()
        if v not in ("tp", "fp", "missed"):
            raise ValueError(f"verdict must be tp, fp, or missed (got {verdict!r})")
        clean_note = sanitize_experience_text(note)
        clean_reason = sanitize_experience_text(reason_tag)
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._connect() as conn:
            cur = conn.execute(
                """INSERT INTO feedback
                   (verdict, run_dir, host, share, path, basename, ext,
                    category, reason_tag, note, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (v, run_dir, host, share, path, _basename(path), _norm_ext(path),
                 category.strip().lower(), clean_reason, clean_note, now),
            )
            return int(cur.lastrowid)

    def list_feedback(self, limit: int = 100) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM feedback ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def ingest_runs(self, audit_dir: str | Path = "runs") -> dict:
        """Scan checkpointed ShareState files under ``runs/domain_*/state/``
        and record per-file FOUND/CLEAN outcomes (idempotent via PRIMARY KEY)."""
        root = Path(audit_dir)
        ingested_runs = 0
        ingested_files = 0
        if not root.is_dir():
            return {"runs_scanned": 0, "files_ingested": 0}
        with self._connect() as conn:
            for rdir in sorted(root.iterdir()):
                if not rdir.is_dir() or not rdir.name.startswith("domain_"):
                    continue
                state_dir = rdir / "state"
                if not state_dir.is_dir():
                    continue
                ingested_runs += 1
                for json_file in state_dir.rglob("*.json"):
                    try:
                        payload = json.loads(json_file.read_text(encoding="utf-8"))
                    except Exception:  # noqa: BLE001
                        continue
                    host = str(payload.get("host") or "")
                    share = str(payload.get("share") or "")
                    ledger = payload.get("ledger") or {}
                    verdicts = ledger.get("verdicts") or {}
                    for fpath, entry in verdicts.items():
                        v = (entry.get("verdict") if isinstance(entry, dict) else str(entry) or "").upper()
                        if not v:
                            continue
                        conn.execute(
                            """INSERT OR REPLACE INTO file_observations
                               (run_key, host, share, path, basename, ext, verdict)
                               VALUES (?, ?, ?, ?, ?, ?, ?)""",
                            (rdir.name, host, share, fpath, _basename(fpath), _norm_ext(fpath), v),
                        )
                        ingested_files += 1
                    # Also capture findings paths as FOUND when ledger wasn't saved (batch mode)
                    for finding in payload.get("findings") or []:
                        fpath = str(finding.get("path") or "")
                        if not fpath:
                            continue
                        conn.execute(
                            """INSERT OR IGNORE INTO file_observations
                               (run_key, host, share, path, basename, ext, verdict)
                               VALUES (?, ?, ?, ?, ?, ?, 'FOUND')""",
                            (rdir.name, host, share, fpath, _basename(fpath), _norm_ext(fpath)),
                        )
                        ingested_files += 1
        return {"runs_scanned": ingested_runs, "files_ingested": ingested_files}

    def stats(self) -> dict:
        with self._connect() as conn:
            fb_counts = {r["verdict"]: r["c"] for r in conn.execute(
                "SELECT verdict, COUNT(*) AS c FROM feedback GROUP BY verdict"
            ).fetchall()}
            ext_rows = [dict(r) for r in conn.execute("""
                SELECT ext,
                       COUNT(*) AS reads,
                       SUM(CASE WHEN verdict = 'FOUND' THEN 1 ELSE 0 END) AS found_count,
                       SUM(CASE WHEN verdict = 'CLEAN' THEN 1 ELSE 0 END) AS clean_count
                FROM file_observations
                WHERE ext != ''
                GROUP BY ext
                ORDER BY found_count DESC, reads DESC
                LIMIT 20
            """).fetchall()]
            noisy_files = [dict(r) for r in conn.execute("""
                SELECT basename,
                       COUNT(*) AS reads,
                       SUM(CASE WHEN verdict = 'FOUND' THEN 1 ELSE 0 END) AS found_count,
                       SUM(CASE WHEN verdict = 'CLEAN' THEN 1 ELSE 0 END) AS clean_count
                FROM file_observations
                WHERE basename != ''
                GROUP BY basename
                HAVING found_count = 0 AND reads >= 3
                ORDER BY reads DESC
                LIMIT 20
            """).fetchall()]
            fp_by_basename = [dict(r) for r in conn.execute("""
                SELECT basename, reason_tag, COUNT(*) AS fp_count
                FROM feedback
                WHERE verdict = 'fp'
                GROUP BY basename, reason_tag
                ORDER BY fp_count DESC
                LIMIT 20
            """).fetchall()]
            total_obs = conn.execute("SELECT COUNT(*) FROM file_observations").fetchone()[0]
        return {
            "total_observations": total_obs,
            "feedback": {
                "tp": fb_counts.get("tp", 0),
                "fp": fb_counts.get("fp", 0),
                "missed": fb_counts.get("missed", 0),
            },
            "extensions": ext_rows,
            "noisy_files": noisy_files,
            "top_false_positives": fp_by_basename,
        }


# --------------------------------------------------------------------------- #
# Offline Distiller (deterministic + optional LLM tightening)
# --------------------------------------------------------------------------- #
def distill_playbook(store: ExperienceStore, existing: Optional[Playbook] = None,
                     *, noise_min_reads: int = 5) -> Playbook:
    """Consolidate accumulated observations & TP/FP feedback into a sanitized,
    token-bounded Playbook. Proposed discard rules default to approved=False so
    the operator explicitly approves before blinding any filename."""
    pb = Playbook.from_dict(existing.to_dict()) if existing is not None else Playbook()
    st = store.stats()
    fb = store.list_feedback(limit=500)

    # 1. Propose noisy basenames for triage.extra_discard_names (draft by default)
    existing_discards = {d.get("name", "").lower(): d for d in pb.extra_discard_names if isinstance(d, dict)}
    for row in st["noisy_files"]:
        name = row["basename"]
        if row["reads"] >= noise_min_reads and name not in existing_discards:
            pb.extra_discard_names.append({
                "name": name,
                "reason": f"{row['reads']} reads across runs, 0 findings",
                "approved": False,
            })
            existing_discards[name] = pb.extra_discard_names[-1]

    # 2. Consolidate FP feedback into avoid_false_positives rules (sanitized)
    fp_existing_texts = {r.get("rule", "").lower() for r in pb.avoid_false_positives if isinstance(r, dict)}
    fp_grouped: dict[tuple[str, str], list[dict]] = {}
    for item in fb:
        if item["verdict"] != "fp":
            continue
        key = (item.get("reason_tag") or "general", item.get("ext") or item.get("basename") or "")
        fp_grouped.setdefault(key, []).append(item)

    idx_fp = len(pb.avoid_false_positives) + 1
    for (reason, target), items in fp_grouped.items():
        sample_note = next((i["note"] for i in items if i.get("note")), "")
        if sample_note:
            rule_text = sanitize_experience_text(
                f"Avoid false positives ({reason}) in {target or 'files'}: {sample_note}"
            )
        else:
            rule_text = sanitize_experience_text(
                f"Be cautious of false positives tagged '{reason}' in {target or 'similar files'}; verify it is an active credential before flagging."
            )
        if rule_text.lower() not in fp_existing_texts:
            pb.avoid_false_positives.append({
                "id": f"fp-{idx_fp:02d}",
                "rule": rule_text,
                "confidence": "high" if len(items) >= 2 else "medium",
                "evidence_count": len(items),
                "enabled": True,
            })
            fp_existing_texts.add(rule_text.lower())
            idx_fp += 1

    # 3. Consolidate TP / missed feedback into watch_patterns rules (sanitized)
    tp_existing_texts = {r.get("rule", "").lower() for r in pb.watch_patterns if isinstance(r, dict)}
    tp_grouped: dict[tuple[str, str], list[dict]] = {}
    for item in fb:
        if item["verdict"] not in ("tp", "missed"):
            continue
        if not item.get("note") and not item.get("reason_tag"):
            continue
        key = (item.get("ext") or item.get("basename") or "files", item.get("category") or "credential")
        tp_grouped.setdefault(key, []).append(item)

    idx_tp = len(pb.watch_patterns) + 1
    for (target, cat), items in tp_grouped.items():
        sample_note = next((i["note"] for i in items if i.get("note")), "")
        reason = next((i["reason_tag"] for i in items if i.get("reason_tag")), "")
        detail = sample_note or reason
        rule_text = sanitize_experience_text(
            f"Watch closely for {cat} findings in {target}: {detail}"
        )
        if rule_text.lower() not in tp_existing_texts:
            pb.watch_patterns.append({
                "id": f"tp-{idx_tp:02d}",
                "rule": rule_text,
                "confidence": "high" if len(items) >= 2 else "medium",
                "evidence_count": len(items),
                "enabled": True,
            })
            tp_existing_texts.add(rule_text.lower())
            idx_tp += 1

    # Keep prompt rules strictly bounded (max 15 per section)
    pb.avoid_false_positives = pb.avoid_false_positives[:15]
    pb.watch_patterns = pb.watch_patterns[:15]
    return pb


# --------------------------------------------------------------------------- #
# CLI: `credshrike learn ...`
# --------------------------------------------------------------------------- #
def register(subparsers) -> None:
    p = subparsers.add_parser("learn", help="consolidate past runs & manage the distilled AI playbook")
    sub = p.add_subparsers(dest="learn_cmd", required=True)

    p_in = sub.add_parser("ingest", help="scan runs/ checkpoints into experience.db")
    p_in.add_argument("--audit-dir", default="runs")
    p_in.set_defaults(func=_cmd_ingest)

    p_st = sub.add_parser("stats", help="show file/extension yield stats & feedback counts")
    p_st.set_defaults(func=_cmd_stats)

    p_fb = sub.add_parser("feedback", help="record a TP / FP / missed verdict (sanitized)")
    p_fb.add_argument("--verdict", required=True, choices=["tp", "fp", "missed"])
    p_fb.add_argument("--path", required=True)
    p_fb.add_argument("--category", default="credential")
    p_fb.add_argument("--reason", default="")
    p_fb.add_argument("--note", default="")
    p_fb.add_argument("--run-dir", default="")
    p_fb.set_defaults(func=_cmd_feedback)

    p_di = sub.add_parser("distill", help="distill experience.db into playbook.yaml")
    p_di.add_argument("--audit-dir", default="runs")
    p_di.add_argument("--output", default=None, help="output playbook YAML path")
    p_di.set_defaults(func=_cmd_distill)

    p_sh = sub.add_parser("show", help="print the active playbook and rendered AI prompt block")
    p_sh.add_argument("--playbook", default=None)
    p_sh.set_defaults(func=_cmd_show)


def _cmd_ingest(args) -> None:
    res = ExperienceStore().ingest_runs(args.audit_dir)
    print(json.dumps(res, indent=2))


def _cmd_stats(args) -> None:
    print(json.dumps(ExperienceStore().stats(), indent=2))


def _cmd_feedback(args) -> None:
    row_id = ExperienceStore().record_feedback(
        verdict=args.verdict, path=args.path, run_dir=args.run_dir,
        category=args.category, reason_tag=args.reason, note=args.note,
    )
    print(json.dumps({"ok": True, "id": row_id}))


def _cmd_distill(args) -> None:
    store = ExperienceStore()
    ingested = store.ingest_runs(args.audit_dir)
    existing = Playbook.load(args.output)
    pb = distill_playbook(store, existing)
    out = pb.save(args.output)
    print(json.dumps({
        "ok": True,
        "playbook": str(out),
        "ingested": ingested,
        "avoid_false_positives": len(pb.avoid_false_positives),
        "watch_patterns": len(pb.watch_patterns),
        "draft_discards": len(pb.extra_discard_names),
    }, indent=2))


def _cmd_show(args) -> None:
    pb = Playbook.load(args.playbook)
    print(yaml.safe_dump(pb.to_dict(), sort_keys=False, allow_unicode=True))
    block = pb.render_system_block()
    if block:
        print("--- Rendered AI System Prompt Block ---")
        print(block)
