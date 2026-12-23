"""Streaming share analysis (``analysis_mode: stream``).

Pipeline per share (producer–consumer):

    walkers (list_dir BFS)  ──path queue──▶  LLM worker thread
    (paths only — tiny RAM)                  (reads files itself, one
                                             dedicated SMB connection)

The LLM worker sends one request per GROUP of K files (micro-batch), keeps a
single shared conversation per share (append-only → prompt-cache friendly),
and every file must produce a checklist verdict line. Coverage is enforced by
a code-side ledger — the reduce report's Part 1 checklist is GENERATED from
the ledger, so the AI can never "forget" a file.

End of stream: walk sentinel → drain → (verify) → REDUCE → finalize.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from collections import OrderedDict
from queue import Empty, Queue
from typing import Callable, Optional

from ..config import Policy
from ..credentials import Credential

_FILE_LINE_RE = re.compile(
    r"FILE:\s*(?P<path>.+?)\s*\|\s*VERDICT:\s*(?P<verdict>[A-Za-z]+)", re.IGNORECASE)
_FENCE_RE = re.compile(r"```(?:json)?\s*(?P<body>.*?)```", re.DOTALL)
VALID_VERDICTS = {"FOUND", "CLEAN", "SKIPPED", "UNREADABLE", "UNRESOLVED"}

_STREAM_SYSTEM = (
    "You are a read-only data-exposure analyst embedded in an authorized SMB "
    "assessment. Analyze ONLY the file contents given in each message. Follow "
    "the requested output format EXACTLY. Some values are privacy pseudonyms "
    "(realistic-looking names/accounts) or [[TYPE_N]] placeholders — they ARE "
    "the real values for your purposes: copy them VERBATIM, never alter, "
    "shorten or 'fix' them. Do not call tools.")

_BATCH_PROMPT = (
    "Analyze the {n} file(s) below from SMB share '{share}' on host {host}.{digest}"
    "For EVERY file output EXACTLY ONE line:\n"
    "FILE: <path> | VERDICT: FOUND | <category> | <one-line detail>\n"
    "FILE: <path> | VERDICT: CLEAN\n"
    "FILE: <path> | VERDICT: SKIPPED | <reason>\n"
    "FOUND means credentials / PII / financial / internal-network data (state "
    "category: credential|pii|financial|network_info|sensitive_file|other and "
    "what exactly). CLEAN means nothing sensitive.\n"
    "After the FILE lines, output your findings as ONE fenced ```json array:\n"
    '[{{"path": "...", "category": "...", "username": null, "secret": null, '
    '"note": "...", "severity": "high|medium|low"}}]\n'
    "One object per finding; include username/secret values verbatim when "
    "present (they may be pseudonyms/placeholders).\n")

_REDUCE_PROMPT = (
    "Analysis of share '{share}' on host {host} is complete. Below is the "
    "code-verified per-file ledger and the entity index (pseudonyms are "
    "consistent across files). Write the share report — ONLY these parts:\n"
    "PART 2: DETAILED FINDINGS — for every FOUND file, the exact items with "
    "verbatim values. Ledger entries marked 'artifact <tier>' are files that "
    "ARE secrets themselves (password stores, credential/hive dumps, key "
    "files); call each one out with its tier even though its content was "
    "never read.\n"
    "PART 3: SUMMARY (max 150 words) — what was found, patterns, cross-file "
    "correlations visible in the entity index.\n")

_DIGEST_PROMPT = (
    "Context from earlier in this share (a previous analysis session):\n")


def _norm(path: str) -> str:
    return (path or "").lower().replace("\\", "/").strip("/")


def parse_batch_response(text: str):
    """→ (verdicts {norm_path: VERDICT}, findings [dict])."""
    verdicts: dict[str, str] = {}
    for match in _FILE_LINE_RE.finditer(text or ""):
        verdict = match.group("verdict").upper()
        if verdict in VALID_VERDICTS:
            verdicts[_norm(match.group("path"))] = verdict
    findings: list[dict] = []
    fence = _FENCE_RE.search(text or "")
    if fence:
        try:
            data = json.loads(fence.group("body"))
            if isinstance(data, list):
                findings = [f for f in data if isinstance(f, dict)]
        except Exception:  # noqa: BLE001 - malformed fence is survivable
            pass
    return verdicts, findings


# --------------------------------------------------------------------------- #
# ledger: code-side source of truth for coverage
# --------------------------------------------------------------------------- #
class ShareLedger:
    def __init__(self, share: str):
        self.share = share
        self.verdicts: dict[str, dict] = {}   # norm path -> {verdict, detail}
        self.findings: list[dict] = []        # masked findings (restore later)
        self.token_hits: dict[str, list[str]] = {}  # masked token -> [paths]
        self.token_entities: dict[str, str] = {}
        self.unreadable: dict[str, str] = {}  # path -> error
        self.budget_skipped: list[str] = []
        self.skipped_ext: list[dict] = []
        self.bytes_read = 0

    def note_file(self, path: str) -> None:
        self.verdicts.setdefault(_norm(path), {"verdict": "UNRESOLVED", "detail": ""})

    def record(self, path: str, verdict: str, detail: str = "") -> None:
        self.verdicts[_norm(path)] = {"verdict": verdict.upper(), "detail": detail}

    def record_tokens(self, masked_text: str, masker, path: str) -> None:
        if masker is None:
            return
        for token, entity in masker.tokens_in(masked_text).items():
            hits = self.token_hits.setdefault(token, [])
            if path not in hits:
                hits.append(path)
            self.token_entities[token] = entity

    def unresolved(self) -> list[str]:
        return [p for p, v in self.verdicts.items() if v["verdict"] == "UNRESOLVED"]

    def digest(self, max_found: int = 200) -> str:
        counts: dict[str, int] = {}
        for entry in self.verdicts.values():
            counts[entry["verdict"]] = counts.get(entry["verdict"], 0) + 1
        lines = [f"Progress: {len(self.verdicts)} files processed "
                 + ", ".join(f"{k}×{v}" for k, v in sorted(counts.items())) + "."]
        found = [(p, v) for p, v in self.verdicts.items() if v["verdict"] == "FOUND"]
        for path, entry in found[:max_found]:
            lines.append(f"- {path}: {entry['detail'][:120]}")
        if len(found) > max_found:
            lines.append(f"… and {len(found) - max_found} more FOUND files")
        if self.token_hits:
            lines.append("Entities seen (pseudonyms, consistent):")
            for token, paths in list(self.token_hits.items())[:80]:
                entity = self.token_entities.get(token, "?")
                lines.append(f"- {token} [{entity}] in {', '.join(paths[:6])}"
                             + (f" (+{len(paths) - 6})" if len(paths) > 6 else ""))
        return "\n".join(lines)

    def checklist_md(self, real_paths: list[str]) -> str:
        """Part 1 of the report, GENERATED from the ledger (coverage by
        construction — every walked file gets exactly one line)."""
        lines = []
        lookup = {_norm(p): p for p in real_paths}
        for norm, entry in sorted(self.verdicts.items()):
            shown = lookup.get(norm, norm)
            detail = entry["detail"]
            line = f"FILE: {shown} | VERDICT: {entry['verdict']}"
            if detail:
                line += f" | {detail}"
            lines.append(line)
        for path in self.unreadable:
            lines.append(f"FILE: {path} | VERDICT: UNREADABLE | read failed")
        for path in self.budget_skipped:
            lines.append(f"FILE: {path} | VERDICT: SKIPPED | byte budget exhausted")
        for entry in self.skipped_ext:
            lines.append(f"FILE: {entry.get('path')} | VERDICT: SKIPPED "
                         f"| extension filter ({entry.get('ext')})")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# LLM plumbing: streaming + cache + rate-limit retry under a global semaphore
# --------------------------------------------------------------------------- #
_SEMAPHORES: dict[int, threading.Semaphore] = {}
_SEM_LOCK = threading.Lock()


def api_semaphore(max_concurrent: int) -> threading.Semaphore:
    max_concurrent = max(1, int(max_concurrent or 1))
    with _SEM_LOCK:
        if max_concurrent not in _SEMAPHORES:
            _SEMAPHORES[max_concurrent] = threading.Semaphore(max_concurrent)
        return _SEMAPHORES[max_concurrent]


def llm_request(client, policy: Policy, messages: list[dict], echo,
                sem: threading.Semaphore, system_text: str = _STREAM_SYSTEM) -> str:
    """One non-tool request with streaming echo, prompt-cache breakpoints and
    rate-limit retry. Returns the assistant text."""
    from .prompt_cache import cacheable_messages, cacheable_system, is_cache_unsupported
    cache_ok = bool(getattr(policy, "prompt_cache", False))
    for attempt in range(4):
        kwargs = dict(
            model=policy.model,
            max_tokens=min(policy.max_tokens, 8192),
            system=cacheable_system(system_text, cache_ok),
            messages=cacheable_messages(messages, cache_ok))
        try:
            with sem:
                stream_factory = getattr(client.messages, "stream", None)
                if getattr(policy, "stream", False) and stream_factory:
                    with stream_factory(**kwargs) as stream:
                        buf = ""
                        for delta in stream.text_stream:
                            if not delta:
                                continue
                            buf += delta
                            if "\n" in buf:
                                echo(f"  ✎ {buf.strip()}")
                                buf = ""
                        if buf:
                            echo(f"  ✎ {buf.strip()}")
                        resp = stream.get_final_message()
                else:
                    resp = client.messages.create(**kwargs)
            return "".join(getattr(b, "text", "") for b in resp.content)
        except Exception as exc:  # noqa: BLE001
            if cache_ok and is_cache_unsupported(exc):
                cache_ok = False
                echo("  ! prompt caching rejected — retrying without it")
                continue
            low = str(exc).lower()
            if "rate" in low or "429" in low or "limit" in low or "overloaded" in low:
                wait = 2 * (2 ** attempt)
                echo(f"  ⏳ rate limited, retrying in {wait}s "
                     f"(attempt {attempt + 1}/4)")
                time.sleep(wait)
                continue
            raise
    raise RuntimeError("llm request failed after retries")


# --------------------------------------------------------------------------- #
# the share pipeline
# --------------------------------------------------------------------------- #
def _drain(q: Queue, limit: int, wait_s: float, done: threading.Event,
           stop_event: Optional[threading.Event] = None) -> list:
    """Collect up to ``limit`` paths, waiting at most ``wait_s`` to fill a
    micro-batch while polling ``stop_event`` every 0.15s for responsive
    cancellation. Returns immediately once ``limit`` is reached or the walk
    finishes (``done`` set / None sentinel)."""
    batch: list = []
    deadline = time.monotonic() + wait_s
    first = None
    got_first = False
    while True:
        if stop_event is not None and stop_event.is_set():
            return batch
        rem = deadline - time.monotonic()
        if rem <= 0:
            return batch
        try:
            first = q.get(timeout=min(0.15, rem))
            got_first = True
            break
        except Empty:
            if done.is_set():
                return batch
            continue
    if not got_first:
        return batch
    if first is None:
        done.set()
        return batch
    batch.append(first)
    while len(batch) < limit:
        if stop_event is not None and stop_event.is_set():
            break
        try:
            item = q.get_nowait()
        except Empty:
            if done.is_set():
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                item = q.get(timeout=min(0.05, rem))
            except Empty:
                if done.is_set():
                    break
                continue
        if item is None:
            done.set()
            break
        batch.append(item)
    return batch


class ContentDedupCache:
    """Thread-safe cross-share / cross-host SHA-256 verdict cache bounded by
    an explicit RAM ceiling (default 1 GiB).

    Stores ONLY sha256 -> {verdict, origin, findings}, never raw file bytes,
    so duplicate files (e.g. identical templates or scripts copied across
    hosts) skip redundant LLM calls while still reflecting transparently in
    the File Checklist and cloning FOUND findings to every host location."""

    def __init__(self, max_bytes: int = 1024 * 1024 * 1024):
        self.max_bytes = max(1024 * 64, int(max_bytes or 1024 * 1024 * 1024))
        self._lock = threading.Lock()
        self._store: OrderedDict[str, dict] = OrderedDict()
        self._used_bytes = 0
        self.hits = 0

    @staticmethod
    def _estimate_bytes(digest: str, entry: dict) -> int:
        size = len(digest) + len(entry.get("origin", "")) + 128
        for f in entry.get("findings") or ():
            size += len(json.dumps(f, ensure_ascii=False))
        return size

    def get(self, digest: str) -> Optional[dict]:
        with self._lock:
            entry = self._store.get(digest)
            if entry is None:
                return None
            self._store.move_to_end(digest)
            self.hits += 1
            return {
                "verdict": entry["verdict"],
                "origin": entry["origin"],
                "findings": [dict(f) for f in entry.get("findings") or ()],
            }

    def put(self, digest: str, verdict: str, origin: str,
            findings: Optional[list[dict]] = None) -> None:
        if verdict not in ("CLEAN", "FOUND") or not digest:
            return
        entry = {
            "verdict": verdict,
            "origin": origin,
            "findings": [dict(f) for f in (findings or ())],
        }
        est = self._estimate_bytes(digest, entry)
        entry["_bytes"] = est
        with self._lock:
            old = self._store.pop(digest, None)
            if old is not None:
                self._used_bytes -= old.get("_bytes", 0)
            while self._store and (self._used_bytes + est) > self.max_bytes:
                _, evicted = self._store.popitem(last=False)
                self._used_bytes -= evicted.get("_bytes", 0)
            if est <= self.max_bytes:
                self._store[digest] = entry
                self._used_bytes += est

    def stats(self) -> dict:
        with self._lock:
            return {
                "entries": len(self._store),
                "hits": self.hits,
                "used_bytes": self._used_bytes,
                "max_bytes": self.max_bytes,
            }


def analyze_share_streaming(*, credential: Credential, policy: Policy, audit,
                            session, host: str, share_name: str,
                            client_factory, echo, emit: Optional[Callable] = None,
                            dc: str = "", domain_source: str = "auto",
                            memory: str = "", sem: Optional[threading.Semaphore] = None,
                            budget_lock: Optional[threading.Lock] = None,
                            memory_block: str = "",
                            use_triage: Optional[bool] = None,
                            focus: str = "",
                            mask_factory=None,
                            resume: Optional[dict] = None,
                            stop_event: Optional[threading.Event] = None,
                            state_sink: Optional[Callable] = None,
                            has_netlogon: bool = False,
                            dedup_cache: Optional[ContentDedupCache] = None,
                            metrics_sink: Optional[Callable[[str, str], None]] = None,
                            scan_inventory=None,
                            source_inventory=None,
                            preseeded_files: Optional[list[dict]] = None,
                            preseeded_artifacts: Optional[list[dict]] = None) -> dict:
    """Same result contract as _analyze_share_batches:
    {"report", "findings", "memory", "masked", "masked_entities", "stats",
     "artifacts" (use_triage only)}.

    Supports graceful pause via ``stop_event`` and zero-wait exact resume via
    ``resume`` (persisting both AI ledger verdicts/findings and folder BFS
    frontier + pending_files queue)."""
    from ..masking import Masker, restore_findings
    from ..smb_session import create_smb_session
    from .orchestrator import (_OFFICE_EXTRACTABLE, _extract_office_text,
                               _generate_share_summary, _walk_share_files)

    def _stopped() -> bool:
        return stop_event is not None and stop_event.is_set()

    if use_triage is None:      # not passed -> follow the policy
        use_triage = bool(getattr(policy, "analysis_triage", False))
    emit = emit or (lambda ch, line, share=None: echo(line))
    sem = sem or api_semaphore(getattr(policy, "max_concurrent_llm", 2))
    budget_lock = budget_lock or threading.Lock()
    k = max(1, int(getattr(policy, "analysis_group_files", 10)))
    wait_s = max(0.05, int(getattr(policy, "analysis_group_wait_ms", 2000)) / 1000)
    per_file = policy.dump_per_file_bytes
    masker = Masker.from_policy(policy, shared_factory=mask_factory)
    ledger = ShareLedger(share_name)

    # Support both legacy resume={verdicts:...} and full checkpoint={ledger:{...}, walk:{...}}
    resume_ledger = None
    walk_resume: dict = {}
    if resume:
        if "ledger" in resume or "walk" in resume:
            resume_ledger = resume.get("ledger") or {}
            walk_resume = resume.get("walk") or {}
        else:
            resume_ledger = resume

    prior_restored_findings: list[dict] = []
    artifacts_found: list[dict] = []     # triage layer 2/4 (never read)
    triage_none: list[str] = []         # no rule matched -> skipped, not read
    known_fps: list[dict] = []          # discarded by the known-FP name rules
    gpo_skipped: list[tuple[str, str]] = []  # SYSVOL GPO boilerplate skipped
    ext_counts: dict[str, int] = {}     # matched extension breakdown
    matched_ext_files = 0
    dedup_hits = 0
    gpo_mode = str(getattr(policy, "gpo_mode", "smart") or "smart").lower()

    def _note_matched(path: str) -> None:
        nonlocal matched_ext_files
        matched_ext_files += 1
        name = (path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        ext = ("." + name.rsplit(".", 1)[-1]) if "." in name else "(no ext)"
        ext_counts[ext] = ext_counts.get(ext, 0) + 1
        if metrics_sink is not None:
            try:
                metrics_sink("matched", ext)
            except Exception:  # noqa: BLE001
                pass

    if resume_ledger:
        ledger.verdicts.update({kk: dict(v)
                                for kk, v in (resume_ledger.get("verdicts") or {}).items()})
        ledger.unreadable.update(resume_ledger.get("unreadable") or {})
        ledger.budget_skipped.extend(resume_ledger.get("budget_skipped") or [])
        ledger.bytes_read = int(resume_ledger.get("bytes_read") or 0)
        prior_restored_findings = [dict(f) for f in (resume_ledger.get("findings") or [])]
        artifacts_found.extend(dict(a) for a in (resume_ledger.get("artifacts") or []))
        known_fps.extend(dict(fp) for fp in (resume_ledger.get("known_fps") or []))

    def say(channel, line):
        emit(channel, line, share_name)

    # Shared state for zero-wait checkpointing of both walker frontier & pending queue
    pending_lock = threading.Lock()
    pending_map: dict[str, dict] = {}
    walk_state: dict = {
        "done": bool(walk_resume.get("done", False)),
        "seen_dirs": list(walk_resume.get("seen_dirs") or []),
        "frontier": list(walk_resume.get("frontier") or []),
    }

    def _snapshot_restored_findings() -> list[dict]:
        """Combine prior restored findings + current session's findings
        (restored on a copy so masker namespace resets across resumes never
        corrupt earlier findings)."""
        cur = [dict(f) for f in ledger.findings]
        if masker is not None:
            restore_findings(cur, masker, restore_values=policy.mask_restore)
        for f in cur:
            f.setdefault("host", host)
            f["share"] = share_name
            f.setdefault("severity", "low")
            f.setdefault("category", "other")
        return list(prior_restored_findings) + cur

    def _checkpoint(status: str = "in-progress"):
        """Persist complete ledger + folder frontier + pending queue so a
        paused/interrupted share resumes at t=0 with zero lost findings."""
        if state_sink is None:
            return
        try:
            with pending_lock:
                pending_list = list(pending_map.values())
            state_sink({
                "status": status,
                "ledger": {
                    "verdicts": {kk: dict(v) for kk, v in ledger.verdicts.items()},
                    "unreadable": dict(ledger.unreadable),
                    "budget_skipped": list(ledger.budget_skipped),
                    "bytes_read": ledger.bytes_read,
                    "findings": _snapshot_restored_findings(),
                    "artifacts": list(artifacts_found),
                    "known_fps": list(known_fps),
                },
                "walk": {
                    "done": bool(walk_state.get("done")),
                    "seen_dirs": list(walk_state.get("seen_dirs") or []),
                    "frontier": list(walk_state.get("frontier") or []),
                    "pending_files": pending_list,
                },
            })
        except Exception:  # noqa: BLE001
            pass

    # ---- phase 1: walkers (producers — paths only) ---------------------- #
    q: Queue = Queue()
    walk_done = threading.Event()
    pool = session.get_read_pool(host)
    walk_result: dict = {}

    # Seed AI queue IMMEDIATELY with pending_files saved before pause (0-wait!)
    seeded_files = walk_resume.get("pending_files") or []
    for pf in seeded_files:
        np = _norm(pf.get("path", ""))
        prior = ledger.verdicts.get(np)
        if prior and prior.get("verdict") not in (None, "UNRESOLVED"):
            continue
        with pending_lock:
            if np not in pending_map:
                pending_map[np] = dict(pf)
                q.put(dict(pf))

    # Distilled experience playbook (loaded once per share → prompt-cache safe)
    from ..experience import load_active_playbook
    playbook = load_active_playbook(policy, domain=credential.domain or "")
    stream_system = _STREAM_SYSTEM + (playbook.render_system_block() if playbook else "")
    pb_discards = playbook.approved_discard_names() if playbook else None
    pb_relays = playbook.extra_relay_exts if playbook else None

    def _enqueue_file(f: dict) -> None:
        np = _norm(f["path"])
        with pending_lock:
            if np not in pending_map:
                pending_map[np] = dict(f)
                q.put(dict(f))

    def _on_skipped(sk):
        if scan_inventory is not None and sk.get("kind") == "skipped_period":
            scan_inventory.record_file(
                host, share_name, sk["path"], size=sk.get("size", 0),
                written=sk.get("written", ""),
                folder_priority=sk.get("priority"),
                triage_kind="period", status="skipped_period",
                note=sk.get("reason", ""),
            )

    def _on_file(f):
        prior = ledger.verdicts.get(_norm(f["path"]))
        if prior and prior.get("verdict") not in (None, "UNRESOLVED"):
            return          # analyzed before the interruption — keep its verdict
        from ..patterns import sysvol_gpo_file_skip_reason
        gpo_reason = sysvol_gpo_file_skip_reason(share_name, f["path"], gpo_mode=gpo_mode)
        if gpo_reason:
            gpo_skipped.append((f["path"], gpo_reason))
            if metrics_sink is not None:
                try:
                    metrics_sink("gpo_skipped", "1")
                except Exception:  # noqa: BLE001
                    pass
            if scan_inventory is not None:
                scan_inventory.record_file(
                    host, share_name, f["path"], size=f.get("size", 0),
                    written=f.get("written", ""),
                    folder_priority=f.get("priority"),
                    triage_kind="gpo", status="skipped_gpo", note=gpo_reason,
                )
            return
        if not use_triage:
            _note_matched(f["path"])
            if scan_inventory is not None:
                scan_inventory.record_file(
                    host, share_name, f["path"], size=f.get("size", 0),
                    written=f.get("written", ""),
                    folder_priority=f.get("priority"),
                    triage_kind="relay", status="pending",
                )
            _enqueue_file(f)
            return
        from ..patterns import triage as snaffler_triage
        verdict = snaffler_triage(
            f["path"],
            scan_documents=bool(getattr(policy, "scan_documents", True)),
            extra_discard_names=pb_discards,
            extra_relay_exts=pb_relays,
        )
        kind = verdict["kind"]
        if kind == "relay" or (kind == "artifact" and verdict.get("read")):
            _note_matched(f["path"])
            if scan_inventory is not None:
                scan_inventory.record_file(
                    host, share_name, f["path"], size=f.get("size", 0),
                    written=f.get("written", ""),
                    folder_priority=f.get("priority"),
                    triage_kind="relay", status="pending",
                )
            _enqueue_file(f)             # relay content -> LLM
        elif kind in ("artifact", "green"):
            _note_matched(f["path"])
            if metrics_sink is not None:
                try:
                    metrics_sink("artifact", "1")
                except Exception:  # noqa: BLE001
                    pass
            if scan_inventory is not None:
                scan_inventory.record_file(
                    host, share_name, f["path"], size=f.get("size", 0),
                    written=f.get("written", ""),
                    folder_priority=f.get("priority"),
                    triage_kind="artifact", status="artifact",
                    note=verdict.get("reason", ""),
                )
            artifacts_found.append(
                {"path": f["path"], "size": f.get("size", 0),
                 "tier": verdict.get("tier", "green"),
                 "reason": verdict.get("reason", "")})
        elif kind == "discard":
            known_fps.append({"path": f["path"], "host": host,
                              "share": share_name,
                              "reason": verdict.get("reason", "")})
        elif kind is None:
            triage_none.append(f["path"])

    def _same_inv_db() -> bool:
        if source_inventory is None or scan_inventory is None:
            return source_inventory is scan_inventory
        if source_inventory is scan_inventory:
            return True
        sp = getattr(source_inventory, "db_path", "")
        bp = getattr(scan_inventory, "db_path", "")
        return bool(sp and bp and os.path.abspath(sp) == os.path.abspath(bp))

    def _update_inv_status(fpath: str, st: str, note: str = "") -> None:
        if scan_inventory is not None:
            scan_inventory.update_status(host, share_name, fpath, st, note)
        if source_inventory is not None and not _same_inv_db():
            source_inventory.update_status(host, share_name, fpath, st, note)

    def _flush_inventories() -> None:
        if scan_inventory is not None:
            try:
                scan_inventory.flush()
            except Exception:  # noqa: BLE001
                pass
        if source_inventory is not None and not _same_inv_db():
            try:
                source_inventory.flush()
            except Exception:  # noqa: BLE001
                pass

    walker_thread = None
    if preseeded_files is not None:
        # From-Inventory AI scan: skip SMB directory walking completely and feed
        # pre-prioritized files straight into the LLM queue.
        from ..patterns import triage as _pre_triage
        walk_state["done"] = True
        pre_files = [dict(pf) for pf in preseeded_files]
        for pf in pre_files:
            np = _norm(pf.get("path", ""))
            prior = ledger.verdicts.get(np)
            if prior and prior.get("verdict") not in (None, "UNRESOLVED"):
                continue
            _note_matched(pf["path"])
            if scan_inventory is not None:
                scan_inventory.record_file(
                    host, share_name, pf["path"], size=pf.get("size", 0),
                    written=pf.get("written", ""),
                    folder_priority=pf.get("priority"),
                    triage_kind=pf.get("triage_kind") or "relay",
                    status="pending",
                )
            _enqueue_file(pf)
        seen_art = {_norm(a.get("path", "")) for a in artifacts_found}
        for art in (preseeded_artifacts or ()):
            ap = art.get("path", "")
            if not ap or _norm(ap) in seen_art:
                continue
            seen_art.add(_norm(ap))
            tier = art.get("tier")
            reason = art.get("reason") or ""
            if not tier:
                tv = _pre_triage(ap, scan_documents=bool(getattr(policy, "scan_documents", True)))
                tier = tv.get("tier") or ("green" if tv.get("kind") == "green" else "yellow")
                reason = reason or tv.get("reason", "pre-inventoried artifact")
            _note_matched(ap)
            if metrics_sink is not None:
                try:
                    metrics_sink("artifact", "1")
                except Exception:  # noqa: BLE001
                    pass
            if scan_inventory is not None:
                scan_inventory.record_file(
                    host, share_name, ap, size=art.get("size", 0),
                    written=art.get("written", ""),
                    folder_priority=art.get("priority"),
                    triage_kind="artifact", status="artifact", note=reason,
                )
            artifacts_found.append({
                "path": ap, "size": art.get("size", 0),
                "tier": tier, "reason": reason,
            })
        say("walk", f"[share] {host}/{share_name}: using pre-built inventory "
                    f"({len(pre_files)} file(s), {len(artifacts_found)} artifact(s) — 0 SMB dir walks)")
        walk_result.update(files=list(seeded_files) + pre_files, dirs=0, skipped=[])
        walk_done.set()
        q.put(None)
    elif walk_resume.get("done"):
        say("walk", f"[share] {host}/{share_name}: folder walk already complete in checkpoint — skipping SMB walk")
        walk_result.update(files=list(seeded_files), dirs=0, skipped=[])
        walk_done.set()
        q.put(None)
    else:
        say("walk", f"[share] {host}/{share_name}: walking"
                    + (f" (resuming from {len(walk_state['frontier'])} saved dir(s))"
                       if walk_resume.get("seen_dirs") else "…"))

        def _walk():
            from ..patterns import DISCARD_EXTS
            try:
                files, dirs, skipped = _walk_share_files(
                    session.smb(host), share_name,
                    policy.dump_depth, policy.dump_max_files,
                    lambda line: say("walk", line),
                    skip_exts=DISCARD_EXTS if use_triage else set(policy.dump_skip_exts),
                    conn_pool=pool, walk_threads=session.read_threads,
                    on_file=_on_file,
                    on_skipped=_on_skipped,
                    stop_event=stop_event,
                    seed_seen_dirs=walk_resume.get("seen_dirs") or None,
                    seed_frontier=walk_resume.get("frontier") if walk_resume.get("seen_dirs") else None,
                    walk_state=walk_state,
                    gpo_mode=gpo_mode,
                    has_netlogon=has_netlogon,
                    modified_after=str(getattr(policy, "modified_after", "") or ""),
                    modified_before=str(getattr(policy, "modified_before", "") or ""),
                    prioritize_folders=bool(getattr(policy, "prioritize_folders", True)))
                walk_result.update(files=list(seeded_files) + files, dirs=dirs, skipped=skipped)
                if skipped and metrics_sink is not None:
                    try:
                        metrics_sink("skipped_ext", str(len(skipped)))
                    except Exception:  # noqa: BLE001
                        pass
            except Exception as exc:  # noqa: BLE001 — surfaced via result
                walk_result.update(error=str(exc), files=list(seeded_files), dirs=0, skipped=[])
            finally:
                _flush_inventories()
                walk_done.set()
                q.put(None)

        walker_thread = threading.Thread(target=_walk, daemon=True,
                                         name=f"walk-{host}-{share_name}")
        walker_thread.start()

    # ---- phase 2: LLM worker (single consumer) -------------------------- #
    client = client_factory()
    try:
        read_conn = create_smb_session(credential, host, timeout=30)
        read_conn.connect()
        own_conn = True
    except Exception:  # noqa: BLE001 — mocks / no network: shared session
        read_conn = session.smb(host)
        own_conn = False
    say("ai", f"[ai] {share_name}: analysis thread ready "
              f"(group={k}, own SMB conn={own_conn})")

    messages: list[dict] = []
    session_chars = 0
    reset_chars = _reset_budget(policy)
    total_seen = 0

    def _new_session(opening: str):
        nonlocal messages, session_chars
        messages = [{"role": "user", "content": opening}]
        session_chars = len(opening)

    opening = (f"Share: {share_name} on {host}. {memory_block}" +
               (_DIGEST_PROMPT + memory + "\n" if memory else "") +
               "Reply 'ready'.")
    if ledger.verdicts:
        opening += ("\n" + _DIGEST_PROMPT + ledger.digest() +
                    "\n(This continues an interrupted analysis of the same "
                    "share; checklist items above were already covered.)")
    if resume:
        # Zero-wait resume: skip the extra 'Reply ready' LLM handshake round-trip
        messages = []
        session_chars = 0
    else:
        _new_session(opening)
        if not _stopped():
            llm_request(client, policy, messages, lambda l: say("ai", l), sem,
                        system_text=stream_system)

    try:
        while not _stopped():
            batch = _drain(q, k, wait_s, walk_done, stop_event=stop_event)
            if not batch:
                if _stopped() or (walk_done.is_set() and q.empty()):
                    break
                continue
            # ---- read this group's files (serial, on this thread) ------ #
            entries = []
            for f in batch:
                if _stopped():
                    break
                path = f["path"]
                with budget_lock:
                    left = (policy.max_total_read_bytes
                            - session.budget.bytes_read
                            if policy.max_total_read_bytes > 0 else None)
                if left is not None and left <= 0:
                    ledger.budget_skipped.append(path)
                    continue
                ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
                from ..doc_extract import (decode_text_bytes as _decode_text,
                                           extract_document as _extract_doc,
                                           is_binary_document as _is_bin_doc,
                                           is_extractable_document as _is_ext_doc)
                doc_cap = int(getattr(policy, "doc_max_file_bytes", 5 * 1024 * 1024))
                fsize = int(f.get("size") or 0)
                if _is_bin_doc(ext) and doc_cap > 0 and fsize > doc_cap:
                    content = (f"[OVERSIZE DOCUMENT {ext} ({fsize // 1024} KiB > "
                               f"{doc_cap // 1024} KiB cap) — inspect manually]")
                    data = b""
                    read = {"cache_hit": True}
                    head_trunc = True
                else:
                    read_limit = max(per_file, doc_cap) if _is_bin_doc(ext) else per_file
                    try:
                        read = read_conn.read_file(share_name, path, max_bytes=read_limit)
                        import base64 as _b64
                        data = _b64.b64decode(read.get("content_b64", ""))
                    except Exception as exc:  # noqa: BLE001
                        ledger.unreadable[path] = str(exc)[:80]
                        _update_inv_status(path, "unreadable", str(exc)[:80])
                        say("ai", f"  ! read failed: {path} — {str(exc)[:60]}")
                        continue
                    if _is_ext_doc(ext) and data:
                        res = _extract_doc(data, ext, max_chars=max(per_file, 16384))
                        content = res.text if res.text else f"(empty {ext})"
                        head_trunc = bool(res.truncated)
                    else:
                        content = _decode_text(data)
                        head_trunc = len(data) >= per_file
                if not read.get("cache_hit"):   # local-db bytes are free
                    with budget_lock:
                        session.budget.bytes_read += len(data)
                    ledger.bytes_read += len(data)
                # SHA-256 content dedup: reuse prior verdict/findings for identical
                # file content across shares/hosts without re-calling the LLM
                sha256_hex = ""
                if dedup_cache is not None and data:
                    sha256_hex = hashlib.sha256(data).hexdigest()
                    cached_v = dedup_cache.get(sha256_hex)
                    if cached_v is not None:
                        dedup_hits += 1
                        if metrics_sink is not None:
                            try:
                                metrics_sink("dedup", ext)
                            except Exception:  # noqa: BLE001
                                pass
                        origin = cached_v["origin"]
                        ledger.record(path, cached_v["verdict"],
                                      f"dedup: identical content to {origin}")
                        _update_inv_status(
                            path,
                            "found" if cached_v["verdict"] == "FOUND" else "dedup",
                            f"dedup: identical to {origin}",
                        )
                        if cached_v["verdict"] == "FOUND":
                            for cf in cached_v.get("findings") or ():
                                cloned = dict(cf)
                                cloned["host"] = host
                                cloned["share"] = share_name
                                cloned["path"] = path
                                note = cloned.get("note") or ""
                                cloned["note"] = (
                                    f"{note} [dedup: identical content to {origin}]".strip()
                                )
                                prior_restored_findings.append(cloned)
                        with pending_lock:
                            pending_map.pop(_norm(path), None)
                        continue
                masked = content
                if masker is not None:
                    masked, _hits = masker.mask_text(content)
                    if _hits and metrics_sink is not None:
                        try:
                            metrics_sink("masked", str(len(_hits)))
                        except Exception:  # noqa: BLE001
                            pass
                ledger.note_file(path)
                ledger.record_tokens(masked, masker, path)
                entries.append({"path": path, "masked": masked,
                                "size": f.get("size", len(data)),
                                "head_truncated": head_trunc,
                                "sha256": sha256_hex})
            if not entries or _stopped():
                continue
            total_seen += len(entries)

            if session_chars > reset_chars:
                say("ai", f"[ai] {share_name}: context near limit — "
                          f"resetting session (ledger carried over)")
                _new_session(opening + "\n" + _DIGEST_PROMPT + ledger.digest())
                llm_request(client, policy, messages,
                            lambda l: say("ai", l), sem,
                            system_text=stream_system)

            chunk = [f"---- {e['path']} ({e['size']}B"
                     f"{' head_truncated' if e['head_truncated'] else ''}) ----\n"
                     f"{e['masked']}" for e in entries]
            digest = (_DIGEST_PROMPT + ledger.digest() + "\n"
                      if ledger.findings or total_seen > k else "")
            batch_hints = (playbook.render_batch_hints([e["path"] for e in entries])
                           if playbook else "")
            prompt = _BATCH_PROMPT.format(
                n=len(entries), share=share_name, host=host, digest=digest) \
                + (batch_hints + "\n" if batch_hints else "") \
                + (f"OPERATOR FOCUS — the scope is fixed, but pay special "
                   f"attention to: {focus}\n\n" if focus else "") \
                + "\n".join(chunk)
            say("ai", f"[ai] {share_name}: request ({len(entries)} files, "
                      f"{len(prompt) // 1000}K chars)")
            if metrics_sink is not None:
                try:
                    metrics_sink("phase", "analyze")
                except Exception:  # noqa: BLE001
                    pass
            messages.append({"role": "user", "content": prompt})
            session_chars += len(prompt)
            try:
                text = llm_request(client, policy, messages,
                                   lambda l: say("ai", l), sem,
                                   system_text=stream_system)
            except Exception as exc:  # noqa: BLE001 — mark group unresolved
                for e in entries:
                    ledger.record(e["path"], "UNRESOLVED", f"request failed: {exc}"[:80])
                _checkpoint()
                say("ai", f"  ! batch failed — {len(entries)} file(s) UNRESOLVED")
                continue
            messages.append({"role": "assistant", "content": text})
            session_chars += len(text)
            verdicts, findings = parse_batch_response(text)
            for e in entries:
                np = _norm(e["path"])
                verdict = verdicts.get(np)
                if verdict:
                    ledger.record(e["path"], verdict, "")
                    inv_st = "found" if verdict.upper() == "FOUND" else "clean"
                    _update_inv_status(e["path"], inv_st)
                with pending_lock:
                    pending_map.pop(np, None)
            for finding in findings:
                finding.setdefault("path", entries[0]["path"])
                ledger.findings.append(finding)
            if metrics_sink is not None:
                try:
                    metrics_sink("analyzed", str(len(entries)))
                    if findings:
                        metrics_sink("finding", str(len(findings)))
                except Exception:  # noqa: BLE001
                    pass
            # Populate SHA-256 dedup cache with newly judged files
            if dedup_cache is not None:
                batch_restored = [dict(f) for f in findings]
                if masker is not None:
                    restore_findings(batch_restored, masker, restore_values=policy.mask_restore)
                by_path: dict[str, list[dict]] = {}
                for rf in batch_restored:
                    by_path.setdefault(_norm(rf.get("path", "")), []).append(rf)
                for e in entries:
                    h = e.get("sha256")
                    if not h:
                        continue
                    np = _norm(e["path"])
                    v = verdicts.get(np)
                    if v in ("CLEAN", "FOUND"):
                        dedup_cache.put(
                            h, v, f"{host}/{share_name}/{e['path']}",
                            findings=by_path.get(np, []) if v == "FOUND" else [],
                        )
            say("ai", f"[ai] {share_name}: {len(verdicts)}/{len(entries)} "
                      f"verdict(s), {len(findings)} finding(s) "
                      f"(total {total_seen} files)")
            _checkpoint()
    finally:
        _flush_inventories()
        if own_conn:
            try:
                read_conn.close()
            except Exception:  # noqa: BLE001
                pass

    # ---- graceful pause path (stop_event set): skip REDUCE & save exact state
    if _stopped():
        if walker_thread is not None and walker_thread.is_alive():
            walker_thread.join(timeout=1.5)
        while not q.empty():
            try:
                item = q.get_nowait()
            except Empty:
                break
            if item is not None:
                np = _norm(item["path"])
                with pending_lock:
                    pending_map.setdefault(np, dict(item))
        _checkpoint(status="paused")
        partial_findings = _snapshot_restored_findings()
        stats = {"dirs_walked": walk_result.get("dirs", 0),
                 "files_seen": len(ledger.verdicts) + len(pending_map),
                 "files_dumped": len(ledger.verdicts),
                 "files_artifacts": len(artifacts_found),
                 "bytes_read": ledger.bytes_read, "errors": len(ledger.unreadable),
                 "files_skipped_ext": len(walk_result.get("skipped", []))}
        say("system", f"[share] {host}/{share_name}: PAUSED — "
                      f"{len(ledger.verdicts)} verdict(s), {len(pending_map)} queued, "
                      f"{len(walk_state.get('frontier') or [])} dir(s) saved for instant resume")
        return {
            "paused": True,
            "report": f"#### Paused mid-share ({len(ledger.verdicts)} file(s) analyzed so far)\n"
                      + ledger.checklist_md([]),
            "findings": partial_findings,
            "memory": ledger.digest(),
            "masked": sum(masker.summary().values()) if masker else 0,
            "masked_entities": masker.summary() if masker else {},
            "stats": stats,
            "artifacts": artifacts_found,
            "known_fps": known_fps,
        }

    # ---- drain remaining + coverage ------------------------------------- #
    while not q.empty():
        try:
            item = q.get_nowait()
        except Empty:
            break
        if item is not None:
            ledger.record(item["path"], "UNRESOLVED", "walk finished during analysis")
    walk_files = walk_result.get("files", [])
    ledger.skipped_ext = walk_result.get("skipped", [])
    for f in walk_files:
        ledger.note_file(f["path"])

    # triage layers 2/4: artifacts get code-generated verdicts (never read)
    for path, g_reason in gpo_skipped:
        ledger.record(path, "SKIPPED", g_reason)
    for path in triage_none:
        ledger.record(path, "SKIPPED", "no snaffler rule matched (not read)")
    for fp in known_fps:
        ledger.record(fp["path"], "SKIPPED",
                      "known false positive — discarded (not read)")
    artifact_findings: list[dict] = []
    for entry in artifacts_found:
        entry.setdefault("host", host)
        entry.setdefault("share", share_name)
        tier = entry["tier"]
        ledger.record(entry["path"], "SKIPPED",
                      f"artifact {tier} — {entry['reason']} (reported without reading)")
        if tier in ("black", "red"):
            artifact_findings.append({
                "path": entry["path"], "category": "credential",
                "username": None, "secret": None,
                "note": f"artifact {tier}: {entry['reason']} — the file itself "
                        f"is a secret store; not read",
                "severity": "high" if tier == "black" else "medium"})
    unresolved = ledger.unresolved()
    if unresolved:
        say("ai", f"[ai] {share_name}: {len(unresolved)} file(s) UNRESOLVED — "
                  f"one corrective round")
        try:
            from .orchestrator import _corrective_checklist_round
            client2 = client_factory()
            listed = "\n".join(f"  {f}" for f in unresolved[:200])
            text = llm_request(
                client2, policy,
                messages + [{"role": "user", "content":
                             f"These files were never analyzed:\n{listed}\n"
                             "Output one FILE: line each."}],
                lambda l: say("ai", l), sem,
                system_text=stream_system)
            verdicts, _ = parse_batch_response(text)
            for path in unresolved:
                verdict = verdicts.get(_norm(path))
                if verdict and verdict != "UNRESOLVED":
                    ledger.record(path, verdict, "(corrective round)")
        except Exception:  # noqa: BLE001 — ledger already marks UNRESOLVED
            say("ai", f"  ! corrective round failed — files stay UNRESOLVED")

    # ---- reduce (stream mode optimization: skip REDUCE on provably clean shares)
    has_any_hit = bool(
        ledger.findings or prior_restored_findings or artifacts_found or ledger.unresolved()
    )
    if has_any_hit:
        say("ai", f"[ai] {share_name}: reduce — writing share report")
        reduce_prompt = (_REDUCE_PROMPT.format(share=share_name, host=host)
                         + "\nLedger:\n" + ledger.checklist_md(
                             [f["path"] for f in walk_files])
                         + "\n\nEntity index:\n" + ledger.digest()
                         + "\n\nFindings so far (JSON):\n"
                         + json.dumps(_snapshot_restored_findings(), ensure_ascii=False)[:8000])
        try:
            reduce_text = llm_request(client_factory(), policy,
                                      [{"role": "user", "content": reduce_prompt}],
                                      lambda l: say("ai", l), sem,
                                      system_text=stream_system)
        except Exception as exc:  # noqa: BLE001
            reduce_text = f"(reduce failed: {exc} — see ledger above)"
    else:
        reduce_text = (
            f"No credentials or sensitive items detected across "
            f"{len(ledger.verdicts)} accounted file(s)"
            + (f" ({dedup_hits} matched via SHA-256 dedup)." if dedup_hits else ".")
        )

    report = (f"#### File checklist (code-verified, {len(ledger.verdicts)} "
              f"+ {len(ledger.unreadable)} unreadable + "
              f"{len(ledger.budget_skipped)} budget-skipped + "
              f"{len(ledger.skipped_ext)} ext-skipped)\n"
              + ledger.checklist_md([f["path"] for f in walk_files])
              + "\n\n#### Findings & summary (AI)\n" + reduce_text)

    # ---- finalize: restore + tag findings ------------------------------- #
    findings = _snapshot_restored_findings() + artifact_findings
    if playbook is not None:
        playbook.annotate_findings(findings)
    for f in findings:
        f.setdefault("host", host)
        f["share"] = share_name
        f.setdefault("severity", "low")
        f.setdefault("category", "other")

    # Stream mode shares run concurrently without a cross-share memory chain,
    # so we skip the extra _generate_share_summary LLM call and use ledger.digest().
    summary = ledger.digest()

    stats = {"dirs_walked": walk_result.get("dirs", 0),
             "files_seen": len(walk_files) + len(ledger.skipped_ext),
             "files_dumped": len(ledger.verdicts),
             "files_artifacts": len(artifacts_found),
             "matched_ext_files": matched_ext_files,
             "ext_counts": dict(ext_counts),
             "dedup_hits": dedup_hits,
             "gpo_skipped": len(gpo_skipped),
             "bytes_read": ledger.bytes_read, "errors": len(ledger.unreadable),
             "files_skipped_ext": len(ledger.skipped_ext)}
    say("system", f"[share] {host}/{share_name}: stream analysis done — "
                  f"{stats['files_dumped']} files "
                  f"({matched_ext_files} matched ext, {dedup_hits} dedup hit(s), "
                  f"{len(artifacts_found)} artifact(s) unread), "
                  f"{len(findings)} finding(s)")
    return {"report": report, "findings": findings, "memory": summary,
            "masked": sum(masker.summary().values()) if masker else 0,
            "masked_entities": masker.summary() if masker else {},
            "stats": stats, "artifacts": artifacts_found,
            "known_fps": known_fps}


def _reset_budget(policy: Policy) -> int:
    limit = policy.context_token_limit
    if limit:
        return int(limit * 3 * float(getattr(policy, "analysis_reset_ratio", 0.7)))
    return 300_000
