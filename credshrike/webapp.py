"""Local web UI: initialize agent runs, watch live progress, read reports.

Design:
- Serves a single static page (CredShrike/web/index.html) that talks to a small
  JSON API and polls — no websockets, no build tooling.
- Runs an AgentSession + AgentLoop on a background thread per run; echo lines
  and scanner progress events land in an in-memory ring buffer the page polls.
- Binds 127.0.0.1 ONLY. The form collects real credentials — this UI is for
  the operator's own machine; do not expose it over the network.
- The LLM client factory is swappable (``_client_factory``) so tests inject a
  scripted fake without any API key.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import uuid
from pathlib import Path

from flask import Flask, Response, jsonify, redirect, request, send_from_directory

from .agent.audit import AuditLog
from .agent.loop import AgentLoop
from .agent.session import AgentSession
from .config import Policy
from .credentials import Credential
from .agent.cli_agent import REGEX_SWEEP_PRESET as SNAFFLER_PRESET, FULL_PRESET

WEB_DIR = Path(__file__).parent / "web"
DEFAULT_AUDIT_DIR = "runs"

app = Flask(__name__)

# swap in tests: webapp._client_factory = lambda: FakeClient()
_client_factory = None


def _build_client(params: dict):
    """LLM client for a run. api_protocol=openai wraps an OpenAI-compatible
    endpoint in the Anthropic-surface adapter; otherwise the Anthropic SDK
    (optionally pointed at an Anthropic-compatible endpoint via base_url)."""
    if params.get("api_protocol") == "openai":
        from types import SimpleNamespace as _NS
        from .agent.openai_compat import build_openai_client
        policy = _NS(api_base_url=params.get("api_base_url") or "",
                     api_key=params.get("api_key") or "",
                     llm_proxy=params.get("llm_proxy") or "")
        return build_openai_client(policy)
    from anthropic import Anthropic
    kwargs = {}
    if params.get("api_base_url"):
        kwargs["base_url"] = params["api_base_url"]
    if params.get("api_key"):
        kwargs["api_key"] = params["api_key"]
    from .agent.llm_http import build_llm_http_client
    http_client = build_llm_http_client(params.get("llm_proxy") or "")
    if http_client is not None:
        kwargs["http_client"] = http_client
    return Anthropic(**kwargs)


class RunState:
    def __init__(self, run_id: str, params: dict):
        self.id = run_id
        self.params = params
        self.status = "starting"     # starting|running|done|error|stopped
        self.preset: str = ""
        self.target: str = ""
        self.lines: list[str] = []
        self.events: list[dict] = []
        self.report: str = ""
        self.report_html_path = ""
        self.error: str = ""
        self.created = time.time()
        self.audit_path = ""
        self.context_override: dict | None = None
        self.session: AgentSession | None = None
        self.loop: AgentLoop | None = None
        self.stop_event = threading.Event()
        self.stopping = False
        self.resumable = False
        self.matched_ext_files = 0
        self.ext_counts: dict[str, int] = {}
        self.dedup_hits = 0
        self.files_analyzed = 0
        self.files_skipped_ext = 0
        self.gpo_skipped = 0
        self.masked_values = 0
        self.findings_count = 0
        self.artifacts_count = 0
        self.hosts_total = 0
        self.hosts_done = 0
        self.current_host = ""
        self.phase = "prepare"       # prepare|discover|walk|analyze|report|done
        self.finished_at: float | None = None
        self._rate_by_sec: dict[int, int] = {}
        self.lock = threading.Lock()

    def _bump_rate(self, count: int) -> None:
        if count <= 0:
            return
        sec = max(0, int(time.time() - self.created))
        self._rate_by_sec[sec] = self._rate_by_sec.get(sec, 0) + count
        cutoff = sec - 180
        if len(self._rate_by_sec) > 200:
            for k in [k for k in self._rate_by_sec if k < cutoff]:
                del self._rate_by_sec[k]

    def record_metric(self, kind: str, value: str = "") -> None:
        with self.lock:
            if kind == "matched":
                self.matched_ext_files += 1
                if value:
                    self.ext_counts[value] = self.ext_counts.get(value, 0) + 1
            elif kind == "dedup":
                self.dedup_hits += 1
                self.files_analyzed += 1
                self._bump_rate(1)
            elif kind == "analyzed":
                try:
                    n = max(1, int(value or 1))
                except (TypeError, ValueError):
                    n = 1
                self.files_analyzed += n
                self._bump_rate(n)
            elif kind == "skipped_ext":
                try:
                    self.files_skipped_ext += max(0, int(value or 1))
                except (TypeError, ValueError):
                    self.files_skipped_ext += 1
            elif kind == "gpo_skipped":
                try:
                    self.gpo_skipped += max(0, int(value or 1))
                except (TypeError, ValueError):
                    self.gpo_skipped += 1
            elif kind == "masked":
                try:
                    self.masked_values += max(0, int(value or 0))
                except (TypeError, ValueError):
                    pass
            elif kind == "finding":
                try:
                    self.findings_count += max(0, int(value or 1))
                except (TypeError, ValueError):
                    self.findings_count += 1
            elif kind == "artifact":
                try:
                    self.artifacts_count += max(0, int(value or 1))
                except (TypeError, ValueError):
                    self.artifacts_count += 1
            elif kind == "phase" and value:
                self.phase = str(value)
            elif kind == "hosts_total":
                try:
                    self.hosts_total = max(0, int(value or 0))
                except (TypeError, ValueError):
                    pass
            elif kind == "host_start":
                self.current_host = str(value or "")
            elif kind == "host_done":
                self.hosts_done += 1
                if self.hosts_total and self.hosts_done > self.hosts_total:
                    self.hosts_total = self.hosts_done

    @staticmethod
    def _classify_event(channel: str, line: str) -> str:
        low = line.lower()
        if "★ hit" in low or ("finding(s)" in low and " 0 finding(s)" not in low) or "artifact " in low:
            return "Finding"
        if "pasteguard" in low or "masking" in low or "redact" in low:
            return "Privacy"
        if "skipped" in low or "prune " in low or "dedup" in low or "unreachable" in low:
            return "Skipped"
        if channel == "walk":
            return "Walk"
        if channel in ("ai", "reduce"):
            return "AI"
        return "System"

    def push(self, line: str) -> None:
        self.push_event("system", line)

    def push_event(self, channel: str, line: str, share: str = "") -> None:
        # cap stored line length: debug-mode tool results can be 40K+ chars
        # per line — raw storage would blow up the polling payload and the
        # browser render
        if len(line) > 4000:
            line = line[:4000] + " …[line truncated — full copy in the report's Debug tab]"
        # prefix every line with elapsed time since run start (mm:ss)
        elapsed = int(time.time() - self.created)
        stamp = f"{elapsed // 60:02d}:{elapsed % 60:02d}"
        stamped = f"[{stamp}] {line}"
        cat = self._classify_event(channel, line)
        with self.lock:
            self.lines.append(stamped)
            if len(self.lines) > 5000:
                del self.lines[:1000]
            self.events.append({"t": stamp, "ch": channel, "cat": cat,
                                "sh": share or "", "text": stamped})
            if len(self.events) > 5000:
                del self.events[:1000]

    def public(self) -> dict:
        session = self.session
        if session is not None:
            red = session.credential.redacted()
            context = {
                "principal": red["principal"],
                "auth_type": red["auth_type"],
                "scope": session.allowed_hosts,
                "read_gate": session.policy.read_gate,
                "domain_source": session.domain_source,
                "dc": session.dc,
                "model": session.policy.model,
                "endpoint": session.policy.api_base_url or "api.anthropic.com",
                "api_protocol": session.policy.api_protocol,
                "thinking": session.policy.thinking_mode,
                "debug": session.policy.debug,
                "preset": self.preset,
                "analysis_mode": session.policy.analysis_mode,
                "analysis_triage": session.policy.analysis_triage,
                "mask_pii": session.policy.mask_pii,
                "mask_secrets": session.policy.mask_secrets,
                "mask_semantic": session.policy.mask_semantic,
                "skip_dc": bool(getattr(session.policy, "skip_dc", False)),
                "exclude_hosts": list(getattr(session.policy, "exclude_hosts", None) or []),
                "scan_documents": bool(getattr(session.policy, "scan_documents", True)),
                "use_playbook": bool(getattr(session.policy, "use_playbook", True)),
                "budget_off": (
                    session.policy.max_tool_calls == 0
                    and session.policy.max_total_read_bytes == 0
                    and session.policy.wall_clock_seconds == 0
                ),
            }
        else:
            context = self.context_override
        with self.lock:
            now_end = self.finished_at if self.finished_at is not None else time.time()
            elapsed_s = max(0, int(now_end - self.created))
            win_start = max(0, elapsed_s - 59)
            rate_series = [self._rate_by_sec.get(sec, 0) for sec in range(win_start, elapsed_s + 1)]
            masked_total = self.masked_values
            if session is not None:
                if session.masker is not None:
                    try:
                        masked_total = max(masked_total, sum(session.masker.summary().values()))
                    except Exception:  # noqa: BLE001
                        pass
                masked_total = max(masked_total, int(session.redactions_applied or 0))
            hosts_total = self.hosts_total or (len(session.allowed_hosts) if session else 0)
            hosts_done = self.hosts_done
            if self.status == "done" and hosts_total and hosts_done < hosts_total:
                hosts_done = hosts_total
            dashboard = {
                "phase": "done" if self.status == "done" else self.phase,
                "elapsed_s": elapsed_s,
                "hosts_total": hosts_total,
                "hosts_done": hosts_done,
                "current_host": self.current_host,
                "files_matched": self.matched_ext_files,
                "files_analyzed": self.files_analyzed,
                "files_skipped_ext": self.files_skipped_ext,
                "gpo_skipped": self.gpo_skipped,
                "dedup_hits": self.dedup_hits,
                "masked_values": masked_total,
                "findings_count": self.findings_count,
                "artifacts_count": self.artifacts_count,
                "rate_start_s": win_start,
                "rate_series": rate_series,
            }
            scan_metrics = {
                "matched_ext_files": self.matched_ext_files,
                "ext_counts": dict(self.ext_counts),
                "dedup_hits": self.dedup_hits,
            }
            lines_tail = self.lines[-300:]
            events_tail = self.events[-400:]

        return {
            "id": self.id, "status": self.status, "created": self.created,
            "preset": self.preset, "target": self.target,
            "interactive": self.loop is not None,
            "stoppable": True,
            "stopping": self.stopping,
            "resumable": self.resumable,
            "scan_metrics": scan_metrics,
            "dashboard": dashboard,
            "lines": lines_tail,
            "events": events_tail,
            "report": self.report, "error": self.error,
            "report_html": self.report_html_path or None,
            "audit_path": self.audit_path,
            "budget": session.budget.snapshot() if session else None,
            "budget_off": bool(context and context.get("budget_off")),
            "flagged": session.flagged_files if session else [],
            "redactions": session.redactions_applied if session else 0,
            "context": context,
            "context_tokens": (self.loop.context_tokens if self.loop else 0),
            "context_limit": (session.policy.context_token_limit or 0 if session else 0),
        }


RUNS: dict[str, RunState] = {}


# --------------------------------------------------------------------------- #
# run lifecycle (background thread)
# --------------------------------------------------------------------------- #
def _start_run(params: dict) -> str:
    run_id = uuid.uuid4().hex[:12]
    state = RunState(run_id, params)
    RUNS[run_id] = state
    threading.Thread(target=_execute_run, args=(state,), daemon=True).start()
    return run_id


def _execute_run(state: RunState) -> None:
    inv_cache = None
    try:
        state.status = "running"
        params = state.params

        credential = Credential.from_profile(_auth_from_params(params))
        credential.validate()
        policy = Policy.load(params.get("policy_path") or None)
        _apply_policy_overrides(policy, params)

        # SMB/LDAP/ADWS through the pivot proxy, LLM API calls stay direct
        if policy.socks_proxy:
            from .socks_proxy import apply_socks_proxy
            apply_socks_proxy(policy.socks_proxy)

        # Arm the shared inventory cache (<audit_dir>/.cache/inventory.db) for
        # Web UI runs too so directory walks, shares, and file reads survive
        # stops/resumes and repeat scans without re-hitting SMB.
        from .inventory_cache import InventoryCache
        from .smb_session import arm_inventory_cache, disarm_inventory_cache
        cache_dir = (
            os.path.dirname(os.path.abspath(params["resume_dir"]))
            if params.get("resume_dir")
            else (params.get("audit_dir") or DEFAULT_AUDIT_DIR)
        )
        inv_cache = InventoryCache.open(cache_dir, policy)
        if inv_cache is not None:
            if params.get("refresh_cache"):
                inv_cache.wipe()
            arm_inventory_cache(inv_cache)

        # default preset: bare runs (no preset AND no goal) → domain sweep;
        # normalize old spellings (full/full-domain/snaffler) to canonical.
        # Resolved BEFORE the resume branch: a resumed run carries the same
        # preset, and the budget defaults must apply to it too.
        from .agent.cli_agent import (DOMAIN_PRESET, HOST_PRESET,
                                      normalize_preset)
        effective_preset = normalize_preset(
            params.get("preset") or ("" if params.get("goal") else DOMAIN_PRESET))

        # deterministic sweeps (domain/host): budget caps default OFF — the
        # read scope was the operator's choice, not the model's. Must run
        # before the resume branch: a resumed manifest already carries its
        # elapsed_s, so a default 1800s clock would skip every host at once.
        _apply_sweep_budget_defaults(policy, effective_preset, params)

        # Populate redacted run context immediately so domain/host/resume
        # sweeps also show full telemetry in the live monitor.
        state.preset = effective_preset or ("custom" if params.get("goal") else "domain")
        host_preview = [h.strip() for h in (params.get("host") or "").split(",") if h.strip()]
        if params.get("resume_dir"):
            state.target = os.path.basename(os.path.normpath(params["resume_dir"]))
        elif host_preview:
            state.target = ", ".join(host_preview)
        else:
            state.target = params.get("dc") or "domain"
        red = credential.redacted()
        state.context_override = {
            "principal": red["principal"],
            "auth_type": red["auth_type"],
            "scope": host_preview,
            "read_gate": policy.read_gate,
            "domain_source": params.get("domain_source") or "auto",
            "dc": params.get("dc") or "",
            "model": policy.model,
            "endpoint": policy.api_base_url or (
                "openai" if policy.api_protocol == "openai" else "api.anthropic.com"
            ),
            "api_protocol": policy.api_protocol,
            "thinking": policy.thinking_mode,
            "debug": policy.debug,
            "preset": state.preset,
            "analysis_mode": policy.analysis_mode,
            "analysis_triage": policy.analysis_triage,
            "mask_pii": policy.mask_pii,
            "mask_secrets": policy.mask_secrets,
            "mask_semantic": policy.mask_semantic,
            "skip_dc": bool(getattr(policy, "skip_dc", False)),
            "exclude_hosts": list(getattr(policy, "exclude_hosts", None) or []),
            "scan_documents": bool(getattr(policy, "scan_documents", True)),
            "use_playbook": bool(getattr(policy, "use_playbook", True)),
            "gpo_mode": str(getattr(policy, "gpo_mode", "smart") or "smart"),
            "dedup_content": bool(getattr(policy, "dedup_content", True)),
            "budget_off": (
                policy.max_tool_calls == 0
                and policy.max_total_read_bytes == 0
                and policy.wall_clock_seconds == 0
            ),
        }

        # resume an interrupted sweep: automatically inherit ALL original sweep
        # settings from run.json (dc, domain_source, skip_dc, exclude_hosts,
        # dump/triage/document settings) EXCEPT model / LLM endpoint / credentials
        # so the operator can freely switch models on resume without fingerprint errors.
        if params.get("resume_dir"):
            from .agent.orchestrator import run_domain_sweep
            from .runstate import RunManifest, apply_manifest_components
            resume_dir = params["resume_dir"]
            mf = RunManifest.load(resume_dir)   # fail fast on a bad path
            orig = apply_manifest_components(mf, policy)
            state.context_override.update({
                "dc": orig["dc"],
                "domain_source": orig["domain_source"],
                "analysis_mode": policy.analysis_mode,
                "analysis_triage": policy.analysis_triage,
                "skip_dc": bool(getattr(policy, "skip_dc", False)),
                "exclude_hosts": list(getattr(policy, "exclude_hosts", None) or []),
                "scan_documents": bool(getattr(policy, "scan_documents", True)),
            })
            summary = run_domain_sweep(
                credential=credential, policy=policy,
                audit_dir=os.path.dirname(os.path.abspath(resume_dir)) or "runs",
                dc=orig["dc"],
                domain_source=orig["domain_source"],
                computers_filter=orig["computers_filter"],
                max_hosts=orig["max_hosts"],
                focus=params.get("goal") or "",
                client_factory=lambda: (_client_factory() if _client_factory
                                        else _build_client(params)),
                echo=state.push, emit=state.push_event,
                resume_dir=resume_dir,
                stop_event=state.stop_event,
                inherit_manifest=True,
                metrics_sink=state.record_metric)
            done = sum(1 for h in summary["hosts"] if h["status"] == "done")
            stopped = bool(summary.get("stopped"))
            prefix = "Paused run" if stopped else "Resumed run"
            state.report = (f"{prefix}: {done}/{len(summary['hosts'])} host(s), "
                            f"{len(summary['merged']['credentials'])} credential(s). "
                            f"Report: {summary['index_html']}")
            state.report_html_path = summary["index_html"]
            state.audit_path = summary["run_dir"]
            state.resumable = stopped
            state.stopping = False
            state.findings_count = max(state.findings_count, len(summary["merged"]["credentials"]))
            state.finished_at = time.time()
            state.phase = "done" if not stopped else state.phase
            state.status = "stopped" if stopped else "done"
            return

        # 'host' preset with specific host(s) → orchestrator scoped to those hosts
        # (gets parallel dump + config banner, same as the domain sweep)
        if effective_preset == HOST_PRESET and params.get("host"):
            from .agent.orchestrator import run_domain_sweep
            from .domain.base import ComputerRecord
            host_list = [h.strip() for h in params["host"].split(",") if h.strip()]
            summary = run_domain_sweep(
                credential=credential, policy=policy,
                audit_dir=params.get("audit_dir") or "runs",
                dc=params.get("dc") or "",
                domain_source=params.get("domain_source") or "auto",
                focus=params.get("goal") or "",
                client_factory=lambda: (_client_factory() if _client_factory
                                        else _build_client(params)),
                echo=state.push,
                emit=state.push_event,
                source_override=lambda: [ComputerRecord(cn=h.split(".")[0], dns_name=h)
                                        for h in host_list],
                concurrency=int(params.get("concurrency") or policy.read_threads),
                stop_event=state.stop_event,
                metrics_sink=state.record_metric)
            done = sum(1 for h in summary["hosts"] if h["status"] == "done")
            stopped = bool(summary.get("stopped"))
            prefix = "Paused scan" if stopped else "Full scan"
            state.report = (f"{prefix}: {done}/{len(summary['hosts'])} host(s), "
                            f"{len(summary['merged']['credentials'])} credential(s). "
                            f"Report: {summary['index_html']}")
            state.report_html_path = summary["index_html"]
            state.audit_path = summary["run_dir"]
            state.resumable = stopped
            state.stopping = False
            state.findings_count = max(state.findings_count, len(summary["merged"]["credentials"]))
            state.finished_at = time.time()
            state.phase = "done" if not stopped else state.phase
            state.status = "stopped" if stopped else "done"
            return

        if effective_preset == DOMAIN_PRESET:
            from .agent.orchestrator import run_domain_sweep
            summary = run_domain_sweep(
                credential=credential, policy=policy,
                audit_dir=params.get("audit_dir") or "runs",
                dc=params.get("dc") or "",
                domain_source=params.get("domain_source") or "auto",
                focus=params.get("goal") or "",
                computers_filter=params.get("computers_filter") or "",
                max_hosts=int(params["max_hosts"]) if params.get("max_hosts") else None,
                concurrency=int(params.get("concurrency") or policy.read_threads),
                client_factory=lambda: (_client_factory() if _client_factory
                                        else _build_client(params)),
                echo=state.push,
                emit=state.push_event,
                stop_event=state.stop_event,
                metrics_sink=state.record_metric)
            done = sum(1 for h in summary["hosts"] if h["status"] == "done")
            stopped = bool(summary.get("stopped"))
            prefix = "Domain sweep paused" if stopped else "Domain sweep"
            state.report = (f"{prefix}: {done}/{len(summary['hosts'])} hosts swept, "
                            f"{len(summary['merged']['credentials'])} unique credential(s). "
                            f"Index report: {summary['index_html']}")
            state.report_html_path = summary["index_html"]
            state.audit_path = summary["run_dir"]
            state.resumable = stopped
            state.stopping = False
            state.findings_count = max(state.findings_count, len(summary["merged"]["credentials"]))
            state.finished_at = time.time()
            state.phase = "done" if not stopped else state.phase
            state.status = "stopped" if stopped else "done"
            return

        audit = AuditLog.new_run(params.get("audit_dir") or "runs")
        state.audit_path = audit.path
        hosts = [h.strip() for h in (params.get("host") or "").split(",") if h.strip()]
        session = AgentSession(credential, policy, audit, hosts=hosts,
                               dc=params.get("dc") or "",
                               domain_source=params.get("domain_source") or "auto")
        session.event_hook = lambda kind, data: state.push(_fmt_event(kind, data))
        state.session = session

        client = _client_factory() if _client_factory else _build_client(params)
        loop = AgentLoop(client, session, policy, audit,
                         echo=lambda line: state.push(line))
        state.loop = loop

        goal = params.get("goal") or ""
        preset = effective_preset or ""
        if preset in ("snaffler", "regex-sweep") and not goal:
            goal = SNAFFLER_PRESET
        elif preset == HOST_PRESET and not goal:
            goal = FULL_PRESET
        if not goal:
            raise ValueError("no goal or preset given")
        state.record_metric("phase", "analyze")
        state.report = loop.run(goal)
        state.record_metric("phase", "report")
        state.report_html_path = _emit_report(loop, session, policy, audit, client,
                                              state.report)
        state.finished_at = time.time()
        state.phase = "done" if not loop.stop_requested else state.phase
        state.status = "stopped" if loop.stop_requested else "done"
    except Exception as exc:  # noqa: BLE001 — surface to the UI
        state.error = f"{type(exc).__name__}: {exc}"
        state.finished_at = time.time()
        state.status = "error"
    finally:
        if state.session is not None:
            try:
                state.session.close()
            except Exception:  # noqa: BLE001
                pass
        if inv_cache is not None:
            try:
                from .smb_session import disarm_inventory_cache
                disarm_inventory_cache(inv_cache)
                inv_cache.close()
            except Exception:  # noqa: BLE001
                pass


def _emit_report(loop, session, policy, audit, client, report_md: str) -> str:
    """Build the standalone HTML report next to this run's audit log."""
    from pathlib import Path
    from .agent.findings import extract_findings
    from .masking import restore_findings
    findings, extraction_error = [], ""
    try:
        findings = extract_findings(client, policy, loop.messages)
        restore_findings(findings, session.masker,
                         restore_values=policy.mask_restore)
    except Exception as exc:  # noqa: BLE001 - report must still build
        extraction_error = f"{type(exc).__name__}: {exc}"
    from .report import write_report
    red = session.credential.redacted()
    path = str(Path(audit.path).with_suffix(".report.html"))
    write_report(path,
                 artifacts=[a for s in session.scan_results
                            for a in s.get("artifacts", [])],
                 known_fps=[f for s in session.scan_results
                            for f in s.get("known_fps", [])],
                 context={"principal": red["principal"], "auth_type": red["auth_type"],
                          "scope": session.allowed_hosts, "model": policy.model,
                          "endpoint": policy.api_base_url or "api.anthropic.com"},
                 masking=({"entities": session.masker.summary(),
                           "restored": policy.mask_restore}
                          if session.masker is not None else None),
                 findings=findings, scan_results=session.scan_results,
                 flagged=session.flagged_files, report_md=report_md,
                 audit_path=audit.path, redactions=session.redactions_applied,
                 extraction_error=extraction_error,
                 domain_computers=session.domain_computers,
                 share_inventories=session.share_inventories,
                 transcript=loop.transcript,
                 debug_results=session.debug_results if session.policy.debug else [])
    return path


def _fmt_event(kind: str, data: dict) -> str:
    if kind == "transport":
        return (f"  ◆ TRANSPORT: using [{data.get('using','?').upper()}] "
                f"for {data.get('query','?')} (requested: {data.get('requested','?')})")
    if kind == "walk":
        return f"  ⋮ walk {data.get('path') or '/'}"
    if kind == "scan":
        return f"  ⋮ scan [{data.get('tier')}] {data.get('path')} ({data.get('size')} B)"
    if kind == "hit":
        return f"  ★ HIT {data.get('path')} [{data.get('pattern')}]"
    if kind == "file_hit":
        return f"  ★ {data.get('hits')} hit(s) in {data.get('path')}"
    if kind == "done":
        return (f"  ⋮ sweep done: {data.get('matches_total')} match(es), "
                f"truncated={data.get('truncated')}")
    if kind == "walk_error" or kind == "read_error":
        return f"  ! {kind}: {data.get('path')} — {data.get('error')}"
    if kind == "rate_limited":
        return f"  ⏳ rate limited, waiting {data.get('wait')}s (attempt {data.get('attempt')})"
    return f"  ⋮ {kind} {json.dumps(data, ensure_ascii=False)[:160]}"


def _auth_from_params(params: dict) -> dict:
    return {"auth_type": params.get("auth_type", "password"),
            "username": params.get("username", ""),
            "domain": params.get("domain", ""),
            "password": params.get("password", ""),
            "hashes": params.get("hashes", ""),
            "aes_key": params.get("aes_key", ""),
            "ticket": params.get("ticket", ""),
            "kdc": params.get("kdc", "")}


def _apply_sweep_budget_defaults(policy: Policy, preset: str, params: dict) -> None:
    """Deterministic sweeps (domain/host): budget caps default OFF (0 =
    unlimited) — the read scope was the operator's choice, not the model's.
    Mirrors cli_agent._apply_sweep_budget_defaults. Keys match the
    limits&budgets form fields (max_total_read_bytes / wall_clock_seconds in
    policy units, already applied by _apply_policy_overrides) so an explicit
    value WINS; agent-driven presets keep the policy defaults."""
    if preset not in ("domain", "host"):
        return
    if not params.get("max_tool_calls"):
        policy.max_tool_calls = 0
    if not params.get("max_total_read_bytes"):
        policy.max_total_read_bytes = 0
    if not params.get("wall_clock_seconds"):
        policy.wall_clock_seconds = 0


def _apply_policy_overrides(policy: Policy, params: dict) -> None:
    if params.get("model"):
        policy.model = params["model"]
    # numeric caps/budgets from the "limits & budgets" section; empty = keep
    # the policy (or DEFAULT_POLICY_DICT) value
    for key in ("max_file_bytes", "result_char_cap", "dump_per_file_bytes",
                "dump_max_files", "dump_depth", "max_total_read_bytes",
                "max_tool_calls", "wall_clock_seconds", "max_entries",
                "scan_max_files", "scan_max_file_bytes"):
        try:
            value = int(params.get(key))
        except (TypeError, ValueError):
            continue
        if value > 0:
            setattr(policy, key, value)
    if params.get("concurrency"):
        policy.read_threads = int(params["concurrency"])
    if params.get("read_gate"):
        policy.read_gate = params["read_gate"]
    if params.get("max_read_tokens"):
        policy.max_read_tokens = int(params["max_read_tokens"])
    if params.get("flag_oversize_mb"):
        policy.flag_oversize_bytes = int(float(params["flag_oversize_mb"]) * 1024 * 1024)
    if params.get("redact"):
        policy.redact_literals = [w.strip() for w in params["redact"].split(",") if w.strip()]
    if params.get("redact_patterns"):
        policy.redact_patterns = list(params["redact_patterns"])
    if params.get("scan_patterns") and isinstance(params["scan_patterns"], dict):
        policy.scan_extra_patterns.update(params["scan_patterns"])
    if params.get("api_base_url"):
        policy.api_base_url = params["api_base_url"]
    if params.get("api_key"):
        policy.api_key = params["api_key"]
    if params.get("thinking_mode"):
        policy.thinking_mode = params["thinking_mode"]
    elif params.get("api_base_url"):
        # adaptive thinking is Anthropic-specific; default off off-API
        policy.thinking_mode = "off"
    if params.get("debug"):
        policy.debug = True
    if "stream" in params:
        policy.stream = bool(params["stream"])
    if "prompt_cache" in params:
        policy.prompt_cache = bool(params["prompt_cache"])
    if params.get("analysis_mode") in ("batch", "stream"):
        policy.analysis_mode = params["analysis_mode"]
    if params.get("max_concurrent_llm"):
        policy.max_concurrent_llm = int(params["max_concurrent_llm"])
    if params.get("max_shares_in_flight"):
        policy.max_shares_in_flight = int(params["max_shares_in_flight"])
    if "analysis_triage" in params:
        policy.analysis_triage = bool(params["analysis_triage"])
    if "mask_pii" in params:
        policy.mask_pii = bool(params["mask_pii"])
    if "mask_secrets" in params:
        policy.mask_secrets = bool(params["mask_secrets"])
    if "mask_semantic" in params:
        policy.mask_semantic = bool(params["mask_semantic"])
    if "use_surrogates" in params:
        policy.mask_same_length = (["PERSON", "ENV_PASSWORD"]
                                   if params["use_surrogates"] else [])
    if params.get("surrogate_style"):
        policy.mask_surrogate_style = params["surrogate_style"]
    if params.get("mask_email_domain"):
        policy.mask_email_domain = params["mask_email_domain"]
    if params.get("api_protocol"):
        policy.api_protocol = params["api_protocol"]
    if params.get("llm_proxy"):
        policy.llm_proxy = params["llm_proxy"]
    if params.get("socks_proxy"):
        policy.socks_proxy = params["socks_proxy"]
    if params.get("mask_netbios_domain"):
        policy.mask_netbios_domain = params["mask_netbios_domain"]
    if params.get("mask_semantic_model"):
        policy.mask_semantic_model = params["mask_semantic_model"]
        policy.mask_semantic = True
    if params.get("no_mask_restore"):
        policy.mask_restore = False
    if "exclude_hosts" in params:
        raw_ex = params.get("exclude_hosts")
        if isinstance(raw_ex, list):
            policy.exclude_hosts = [str(h).strip() for h in raw_ex if str(h).strip()]
        elif isinstance(raw_ex, str):
            policy.exclude_hosts = [h.strip() for h in raw_ex.split(",") if h.strip()]
    if "skip_dc" in params:
        policy.skip_dc = bool(params["skip_dc"])
    if "scan_documents" in params:
        policy.scan_documents = bool(params["scan_documents"])
    if params.get("doc_max_mb"):
        try:
            mb = float(params["doc_max_mb"])
            if mb > 0:
                policy.doc_max_file_bytes = int(mb * 1024 * 1024)
        except (TypeError, ValueError):
            pass
    if "use_playbook" in params:
        policy.use_playbook = bool(params["use_playbook"])
    if params.get("playbook_path"):
        policy.playbook_path = str(params["playbook_path"]).strip()
    if params.get("gpo_mode") in ("smart", "skip", "full"):
        policy.gpo_mode = params["gpo_mode"]
    if "dedup_content" in params:
        policy.dedup_content = bool(params["dedup_content"])
    if params.get("skip_exts"):
        raw = str(params["skip_exts"]).strip().lower()
        if raw == "none":
            policy.dump_skip_exts = []      # user explicitly wants to read everything
        elif raw:
            policy.dump_skip_exts = [e.strip() + ("" if e.strip().startswith(".") else ".")
                                      for e in raw.split(",") if e.strip()]
    # empty/absent = keep policy default (.rar,.7z,.zip,.exe,.msi,.dll)
    if params.get("context_limit"):
        policy.context_token_limit = int(params["context_limit"])


# --------------------------------------------------------------------------- #
# routes
# --------------------------------------------------------------------------- #
@app.route("/logo.png")
def logo():
    return send_from_directory(WEB_DIR, "credshrike.png", mimetype="image/png")


@app.route("/")
def index():
    if not (WEB_DIR / "index.html").is_file():
        return ("CredShrike UI asset missing: credshrike/web/index.html was not "
                "installed with the package. Reinstall the project "
                "(pip install -e .) or run from the repository root.", 500,
                {"Content-Type": "text/plain; charset=utf-8"})
    return send_from_directory(WEB_DIR, "index.html")


# the UI only lives at "/" — these are the URLs people type by habit
@app.route("/index.html")
@app.route("/index.htm")
@app.route("/ui")
@app.route("/ui/")
def index_alias():
    return redirect("/", code=302)


@app.route("/favicon.ico")
def favicon():
    return "", 204


@app.route("/api/runs", methods=["POST"])
def create_run():
    params = request.get_json(force=True, silent=True) or {}
    run_id = _start_run(params)
    return jsonify({"id": run_id})


def _safe_run_name(name: str) -> bool:
    return (
        bool(name)
        and "/" not in name
        and "\\" not in name
        and ".." not in name
        and name.startswith("domain_")
    )


def _safe_html_filename(filename: str) -> bool:
    return (
        bool(filename)
        and "/" not in filename
        and "\\" not in filename
        and ".." not in filename
        and filename.lower().endswith(".html")
    )


@app.route("/api/runs/history")
def runs_history():
    """Resumable & completed runs on disk (pure scan — survives webapp restarts)."""
    from .runstate import scan_run_dirs
    audit_dir = request.args.get("audit_dir") or DEFAULT_AUDIT_DIR
    runs = scan_run_dirs(audit_dir)
    for entry in runs:
        rdir = entry["run_dir"]
        run_name = os.path.basename(os.path.normpath(rdir))
        entry["run_name"] = run_name
        host_reports = []
        try:
            for fname in sorted(os.listdir(rdir)):
                if fname.endswith(".report.html"):
                    host_reports.append(fname)
        except OSError:
            pass
        report_file = ""
        if os.path.isfile(os.path.join(rdir, "index.html")):
            report_file = "index.html"
        elif host_reports:
            report_file = host_reports[0]
        entry["has_report"] = bool(report_file)
        entry["host_reports_count"] = len(host_reports)
        entry["report_url"] = (
            f"/api/history/{run_name}/{report_file}"
            if report_file and _safe_run_name(run_name) else ""
        )
    return jsonify({"runs": runs})


@app.route("/api/history/<run_name>/<path:filename>")
def history_artifact(run_name, filename):
    """Serve saved HTML reports from disk under DEFAULT_AUDIT_DIR/<run_name>/.
    Basenames only, HTML only, strict containment check."""
    if not _safe_run_name(run_name) or not _safe_html_filename(filename):
        return jsonify({"error": "bad path"}), 400
    base = Path(DEFAULT_AUDIT_DIR).resolve()
    target = (base / run_name / filename).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        return jsonify({"error": "bad path"}), 400
    if not target.is_file():
        return jsonify({"error": "not found"}), 404
    return Response(target.read_text(encoding="utf-8"), mimetype="text/html")


# --------------------------------------------------------------------------- #
# experience / distilled playbook API
# --------------------------------------------------------------------------- #
@app.route("/api/experience", methods=["GET"])
def get_experience():
    """Return consolidated experience stats, recent feedback, and active playbook."""
    from .experience import ExperienceStore, Playbook
    store = ExperienceStore()
    pb = Playbook.load()
    return jsonify({
        "stats": store.stats(),
        "feedback": store.list_feedback(limit=50),
        "playbook": pb.to_dict(),
        "rendered_prompt": pb.render_system_block(),
    })


@app.route("/api/experience/feedback", methods=["POST"])
def add_experience_feedback():
    """Record sanitized operator TP / FP / missed feedback."""
    from .experience import ExperienceStore
    body = request.get_json(force=True, silent=True) or {}
    verdict = str(body.get("verdict") or "").strip().lower()
    path = str(body.get("path") or "").strip()
    if verdict not in ("tp", "fp", "missed") or not path:
        return jsonify({"error": "verdict (tp|fp|missed) and path are required"}), 400
    row_id = ExperienceStore().record_feedback(
        verdict=verdict,
        path=path,
        run_dir=str(body.get("run_dir") or ""),
        host=str(body.get("host") or ""),
        share=str(body.get("share") or ""),
        category=str(body.get("category") or "credential"),
        reason_tag=str(body.get("reason_tag") or ""),
        note=str(body.get("note") or ""),
    )
    return jsonify({"ok": True, "id": row_id})


@app.route("/api/experience/distill", methods=["POST"])
def run_experience_distill():
    """Ingest runs/ checkpoints into experience.db and distill playbook.yaml."""
    from .experience import ExperienceStore, Playbook, distill_playbook
    body = request.get_json(force=True, silent=True) or {}
    audit_dir = str(body.get("audit_dir") or DEFAULT_AUDIT_DIR)
    store = ExperienceStore()
    ingested = store.ingest_runs(audit_dir)
    pb = distill_playbook(store, Playbook.load())
    saved_path = pb.save()
    return jsonify({
        "ok": True,
        "ingested": ingested,
        "playbook_path": str(saved_path),
        "playbook": pb.to_dict(),
        "rendered_prompt": pb.render_system_block(),
        "stats": store.stats(),
    })


@app.route("/api/experience/playbook", methods=["POST"])
def update_experience_playbook():
    """Toggle/approve individual playbook rules or discards and save playbook.yaml."""
    from .experience import Playbook, sanitize_experience_text
    body = request.get_json(force=True, silent=True) or {}
    pb = Playbook.load()
    action = body.get("action")
    if action == "toggle_rule":
        section = body.get("section")
        rid = body.get("id")
        enabled = bool(body.get("enabled", True))
        target_list = (pb.avoid_false_positives if section == "avoid_false_positives"
                       else pb.watch_patterns if section == "watch_patterns" else None)
        if target_list is None:
            return jsonify({"error": "invalid section"}), 400
        for r in target_list:
            if r.get("id") == rid:
                r["enabled"] = enabled
    elif action == "toggle_discard":
        name = str(body.get("name") or "").strip().lower()
        approved = bool(body.get("approved", False))
        for item in pb.extra_discard_names:
            if str(item.get("name") or "").lower() == name:
                item["approved"] = approved
    elif action == "add_rule":
        section = body.get("section")
        rule_text = sanitize_experience_text(str(body.get("rule") or ""))
        if not rule_text:
            return jsonify({"error": "rule text required"}), 400
        if section == "avoid_false_positives":
            rid = f"fp-{len(pb.avoid_false_positives) + 1:02d}"
            pb.avoid_false_positives.append({
                "id": rid, "rule": rule_text, "confidence": "high",
                "evidence_count": 1, "enabled": True,
            })
        elif section == "watch_patterns":
            rid = f"tp-{len(pb.watch_patterns) + 1:02d}"
            pb.watch_patterns.append({
                "id": rid, "rule": rule_text, "confidence": "high",
                "evidence_count": 1, "enabled": True,
            })
        else:
            return jsonify({"error": "invalid section"}), 400
    else:
        return jsonify({"error": "unknown action"}), 400
    pb.save()
    return jsonify({
        "ok": True,
        "playbook": pb.to_dict(),
        "rendered_prompt": pb.render_system_block(),
    })


@app.route("/api/runs", methods=["GET"])
def list_runs():
    return jsonify([
        {
            "id": r.id,
            "status": r.status,
            "created": r.created,
            "preset": r.preset,
            "target": r.target,
            "report_html": bool(r.report_html_path),
            "interactive": r.loop is not None,
        }
        for r in reversed(list(RUNS.values()))
    ])


@app.route("/api/runs/<run_id>", methods=["GET"])
def get_run(run_id):
    state = RUNS.get(run_id)
    if state is None:
        return jsonify({"error": "unknown run"}), 404
    return jsonify(state.public())


@app.route("/api/runs/<run_id>/goal", methods=["POST"])
def followup_goal(run_id):
    state = RUNS.get(run_id)
    if state is None:
        return jsonify({"error": "unknown run"}), 404
    if state.status not in ("done", "stopped"):
        return jsonify({"error": f"run is {state.status}"}), 409
    body = request.get_json(force=True, silent=True) or {}
    goal = body.get("goal", "")
    if not goal:
        return jsonify({"error": "goal required"}), 400

    def _run():
        try:
            state.status = "running"
            state.report = state.loop.run(goal)
            session = state.session
            state.report_html_path = _emit_report(
                state.loop, session, session.policy,
                session.audit, _client_factory() if _client_factory
                else _build_client(state.params), state.report)
            state.status = "stopped" if state.loop.stop_requested else "done"
        except Exception as exc:  # noqa: BLE001
            state.error = f"{type(exc).__name__}: {exc}"
            state.status = "error"

    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"ok": True})


@app.route("/api/runs/<run_id>/stop", methods=["POST"])
def stop_run(run_id):
    state = RUNS.get(run_id)
    if state is None:
        return jsonify({"error": "unknown run"}), 404
    state.stopping = True
    state.stop_event.set()
    if state.loop is not None:
        state.loop.stop_requested = True
    state.push("[ui] stop requested — finishing current step and saving checkpoint…")
    return jsonify({"ok": True})


@app.route("/api/runs/<run_id>/resume", methods=["POST"])
def resume_run(run_id):
    """One-click in-place resume of a stopped/paused sweep run, reusing its
    in-memory credentials + run_dir and optionally overriding LLM model/endpoint."""
    state = RUNS.get(run_id)
    if state is None:
        return jsonify({"error": "unknown run"}), 404
    if state.status in ("starting", "running"):
        return jsonify({"error": "run is still active"}), 409
    run_dir = state.audit_path
    if not run_dir or not os.path.isdir(run_dir):
        return jsonify({"error": "run has no resumable checkpoint directory"}), 400
    body = request.get_json(force=True, silent=True) or {}
    new_params = dict(state.params)
    new_params["resume_dir"] = run_dir
    # Allow switching LLM model/protocol/endpoint/key freely on resume
    for k in ("model", "api_protocol", "api_base_url", "api_key", "llm_proxy"):
        if body.get(k):
            new_params[k] = body[k]
    new_id = _start_run(new_params)
    return jsonify({"id": new_id})


@app.route("/api/runs/<run_id>/report_html")
def report_html(run_id):
    state = RUNS.get(run_id)
    if state is None or not state.report_html_path or not os.path.exists(state.report_html_path):
        return jsonify({"error": "no report yet"}), 404
    with open(state.report_html_path, "r", encoding="utf-8") as fh:
        return Response(fh.read(), mimetype="text/html")


@app.route("/api/runs/<run_id>/<path:filename>")
def run_artifact(run_id, filename):
    """Serve sibling artifacts of a run's report (full-domain index links to
    per-host reports with relative hrefs — under this route they resolve to
    /api/runs/<id>/<file>, which lands here). Basenames only, no traversal."""
    state = RUNS.get(run_id)
    if state is None:
        return jsonify({"error": "unknown run"}), 404
    if "/" in filename or "\\" in filename or ".." in filename:
        return jsonify({"error": "bad path"}), 400
    base = os.path.dirname(state.report_html_path or "") or state.audit_path
    target = os.path.join(base, filename)
    if not os.path.isfile(target):
        return jsonify({"error": "not found"}), 404
    with open(target, "r", encoding="utf-8") as fh:
        return Response(fh.read(), mimetype="text/html")


def _find_free_port(bind: str, port: int, max_attempts: int = 20) -> int:
    """First port >= `port` that binds cleanly (probe socket). If the next
    `max_attempts` ports are all taken, return the original port so app.run
    surfaces the bind error as before."""
    for candidate in range(port, port + max_attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind((bind, candidate))
            except OSError:
                continue
            return candidate
    return port


def serve(bind: str = "127.0.0.1", port: int = 8080):
    free = _find_free_port(bind, port)
    if free != port:
        print(f"[ui] port {port} busy — using {free} instead")
    print(f"[ui] http://{bind}:{free}  (local only — the form holds real credentials)")
    app.run(host=bind, port=free, threaded=True)


def register(subparsers) -> None:
    p = subparsers.add_parser("ui", help="local web UI for the agent")
    p.add_argument("--bind", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8080)
    p.set_defaults(func=lambda args: serve(args.bind, args.port))
