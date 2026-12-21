"""Tests for Graceful Stop (domain/host/stream), Zero-Wait Instant Resume
(AI findings + folder BFS frontier + pending_files), and Model-Flexible
Manifest Inheritance."""

from __future__ import annotations

import base64
import json
import threading
import time
from types import SimpleNamespace

import pytest

from credshrike.agent.orchestrator import run_domain_sweep
from credshrike.agent.stream_analysis import analyze_share_streaming
from credshrike.config import Policy
from credshrike.credentials import Credential
from credshrike.domain.base import ComputerRecord
from credshrike.runstate import (RunManifest, ShareStateStore,
                                 apply_manifest_components,
                                 fingerprint_components, fingerprint_diff,
                                 scan_run_dirs)


def _cred():
    return Credential.from_args("password", "svc", "corp.local", password="pw")


# =========================================================================== #
# 1. Manifest inheritance keeps all settings EXCEPT model
# =========================================================================== #
def test_resume_allows_model_switch_and_inherits_all_other_settings(tmp_path):
    p1 = Policy()
    p1.model = "claude-opus-5"
    p1.skip_dc = True
    p1.exclude_hosts = ["sql*", "backup01"]
    p1.scan_documents = True
    p1.dump_depth = 8

    mf = RunManifest.create(
        str(tmp_path),
        hosts=["fs01.corp.local"],
        components=fingerprint_components("dc01.corp.local", "adws", "(operatingSystem=*Server*)", 10, p1),
        computers=[{"cn": "FS01", "dns_name": "fs01.corp.local"}],
    )

    # Switching model alone does NOT cause a fingerprint diff
    p_model_only = Policy()
    p_model_only.model = "qwen3:14b"
    p_model_only.skip_dc = True
    p_model_only.exclude_hosts = ["sql*", "backup01"]
    p_model_only.scan_documents = True
    p_model_only.dump_depth = 8
    assert fingerprint_diff(
        mf.data["fingerprint_components"],
        "dc01.corp.local", "adws", "(operatingSystem=*Server*)", 10, p_model_only,
    ) == []

    # apply_manifest_components restores EVERY setting EXCEPT model
    p2 = Policy()
    p2.model = "glm-5.3"
    p2.skip_dc = False
    p2.exclude_hosts = []
    p2.dump_depth = 2
    orig = apply_manifest_components(mf, p2)
    assert orig == {
        "dc": "dc01.corp.local",
        "domain_source": "adws",
        "computers_filter": "(operatingSystem=*Server*)",
        "max_hosts": 10,
    }
    assert p2.skip_dc is True
    assert p2.exclude_hosts == ["sql*", "backup01"]
    assert p2.dump_depth == 8
    assert p2.model == "glm-5.3"   # model NOT overwritten!


# =========================================================================== #
# 2. Graceful Stop on domain sweep + partial index report + resume
# =========================================================================== #
def test_domain_sweep_graceful_stop_and_resume(tmp_path, monkeypatch):
    import credshrike.agent.orchestrator as orch
    import credshrike.agent.session as session_mod
    import credshrike.smb_session as smb_mod
    from test_agent import FakeSMB

    touched: list[str] = []
    stop_ev = threading.Event()

    def fake_smb(self, host):
        touched.append(host)
        return FakeSMB()

    monkeypatch.setattr(session_mod.AgentSession, "smb", fake_smb)
    monkeypatch.setattr(smb_mod, "create_smb_session",
                        lambda *a, **k: (_ for _ in ()).throw(ConnectionError("no real smb")))
    monkeypatch.setattr(orch, "_port_open", lambda host, port=445, timeout=3: True)

    # Trigger stop as soon as host 1 completes an LLM call
    class StopAfterFirstHost:
        def create(self, **kw):
            stop_ev.set()
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text="ok")])

    computers = [
        ComputerRecord(cn="FS01", dns_name="fs01.corp.local"),
        ComputerRecord(cn="FS02", dns_name="fs02.corp.local"),
    ]
    p1 = Policy()
    p1.analysis_mode = "batch"
    p1.analysis_triage = False
    p1.model = "claude-opus-5"

    res1 = run_domain_sweep(
        credential=_cred(), policy=p1, audit_dir=str(tmp_path),
        dc="dc01.corp.local", domain_source="adws",
        source_override=lambda: computers,
        client_factory=lambda: SimpleNamespace(messages=StopAfterFirstHost()),
        echo=lambda _: None, stop_event=stop_ev,
    )
    assert res1["stopped"] is True
    assert "fs01.corp.local" in touched
    assert "fs02.corp.local" not in touched
    assert (tmp_path / res1["run_dir"].split("\\")[-1].split("/")[-1] / "index.html").is_file() or \
           res1["index_html"]

    mf = RunManifest.load(res1["run_dir"])
    assert mf.data["status"] == "paused"
    scanned = scan_run_dirs(str(tmp_path))
    assert scanned[0]["resumable"] is True

    # Resume with inherit_manifest=True AND a new model — completes FS02 cleanly
    seen_models: list[str] = []

    class OkModelSpy:
        def create(self, **kw):
            seen_models.append(kw.get("model", ""))
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text="ok")])

    p2 = Policy()
    p2.model = "qwen3:14b"
    res2 = run_domain_sweep(
        credential=_cred(), policy=p2, audit_dir=str(tmp_path),
        resume_dir=res1["run_dir"], inherit_manifest=True,
        client_factory=lambda: SimpleNamespace(messages=OkModelSpy()),
        echo=lambda _: None,
    )
    assert res2["stopped"] is False
    assert "fs02.corp.local" in touched
    assert RunManifest.load(res1["run_dir"]).data["status"] == "complete"
    assert any(m == "qwen3:14b" for m in seen_models)


# =========================================================================== #
# 3. Zero-wait mid-share resume: preserves findings + folder BFS frontier
# =========================================================================== #
class TreeFakeSMB:
    """Multi-directory SMB share that tracks every list_dir call."""

    def __init__(self):
        self.dirs_listed: list[str] = []
        self.tree = {
            "": [
                {"name": "dirA", "is_dir": True, "size": 0},
                {"name": "dirB", "is_dir": True, "size": 0},
                {"name": "root.txt", "is_dir": False, "size": 32},
            ],
            "dirA": [{"name": "a_cred.txt", "is_dir": False, "size": 32}],
            "dirB": [{"name": "b_cred.txt", "is_dir": False, "size": 32}],
        }
        self.files = {
            "root.txt": "DB_PASSWORD=RootPass1!",
            "dirA/a_cred.txt": "DB_PASSWORD=AlphaPass2!",
            "dirB/b_cred.txt": "DB_PASSWORD=BetaPass3!",
        }

    def list_dir(self, share, path="", max_entries=1000):
        self.dirs_listed.append(path)
        return {"share": share, "path": path, "entries": self.tree.get(path, []),
                "truncated": False, "total_seen": len(self.tree.get(path, []))}

    def read_file(self, share, path, offset=0, max_bytes=65536):
        data = self.files[path].encode("utf-8")[:max_bytes]
        return {"content_b64": base64.b64encode(data).decode(), "size": len(data)}


def test_stream_pause_saves_findings_and_folder_frontier_for_zero_wait_resume(tmp_path, monkeypatch):
    from queue import Queue
    from credshrike.agent.audit import AuditLog
    from credshrike.agent.session import AgentSession
    import credshrike.smb_session as smb_mod

    monkeypatch.setattr(smb_mod, "create_smb_session",
                        lambda *a, **k: (_ for _ in ()).throw(ConnectionError("no real smb")))

    smb = TreeFakeSMB()
    policy = Policy()
    policy.analysis_mode = "stream"
    policy.analysis_triage = True
    policy.analysis_group_files = 1
    policy.analysis_group_wait_ms = 50
    policy.mask_pii = False
    policy.mask_secrets = False
    policy.use_playbook = False

    session = AgentSession(_cred(), policy, AuditLog.new_run(str(tmp_path)), hosts=["fs01"])
    session.smb = lambda host: smb
    pool = Queue()
    pool.put(smb)
    session.get_read_pool = lambda host: pool

    stop_ev = threading.Event()
    saved_snaps: list[dict] = []

    class PauseAfterFirstBatch:
        def create(self, **kw):
            text = str(kw["messages"][-1]["content"])
            if "ready" in text.lower():
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="ready")])
            # Stop right after batch 1 completes so remaining files stay in checkpoint!
            stop_ev.set()
            if "root.txt" in text:
                out = (
                    "FILE: root.txt | VERDICT: FOUND | credential | root db password\n"
                    '```json\n[{"path":"root.txt","category":"credential","username":"root_u","secret":"RootPass1!","severity":"high","note":"from batch 1"}]\n```'
                )
            elif "a_cred.txt" in text:
                out = (
                    "FILE: dirA/a_cred.txt | VERDICT: FOUND | credential | a cred\n"
                    '```json\n[{"path":"dirA/a_cred.txt","category":"credential","username":"a_u","secret":"AlphaPass2!","severity":"high","note":"from dirA"}]\n```'
                )
            else:
                out = (
                    "FILE: dirB/b_cred.txt | VERDICT: FOUND | credential | b cred\n"
                    '```json\n[{"path":"dirB/b_cred.txt","category":"credential","username":"b_u","secret":"BetaPass3!","severity":"high","note":"from dirB"}]\n```'
                )
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text=out)])

    res1 = analyze_share_streaming(
        credential=_cred(), policy=policy, audit=session.audit, session=session,
        host="fs01", share_name="IT",
        client_factory=lambda: SimpleNamespace(messages=PauseAfterFirstBatch()),
        echo=lambda _: None, stop_event=stop_ev,
        state_sink=lambda snap: saved_snaps.append(snap),
    )
    assert res1.get("paused") is True
    assert saved_snaps, "paused checkpoint should be written"
    paused_snap = saved_snaps[-1]
    assert paused_snap["status"] == "paused"
    assert paused_snap["ledger"]["findings"], "mid-share finding must be preserved in checkpoint"
    assert "" in paused_snap["walk"]["seen_dirs"]

    # Now resume from paused_snap: previously walked dirs must NOT be listed again,
    # and ALL 3 findings (from before + after pause) must be present at the end!
    smb.dirs_listed.clear()

    class FinishAll:
        def create(self, **kw):
            text = str(kw["messages"][-1]["content"])
            lines = []
            items = []
            for p, u, s in (
                ("root.txt", "root_u", "RootPass1!"),
                ("dirA/a_cred.txt", "a_u", "AlphaPass2!"),
                ("dirB/b_cred.txt", "b_u", "BetaPass3!"),
            ):
                if p in text:
                    lines.append(f"FILE: {p} | VERDICT: FOUND | credential | cred")
                    items.append({"path": p, "category": "credential", "username": u,
                                  "secret": s, "severity": "high", "note": "found"})
            if not lines:
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="summary ok")])
            out = "\n".join(lines) + "\n```json\n" + json.dumps(items) + "\n```"
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text=out)])

    res2 = analyze_share_streaming(
        credential=_cred(), policy=policy, audit=session.audit, session=session,
        host="fs01", share_name="IT",
        client_factory=lambda: SimpleNamespace(messages=FinishAll()),
        echo=lambda _: None, resume=paused_snap,
    )
    assert not res2.get("paused")
    # Root directory was already walked before pause -> never listed again on resume!
    assert "" not in smb.dirs_listed
    secrets = {f.get("secret") for f in res2["findings"]}
    assert {"RootPass1!", "AlphaPass2!", "BetaPass3!"}.issubset(secrets)


# =========================================================================== #
# 4. Web API: Stop a domain sweep + One-Click Resume with new model
# =========================================================================== #
def test_webapp_stop_domain_sweep_and_one_click_resume_with_new_model(tmp_path, monkeypatch):
    import credshrike.webapp as webapp
    import credshrike.agent.orchestrator as orch
    import credshrike.agent.session as session_mod
    import credshrike.smb_session as smb_mod
    from test_agent import FakeSMB

    monkeypatch.setattr(session_mod.AgentSession, "smb", lambda self, host: FakeSMB())
    monkeypatch.setattr(smb_mod, "create_smb_session",
                        lambda *a, **k: (_ for _ in ()).throw(ConnectionError("no real smb")))
    monkeypatch.setattr(orch, "_port_open", lambda host, port=445, timeout=3: True)
    monkeypatch.setattr(orch, "_resolve_computers", lambda *a, **k: [
        ComputerRecord(cn="FS01", dns_name="fs01.corp.local"),
        ComputerRecord(cn="FS02", dns_name="fs02.corp.local"),
    ])

    first_call = threading.Event()
    models_seen: list[str] = []

    class SlowDomainLLM:
        def create(self, **kw):
            models_seen.append(kw.get("model", ""))
            first_call.set()
            time.sleep(0.25)
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text="ok")])

    monkeypatch.setattr(webapp, "_client_factory", lambda: SimpleNamespace(messages=SlowDomainLLM()))
    webapp.app.config["TESTING"] = True

    with webapp.app.test_client() as client:
        r1 = client.post("/api/runs", json={
            "preset": "domain", "dc": "dc01.corp.local", "domain_source": "adws",
            "auth_type": "password", "username": "svc", "domain": "corp.local",
            "password": "pw", "model": "claude-opus-5", "analysis_mode": "batch",
            "analysis_triage": False, "audit_dir": str(tmp_path),
        }).get_json()
        run_id = r1["id"]

        assert first_call.wait(timeout=5)
        stop_res = client.post(f"/api/runs/{run_id}/stop")
        assert stop_res.status_code == 200

        # Wait for paused/stopped state
        deadline = time.time() + 10
        state = {}
        while time.time() < deadline:
            state = client.get(f"/api/runs/{run_id}").get_json()
            if state["status"] in ("stopped", "done", "error"):
                break
            time.sleep(0.1)
        assert state["status"] == "stopped", state
        assert state["resumable"] is True
        assert state["report_html"]

        # One-click resume from the monitor with a DIFFERENT model
        res2 = client.post(f"/api/runs/{run_id}/resume", json={"model": "glm-5.3"}).get_json()
        new_id = res2["id"]
        deadline = time.time() + 15
        state2 = {}
        while time.time() < deadline:
            state2 = client.get(f"/api/runs/{new_id}").get_json()
            if state2["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert state2["status"] == "done", state2
        assert state2["context"]["model"] == "glm-5.3"
        assert state2["context"]["domain_source"] == "adws"
        assert "glm-5.3" in models_seen
        # Verify Web UI armed and created the shared inventory cache under tmp_path/.cache/inventory.db
        assert (tmp_path / ".cache" / "inventory.db").is_file()
        from credshrike.smb_session import active_inventory_cache
        assert active_inventory_cache() is None

