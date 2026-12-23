"""Tests for modified-period filtering, high-risk folder priority scheduling,
and the domain-wide ScanInventory + zero-LLM inventory-only mode."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone

import pytest

from credshrike.config import Policy
from credshrike.credentials import Credential
from credshrike.domain.base import ComputerRecord
from credshrike.scan_inventory import (
    ScanInventory,
    file_matches_modified_period,
    folder_priority_label,
    folder_priority_score,
    parse_date_bound,
)


def test_modified_period_after_before_and_relative():
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc).timestamp()

    # modified_after only (recent files)
    ok, _ = file_matches_modified_period("2026-05-20T10:00:00Z", after="30d", now=now)
    assert ok is True
    ok, reason = file_matches_modified_period("2026-01-10T10:00:00Z", after="30d", now=now)
    assert ok is False and "before 30d" in reason

    # modified_before only (opposite: legacy files older than cutoff)
    ok, _ = file_matches_modified_period("2022-08-15T00:00:00Z", before="2024-01-01", now=now)
    assert ok is True
    ok, reason = file_matches_modified_period("2025-05-01T00:00:00Z", before="2024-01-01", now=now)
    assert ok is False and "after 2024-01-01" in reason

    # Exact modified period [after, before]
    ok, _ = file_matches_modified_period(
        "2025-06-15T08:00:00Z", after="2025-01-01", before="2025-12-31", now=now
    )
    assert ok is True
    ok, _ = file_matches_modified_period(
        "2024-12-31T23:59:59Z", after="2025-01-01", before="2025-12-31", now=now
    )
    assert ok is False
    ok, _ = file_matches_modified_period(
        "2026-01-01T00:00:00Z", after="2025-01-01", before="2025-12-31", now=now
    )
    assert ok is False

    # Missing timestamp stays included (fail-safe)
    ok, _ = file_matches_modified_period("", after="2025-01-01", before="2025-12-31", now=now)
    assert ok is True

    # Invalid format raises ValueError
    with pytest.raises(ValueError):
        parse_date_bound("not-a-date")


def test_folder_priority_scoring():
    assert folder_priority_score("Passwords") == 0
    assert folder_priority_score("Archive/IT_Passwords") == 0   # P0 overrides Archive
    assert folder_priority_score("Finance/Payroll_2025") == 0
    assert folder_priority_score("IT/DeployScripts") == 1
    assert folder_priority_score("HR/Onboarding") == 1
    assert folder_priority_score("General/Docs") == 2
    assert folder_priority_score("Archive/OldLogs") == 3
    assert folder_priority_score("Temp/Cache") == 3
    assert folder_priority_label(0) == "P0-Critical"
    assert folder_priority_label(3) == "P3-Low"


class _TreeSMB:
    """Fake SMB share with mixed-priority folders and varied file timestamps."""

    def __init__(self):
        self.walk_order: list[str] = []
        self.tree = {
            "": [
                {"name": "Archive", "is_dir": True, "size": 0},
                {"name": "General", "is_dir": True, "size": 0},
                {"name": "IT_Scripts", "is_dir": True, "size": 0},
                {"name": "Passwords", "is_dir": True, "size": 0},
            ],
            "Passwords": [
                {"name": "prod_creds.txt", "is_dir": False, "size": 120,
                 "written": "2025-05-10T10:00:00Z"},
                {"name": "old_2020.txt", "is_dir": False, "size": 90,
                 "written": "2020-03-01T10:00:00Z"},
                {"name": "vault.kdbx", "is_dir": False, "size": 4096,
                 "written": "2025-07-01T10:00:00Z"},
            ],
            "IT_Scripts": [
                {"name": "deploy.ps1", "is_dir": False, "size": 300,
                 "written": "2025-09-01T10:00:00Z"},
            ],
            "General": [
                {"name": "readme.txt", "is_dir": False, "size": 80,
                 "written": "2025-02-01T10:00:00Z"},
            ],
            "Archive": [
                {"name": "notes.txt", "is_dir": False, "size": 50,
                 "written": "2025-04-01T10:00:00Z"},
            ],
        }

    def list_shares(self):
        return [{"name": "Corp", "special": False}]

    def list_dir(self, share, path="", max_entries=500):
        self.walk_order.append(path)
        return {"entries": list(self.tree.get(path, []))}

    def read_file(self, share, path, offset=0, max_bytes=65536):
        import base64
        if "prod_creds" in path:
            raw = b"admin_user = svc_prod\npassword = SuperSecret2025!\n"
        else:
            raw = b"# harmless script or note\n"
        return {"share": share, "path": path, "offset": offset,
                "size": len(raw), "truncated": False,
                "content_b64": base64.b64encode(raw).decode("ascii")}

    def close(self):
        pass


def test_walk_priority_ordering_and_modified_period():
    from credshrike.agent.orchestrator import _walk_share_files

    smb = _TreeSMB()
    skipped_events = []
    files, dirs, skipped = _walk_share_files(
        smb, "Corp", depth=4, max_files=50, echo=lambda _l: None,
        skip_exts=set(),
        modified_after="2025-01-01",
        modified_before="2025-12-31",
        prioritize_folders=True,
        on_skipped=skipped_events.append,
    )
    # Level-1 folders must be walked in strict priority order:
    # "" -> Passwords (P0) -> IT_Scripts (P1) -> General (P2) -> Archive (P3)
    assert smb.walk_order == ["", "Passwords", "IT_Scripts", "General", "Archive"]
    paths = [f["path"] for f in files]
    assert "Passwords/prod_creds.txt" in paths
    assert "IT_Scripts/deploy.ps1" in paths
    assert "Passwords/old_2020.txt" not in paths
    assert any(s["path"] == "Passwords/old_2020.txt" and s["kind"] == "skipped_period"
               for s in skipped_events)
    assert files[0]["priority"] == 0


def test_scan_inventory_sqlite_and_csv(tmp_path):
    db_path = str(tmp_path / "scan_inventory.db")
    inv = ScanInventory(db_path)
    try:
        inv.record_file("fs01", "Corp", "Passwords/prod.txt", size=100,
                        written="2025-05-01T00:00:00Z", folder_priority=0,
                        triage_kind="relay", status="pending")
        inv.record_file("fs01", "Corp", "Archive/old.txt", size=50,
                        written="2020-01-01T00:00:00Z", folder_priority=3,
                        triage_kind="period", status="skipped_period",
                        note="modified before 2025-01-01")
        inv.update_status("fs01", "Corp", "Passwords/prod.txt", "found", "credential hit")
        # Terminal status must not be downgraded back to pending
        inv.record_file("fs01", "Corp", "Passwords/prod.txt", status="pending")

        s = inv.summary()
        assert s["total_files"] == 2
        assert s["to_scan"] == 1
        assert s["by_status"]["found"] == 1
        assert s["by_status"]["skipped_period"] == 1
        assert s["by_priority"]["P0-Critical"] == 1

        rows = inv.query(priority=0)
        assert len(rows) == 1 and rows[0]["status"] == "found"

        csv_out = inv.export_csv()
        assert "host,share,path,ext,size,written,priority,triage_kind,status,note" in csv_out
        assert "Passwords/prod.txt" in csv_out
    finally:
        inv.close()


def test_inventory_only_sweep_and_webapp_api(tmp_path, monkeypatch):
    """Zero-LLM inventory-only preset works end-to-end via Flask API, builds
    scan_inventory.db with period filtering + folder priority, and serves JSON + CSV."""
    import credshrike.webapp as webapp
    import credshrike.agent.session as session_mod
    import credshrike.smb_session as smb_mod

    fake_smb = _TreeSMB()
    monkeypatch.setattr(session_mod.AgentSession, "smb", lambda self, host: fake_smb)
    monkeypatch.setattr(smb_mod, "create_smb_session", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("mock")))
    monkeypatch.setattr(webapp, "DEFAULT_AUDIT_DIR", str(tmp_path))

    # LLM client MUST NOT be invoked during inventory-only runs
    def _boom_client():
        raise AssertionError("LLM client should never be called in inventory-only mode!")
    monkeypatch.setattr(webapp, "_client_factory", _boom_client)

    # Bypass TCP-445 precheck in run_domain_sweep via monkeypatching _port_open
    import credshrike.agent.orchestrator as orch
    monkeypatch.setattr(orch, "_port_open", lambda host, port=445, timeout=3.0: True)

    webapp.app.config["TESTING"] = True
    with webapp.app.test_client() as client:
        html = client.get("/").get_data(as_text=True)
        for cid in ("modifiedAfter", "modifiedBefore", "prioritizeFolders",
                    "inventoryDockTab", "invCsvBtn"):
            assert f'id="{cid}"' in html, cid

        r = client.post("/api/runs", json={
            "preset": "inventory",
            "host": "filesrv01.corp.local",
            "auth_type": "password",
            "username": "jdoe",
            "domain": "corp.local",
            "password": "pw",
            "modified_after": "2025-01-01",
            "modified_before": "2025-12-31",
            "prioritize_folders": True,
            "audit_dir": str(tmp_path),
        }).get_json()
        run_id = r["id"]

        deadline = time.time() + 10
        state = {}
        while time.time() < deadline:
            state = client.get(f"/api/runs/{run_id}").get_json()
            if state["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert state["status"] == "done", state.get("error")
        assert state["has_inventory"] is True
        assert "0 LLM calls" in state["report"]

        inv_resp = client.get(f"/api/runs/{run_id}/inventory").get_json()
        s = inv_resp["summary"]
        assert s["to_scan"] >= 2
        assert s["by_status"].get("skipped_period", 0) == 1
        assert s["by_priority"].get("P0-Critical", 0) >= 1
        # Returned rows are ordered P0 first
        assert inv_resp["files"][0]["folder_priority"] == 0

        csv_resp = client.get(f"/api/runs/{run_id}/inventory.csv")
        assert csv_resp.status_code == 200
        csv_body = csv_resp.get_data(as_text=True)
        assert "Passwords/prod_creds.txt" in csv_body
        assert "Passwords/old_2020.txt" in csv_body

        # Disk history exposes inventory_csv_url too
        hist = client.get(f"/api/runs/history?audit_dir={tmp_path}").get_json()["runs"]
        assert hist and hist[0]["has_inventory"] is True
        hist_csv = client.get(hist[0]["inventory_csv_url"])
        assert hist_csv.status_code == 200
        assert "Passwords/prod_creds.txt" in hist_csv.get_data(as_text=True)


def test_walk_priority_expands_p0_subtree_before_archive():
    """Priority-first expansion must descend into nested P0 folders (e.g.
    Passwords/Prod at depth 2) BEFORE listing P3 folders (Archive at depth 1),
    so hitting max_files still preserves high-value nested files."""
    from credshrike.agent.orchestrator import _walk_share_files

    class _NestedSMB:
        def __init__(self):
            self.walk_order = []
            self.tree = {
                "": [
                    {"name": "Archive", "is_dir": True, "size": 0},
                    {"name": "Passwords", "is_dir": True, "size": 0},
                ],
                "Passwords": [
                    {"name": "Prod", "is_dir": True, "size": 0},
                    {"name": "root_cred.txt", "is_dir": False, "size": 40},
                ],
                "Passwords/Prod": [
                    {"name": "deep_secret.txt", "is_dir": False, "size": 80},
                ],
                "Archive": [
                    {"name": f"junk_{i}.txt", "is_dir": False, "size": 20}
                    for i in range(10)
                ],
            }

        def list_dir(self, share, path="", max_entries=500):
            self.walk_order.append(path)
            return {"entries": list(self.tree.get(path, []))}

    smb = _NestedSMB()
    files, _dirs, _skipped = _walk_share_files(
        smb, "Corp", depth=4, max_files=2, echo=lambda _l: None,
        skip_exts=set(), prioritize_folders=True,
    )
    assert smb.walk_order == ["", "Passwords", "Passwords/Prod"]
    paths = [f["path"] for f in files]
    assert paths == ["Passwords/root_cred.txt", "Passwords/Prod/deep_secret.txt"]


def test_scan_inventory_analytics_period_filtering_and_resolve(tmp_path):
    from credshrike.scan_inventory import resolve_inventory_db

    rdir = tmp_path / "domain_20260601T000000Z"
    rdir.mkdir()
    db_path = str(rdir / "scan_inventory.db")
    inv = ScanInventory(db_path)
    try:
        inv.record_file("fs01", "Corp", "Passwords/recent.txt", size=120,
                        written="2026-05-20T10:00:00Z", folder_priority=0, status="pending")
        inv.record_file("fs01", "Corp", "IT/deploy.ps1", size=300,
                        written="2025-06-01T10:00:00Z", folder_priority=1, status="pending")
        inv.record_file("fs01", "Corp", "Archive/legacy.txt", size=80,
                        written="2021-02-01T10:00:00Z", folder_priority=3, status="pending")
        inv.record_file("fs01", "Corp", "Passwords/vault.kdbx", size=2048,
                        written="2026-05-01T10:00:00Z", folder_priority=0,
                        triage_kind="artifact", status="artifact", note="kdbx")

        s = inv.summary()
        assert s["top_folders"]
        assert s["top_folders"][0]["folder"] == "Passwords"
        assert s["top_folders"][0]["folder_priority"] == 0

        # Dynamic period + max_priority slicing
        flt = inv.filtered_summary(max_priority=1, modified_after="2025-01-01", modified_before="2026-12-31")
        assert flt["matching_pending"] == 2
        assert flt["matching_artifacts"] == 1

        legacy_rows = inv.query(modified_before="2023-01-01")
        assert [r["path"] for r in legacy_rows] == ["Archive/legacy.txt"]

        csv_p0 = inv.export_csv(max_priority=0)
        assert "Passwords/recent.txt" in csv_p0
        assert "Archive/legacy.txt" not in csv_p0

        plan = inv.export_pending_by_host_share(max_priority=1)
        assert plan["hosts_order"] == ["fs01"]
        assert plan["total_files"] == 2
        assert plan["total_artifacts"] == 1
        assert [f["path"] for f in plan["by_host"]["fs01"]["shares"]["Corp"]["files"]] == [
            "Passwords/recent.txt", "IT/deploy.ps1",
        ]
    finally:
        inv.close()

    assert resolve_inventory_db("latest", audit_dir=str(tmp_path)) == db_path
    assert resolve_inventory_db(str(rdir)) == db_path
    assert resolve_inventory_db(db_path) == db_path


def test_from_inventory_zero_walk_ai_scan_and_status_sync(tmp_path, monkeypatch):
    """Inventory Only -> From-Inventory AI scan performs ZERO SMB dir walks,
    respects max_priority filter, extracts findings, and syncs terminal verdicts
    back into the source scan_inventory.db."""
    from types import SimpleNamespace
    from credshrike.agent.orchestrator import run_domain_sweep
    import credshrike.agent.session as session_mod
    import credshrike.smb_session as smb_mod

    fake_smb = _TreeSMB()
    monkeypatch.setattr(session_mod.AgentSession, "smb", lambda self, host: fake_smb)
    monkeypatch.setattr(smb_mod, "create_smb_session", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("mock")))

    cred = Credential.from_args("password", "jdoe", "corp.local", password="pw")
    policy = Policy()
    policy.analysis_mode = "stream"
    policy.analysis_triage = True
    policy.analysis_group_wait_ms = 50
    policy.mask_pii = False
    policy.mask_secrets = False
    policy.use_playbook = False
    policy.modified_after = "2025-01-01"

    # Phase 1: 0-LLM Inventory Only
    inv_res = run_domain_sweep(
        credential=cred, policy=policy, audit_dir=str(tmp_path),
        source_override=lambda: [ComputerRecord(cn="FS01", dns_name="fs01.corp.local")],
        reachable_check=lambda _h: True,
        client_factory=lambda: (_ for _ in ()).throw(AssertionError("LLM must not run in inventory mode")),
        echo=lambda _: None,
        inventory_only=True,
    )
    assert len(fake_smb.walk_order) == 5
    src_run_dir = inv_res["run_dir"]
    src_db = os.path.join(src_run_dir, "scan_inventory.db")

    # Phase 2: AI scan from that inventory, restricted to P0+P1 only
    fake_smb.walk_order.clear()
    seen_prompts = []

    class _SpyLLM:
        def create(self, **kw):
            txt = str(kw["messages"][-1]["content"])
            seen_prompts.append(txt)
            if "ready" in txt.lower():
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="ready")])
            if "PART 2: DETAILED FINDINGS" in txt:
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="PART 2: ok\nPART 3: ok")])
            out = (
                "FILE: Passwords/prod_creds.txt | VERDICT: FOUND | credential | prod cred\n"
                "FILE: IT_Scripts/deploy.ps1 | VERDICT: CLEAN\n"
                '```json\n[{"path":"Passwords/prod_creds.txt","category":"credential",'
                '"username":"svc_prod","secret":"SuperSecret2025!","severity":"high","note":"prod"}]\n```'
            )
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text=out)])

    ai_res = run_domain_sweep(
        credential=cred, policy=policy, audit_dir=str(tmp_path),
        reachable_check=lambda _h: True,
        client_factory=lambda: SimpleNamespace(messages=_SpyLLM()),
        echo=lambda _: None,
        from_inventory=src_run_dir,
        inventory_filters={"max_priority": 1},
    )

    # Zero SMB directory walks happened in Phase 2!
    assert fake_smb.walk_order == []
    assert ai_res["from_inventory"] == src_db
    assert len(ai_res["merged"]["credentials"]) == 1
    assert ai_res["merged"]["credentials"][0]["username"] == "svc_prod"
    # P3 Archive/notes.txt was never sent to the LLM
    assert not any("Archive/notes.txt" in p for p in seen_prompts)

    # Source inventory DB was updated in-place for scanned files, leaving P2/P3 pending
    src_inv = ScanInventory(src_db)
    try:
        rows = {r["path"]: r["status"] for r in src_inv.query(limit=50)}
        assert rows["Passwords/prod_creds.txt"] == "found"
        assert rows["IT_Scripts/deploy.ps1"] == "clean"
        assert rows["General/readme.txt"] == "pending"
        assert rows["Archive/notes.txt"] == "pending"
    finally:
        src_inv.close()


def test_webapp_scan_from_inventory_and_history_inventory_api(tmp_path, monkeypatch):
    """Web UI one-click POST /api/runs/<id>/scan-inventory launches a zero-walk
    AI scan reusing in-memory credentials, applies period/priority filters, and
    exposes all upgraded UI controls & history inventory API."""
    from types import SimpleNamespace
    import credshrike.webapp as webapp
    import credshrike.agent.orchestrator as orch
    import credshrike.agent.session as session_mod
    import credshrike.smb_session as smb_mod

    fake_smb = _TreeSMB()
    monkeypatch.setattr(session_mod.AgentSession, "smb", lambda self, host: fake_smb)
    monkeypatch.setattr(smb_mod, "create_smb_session", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("mock")))
    monkeypatch.setattr(webapp, "DEFAULT_AUDIT_DIR", str(tmp_path))
    monkeypatch.setattr(orch, "_port_open", lambda host, port=445, timeout=3.0: True)

    class _FastLLM:
        def create(self, **kw):
            txt = str(kw["messages"][-1]["content"])
            if "ready" in txt.lower():
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="ready")])
            if "PART 2: DETAILED FINDINGS" in txt:
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="PART 2: ok\nPART 3: ok")])
            return SimpleNamespace(
                stop_reason="end_turn",
                content=[SimpleNamespace(
                    type="text",
                    text=(
                        "FILE: Passwords/prod_creds.txt | VERDICT: FOUND | credential | hit\n"
                        '```json\n[{"path":"Passwords/prod_creds.txt","category":"credential",'
                        '"username":"svc_prod","secret":"SuperSecret2025!","severity":"high","note":"p0"}]\n```'
                    ),
                )],
            )

    monkeypatch.setattr(webapp, "_client_factory", lambda: SimpleNamespace(messages=_FastLLM()))

    webapp.app.config["TESTING"] = True
    with webapp.app.test_client() as client:
        html = client.get("/").get_data(as_text=True)
        for cid in (
            "modifiedAfterPicker", "modifiedBeforePicker", "fromInvBanner",
            "invMaxPrioFilter", "invExtFilter", "invModAfter", "invModBefore",
            "invExtPills", "invTopFolders", "scanFromInvBtn",
        ):
            assert f'id="{cid}"' in html, cid

        # 1. Run Inventory Only (budget defaults OFF)
        r1 = client.post("/api/runs", json={
            "preset": "inventory",
            "host": "filesrv01.corp.local",
            "auth_type": "password",
            "username": "jdoe",
            "domain": "corp.local",
            "password": "pw",
            "audit_dir": str(tmp_path),
        }).get_json()
        deadline = time.time() + 10
        st1 = {}
        while time.time() < deadline:
            st1 = client.get(f"/api/runs/{r1['id']}").get_json()
            if st1["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert st1["status"] == "done", st1.get("error")
        assert st1["budget_off"] is True

        # 2. Slice inventory dynamically by max_priority=0 + modified_after=2025-01-01
        inv_q = client.get(
            f"/api/runs/{r1['id']}/inventory?max_priority=0&modified_after=2025-01-01"
        ).get_json()
        assert inv_q["filtered"]["matching_pending"] == 1
        assert inv_q["summary"]["top_folders"][0]["folder"] == "Passwords"

        # History inventory JSON API works too
        hist = client.get(f"/api/runs/history?audit_dir={tmp_path}").get_json()["runs"]
        assert hist and hist[0]["inventory_pending"] >= 4
        hist_inv = client.get(hist[0]["inventory_url"] + "?max_priority=0").get_json()
        assert hist_inv["filtered"]["matching_pending"] >= 1

        # 3. One-click AI Scan from Inventory (0 SMB dir walks!)
        fake_smb.walk_order.clear()
        r2 = client.post(f"/api/runs/{r1['id']}/scan-inventory", json={
            "filters": {"max_priority": 0, "modified_after": "2025-01-01"},
            "analysis_mode": "stream",
            "analysis_triage": True,
            "mask_pii": False,
            "mask_secrets": False,
            "use_playbook": False,
        }).get_json()
        assert "id" in r2
        deadline = time.time() + 10
        st2 = {}
        while time.time() < deadline:
            st2 = client.get(f"/api/runs/{r2['id']}").get_json()
            if st2["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert st2["status"] == "done", st2.get("error")
        assert fake_smb.walk_order == []
        assert "1 unique credential" in st2["report"]


def test_cli_from_inventory_and_period_flags():
    from credshrike.cli import build_parser
    from credshrike.agent.cli_agent import _load_policy

    parser = build_parser()
    args = parser.parse_args([
        "agent", "--preset", "inventory",
        "--modified-after", "90d", "--modified-before", "2026-12-31",
        "--no-prioritize-folders",
        "--from-inventory", "latest", "--max-priority", "1", "--inventory-ext", ".ps1",
        "--user", "u", "--domain", "d", "--password", "p",
    ])
    pol = _load_policy(args)
    assert pol.modified_after == "90d"
    assert pol.modified_before == "2026-12-31"
    assert pol.prioritize_folders is False
    assert args.from_inventory == "latest"
    assert args.max_priority == 1
    assert args.inventory_ext == ".ps1"

    bad_args = parser.parse_args([
        "agent", "--modified-after", "bad-date",
        "--user", "u", "--domain", "d", "--password", "p",
    ])
    with pytest.raises(ValueError):
        _load_policy(bad_args)
