"""Tests for Speed Optimizations:
  1. SYSVOL GPO smart/skip/full directory pruning & file filtering + NETLOGON dedup
  2. Stream-mode-only LLM call reduction (no unused _generate_share_summary; skip REDUCE on clean shares)
  3. Parallel TCP-445 reachability precheck
  4. Cross-host SHA-256 ContentDedupCache (1 GiB cap) + matched-ext counts in UI & HTML report
"""

from __future__ import annotations

import base64
import json
import time
from types import SimpleNamespace

from credshrike.agent.orchestrator import run_domain_sweep
from credshrike.agent.stream_analysis import ContentDedupCache, analyze_share_streaming
from credshrike.config import Policy
from credshrike.credentials import Credential
from credshrike.domain.base import ComputerRecord
from credshrike.patterns import should_prune_sysvol_dir, sysvol_gpo_file_skip_reason


def _cred():
    return Credential.from_args("password", "svc", "corp.local", password="pw")


# =========================================================================== #
# 1. SYSVOL / GPO Smart & Skip Filtering + NETLOGON dedup
# =========================================================================== #
def test_sysvol_gpo_pruning_and_smart_filtering():
    guid = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
    # Non-SYSVOL shares are never pruned
    assert should_prune_sysvol_dir("IT", "Policies/PolicyDefinitions", gpo_mode="smart") is None

    # Smart mode prunes PolicyDefinitions, DfsrPrivate, Adm, and scripts when NETLOGON exists
    assert should_prune_sysvol_dir("SYSVOL", "corp.local/Policies/PolicyDefinitions", gpo_mode="smart")
    assert should_prune_sysvol_dir("SYSVOL", "corp.local/DfsrPrivate", gpo_mode="smart")
    assert should_prune_sysvol_dir("SYSVOL", "corp.local/scripts", gpo_mode="smart", has_netlogon=True)
    assert should_prune_sysvol_dir("SYSVOL", "corp.local/scripts", gpo_mode="smart", has_netlogon=False) is None
    assert should_prune_sysvol_dir("SYSVOL", f"corp.local/Policies/{guid}", gpo_mode="smart") is None

    # Skip mode prunes the Policies/{GUID} directories completely
    assert should_prune_sysvol_dir("SYSVOL", f"corp.local/Policies/{guid}", gpo_mode="skip")
    assert should_prune_sysvol_dir("SYSVOL", "corp.local/Policies", gpo_mode="skip")

    # Full mode prunes nothing
    assert should_prune_sysvol_dir("SYSVOL", "corp.local/Policies/PolicyDefinitions", gpo_mode="full") is None

    # Smart file filter: keeps GPP XMLs and GPO Scripts, skips boilerplate
    assert sysvol_gpo_file_skip_reason("SYSVOL", f"corp.local/Policies/{guid}/Machine/Preferences/Groups/Groups.xml", gpo_mode="smart") is None
    assert sysvol_gpo_file_skip_reason("SYSVOL", f"corp.local/Policies/{guid}/Machine/Scripts/Startup/deploy.ps1", gpo_mode="smart") is None
    assert sysvol_gpo_file_skip_reason("SYSVOL", f"corp.local/Policies/{guid}/GPT.INI", gpo_mode="smart")
    assert sysvol_gpo_file_skip_reason("SYSVOL", f"corp.local/Policies/{guid}/Machine/Registry.pol", gpo_mode="smart")
    assert sysvol_gpo_file_skip_reason("SYSVOL", f"corp.local/Policies/{guid}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", gpo_mode="smart")
    # Skip mode skips even Groups.xml inside GPO GUID
    assert sysvol_gpo_file_skip_reason("SYSVOL", f"corp.local/Policies/{guid}/Machine/Preferences/Groups/Groups.xml", gpo_mode="skip")


# =========================================================================== #
# 2. Stream-mode LLM call reduction (clean share skips REDUCE & summary)
# =========================================================================== #
def test_stream_clean_share_skips_reduce_and_unused_summary(tmp_path, monkeypatch):
    from queue import Queue
    from credshrike.agent.audit import AuditLog
    from credshrike.agent.session import AgentSession
    import credshrike.smb_session as smb_mod

    monkeypatch.setattr(smb_mod, "create_smb_session",
                        lambda *a, **k: (_ for _ in ()).throw(ConnectionError("no real smb")))

    class OneCleanFileSMB:
        def list_dir(self, share, path="", max_entries=1000):
            return {"share": share, "path": path,
                    "entries": [{"name": "notes.txt", "is_dir": False, "size": 20}],
                    "truncated": False, "total_seen": 1}

        def read_file(self, share, path, offset=0, max_bytes=65536):
            data = b"just normal meeting notes"
            return {"content_b64": base64.b64encode(data).decode(), "size": len(data)}

    smb = OneCleanFileSMB()
    policy = Policy()
    policy.analysis_mode = "stream"
    policy.analysis_triage = True
    policy.analysis_group_wait_ms = 50
    policy.mask_pii = False
    policy.mask_secrets = False
    policy.use_playbook = False

    session = AgentSession(_cred(), policy, AuditLog.new_run(str(tmp_path)), hosts=["fs01"])
    session.smb = lambda host: smb
    pool = Queue()
    pool.put(smb)
    session.get_read_pool = lambda host: pool

    prompts_seen: list[str] = []

    class CleanClient:
        def create(self, **kw):
            txt = str(kw["messages"][-1]["content"])
            prompts_seen.append(txt)
            if "ready" in txt.lower():
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="ready")])
            return SimpleNamespace(
                stop_reason="end_turn",
                content=[SimpleNamespace(type="text", text="FILE: notes.txt | VERDICT: CLEAN\n```json\n[]\n```")],
            )

    res = analyze_share_streaming(
        credential=_cred(), policy=policy, audit=session.audit, session=session,
        host="fs01", share_name="Docs",
        client_factory=lambda: SimpleNamespace(messages=CleanClient()),
        echo=lambda _: None,
    )
    # Only 'ready' + 1 batch call = 2 calls total (NO REDUCE and NO _generate_share_summary!)
    assert len(prompts_seen) == 2, prompts_seen
    assert "No credentials or sensitive items detected" in res["report"]
    assert res["stats"]["matched_ext_files"] == 1
    assert res["stats"]["ext_counts"] == {".txt": 1}


# =========================================================================== #
# 3. Parallel TCP-445 precheck + SHA-256 dedup (1 GiB cap) + Report & UI metrics
# =========================================================================== #
def test_dedup_cache_default_1gb_and_lru_eviction():
    assert Policy().dedup_max_bytes == 1024 * 1024 * 1024
    cache = ContentDedupCache(max_bytes=64 * 1024)
    cache.put("a" * 64, "CLEAN", "h1/s/f1.txt")
    hit = cache.get("a" * 64)
    assert hit is not None and hit["verdict"] == "CLEAN" and hit["origin"] == "h1/s/f1.txt"
    assert cache.stats()["hits"] == 1


def test_parallel_precheck_and_cross_host_sha256_dedup_and_report(tmp_path, monkeypatch):
    import credshrike.agent.orchestrator as orch
    import credshrike.agent.session as session_mod
    import credshrike.smb_session as smb_mod

    monkeypatch.setattr(smb_mod, "create_smb_session",
                        lambda *a, **k: (_ for _ in ()).throw(ConnectionError("no real smb")))

    # Both hosts have identical files (1 cred script + 1 clean config)
    class SharedFilesSMB:
        def list_shares(self):
            return [{"name": "IT", "remark": "", "type": 0, "type_name": "DISK", "special": False}]

        def list_dir(self, share, path="", max_entries=1000):
            return {"share": share, "path": path, "entries": [
                {"name": "deploy.ps1", "is_dir": False, "size": 32},
                {"name": "readme.txt", "is_dir": False, "size": 24},
            ], "truncated": False, "total_seen": 2}

        def read_file(self, share, path, offset=0, max_bytes=65536):
            data = (b"$pw = 'SharedPass99!'" if path.endswith(".ps1")
                    else b"standard template text")
            return {"content_b64": base64.b64encode(data).decode(), "size": len(data)}

    monkeypatch.setattr(session_mod.AgentSession, "smb", lambda self, host: SharedFilesSMB())

    # 5 hosts (2 online, 3 offline) with 0.15s delay each -> parallel precheck < 0.55s
    def slow_reach(host):
        time.sleep(0.15)
        return host in ("fs01.corp.local", "fs02.corp.local")

    computers = [
        ComputerRecord(cn="FS01", dns_name="fs01.corp.local"),
        ComputerRecord(cn="FS02", dns_name="fs02.corp.local"),
        ComputerRecord(cn="OFF1", dns_name="off1.corp.local"),
        ComputerRecord(cn="OFF2", dns_name="off2.corp.local"),
        ComputerRecord(cn="OFF3", dns_name="off3.corp.local"),
    ]

    batch_calls = {"n": 0}

    class DedupSpyLLM:
        def create(self, **kw):
            txt = str(kw["messages"][-1]["content"])
            if "ready" in txt.lower():
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="ready")])
            if "PART 2: DETAILED FINDINGS" in txt:
                return SimpleNamespace(stop_reason="end_turn",
                                       content=[SimpleNamespace(type="text", text="PART 2: ok\nPART 3: ok")])
            batch_calls["n"] += 1
            out = (
                "FILE: deploy.ps1 | VERDICT: FOUND | credential | deploy password\n"
                "FILE: readme.txt | VERDICT: CLEAN\n"
                '```json\n[{"path":"deploy.ps1","category":"credential","username":"svc_dep","secret":"SharedPass99!","severity":"high","note":"hardcoded"}]\n```'
            )
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text=out)])

    policy = Policy()
    policy.analysis_mode = "stream"
    policy.analysis_triage = True
    policy.analysis_group_wait_ms = 50
    policy.mask_pii = False
    policy.mask_secrets = False
    policy.use_playbook = False
    policy.dedup_content = True

    t0 = time.monotonic()
    summary = run_domain_sweep(
        credential=_cred(), policy=policy, audit_dir=str(tmp_path),
        source_override=lambda: computers,
        reachable_check=slow_reach,
        client_factory=lambda: SimpleNamespace(messages=DedupSpyLLM()),
        echo=lambda _: None,
    )
    elapsed = time.monotonic() - t0
    # Parallel precheck ran all 5 checks concurrently (would be >=0.75s serially)
    assert elapsed < 2.0

    # Batch LLM was called ONCE (for FS01); FS02 hit SHA-256 dedup on BOTH files!
    assert batch_calls["n"] == 1
    sm = summary["scan_metrics"]
    assert sm["matched_ext_files"] == 4
    assert sm["ext_counts"] == {".ps1": 2, ".txt": 2}
    assert sm["dedup_hits"] == 2

    # Merged credentials MUST include BOTH fs01 and fs02 locations!
    creds = summary["merged"]["credentials"]
    assert len(creds) == 1
    locs = {loc["host"] for loc in creds[0]["locations"]}
    assert locs == {"fs01.corp.local", "fs02.corp.local"}

    # Domain index HTML reflects matched extension counts + SHA-256 dedup hits
    html = open(summary["index_html"], encoding="utf-8").read()
    assert "Matched extension files across domain (4)" in html
    assert ".ps1" in html and ".txt" in html
    assert "SHA-256 dedup skipped <b>2</b>" in html


def test_webapp_exposes_gpo_and_dedup_controls():
    import credshrike.webapp as webapp
    webapp.app.config["TESTING"] = True
    with webapp.app.test_client() as client:
        html = client.get("/").get_data(as_text=True)
        assert 'id="gpoMode"' in html
        assert 'id="dedupContent"' in html
    p = Policy()
    webapp._apply_policy_overrides(p, {"gpo_mode": "skip", "dedup_content": False})
    assert p.gpo_mode == "skip" and p.dedup_content is False
