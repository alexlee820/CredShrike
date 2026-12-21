"""Tests for Track C (host exclusion + skip-DC), Track A (PDF/Word/Excel
document scanning & extraction), and Track B (experience consolidation,
PasteGuard-sanitized distillation, and 4-point AI playbook injection)."""

from __future__ import annotations

import io
import json
import zipfile
from types import SimpleNamespace

import pytest

from credshrike.config import Policy
from credshrike.credentials import Credential
from credshrike.doc_extract import decode_text_bytes, extract_document, is_binary_document
from credshrike.domain.base import (ComputerRecord, host_exclusion_reason,
                                    is_dc_computer, matches_exclude_pattern)
from credshrike.experience import (ExperienceStore, Playbook, distill_playbook,
                                   sanitize_experience_text)
from credshrike.patterns import triage


# =========================================================================== #
# Track C: Host Exclusion & Skip Domain Controllers
# =========================================================================== #
def test_dc_detection_and_wildcard_exclusion():
    dc_rec = ComputerRecord(cn="DC01", dns_name="dc01.corp.local", is_dc=True)
    dc_ou = ComputerRecord(cn="DC02", dns_name="dc02.corp.local",
                           distinguished_name="CN=DC02,OU=Domain Controllers,DC=corp,DC=local")
    sql_rec = ComputerRecord(cn="SQL01", dns_name="sql01.corp.local", is_dc=False)
    fs_rec = ComputerRecord(cn="FS01", dns_name="fs01.corp.local", is_dc=False)

    assert is_dc_computer(dc_rec)
    assert is_dc_computer(dc_ou)
    assert is_dc_computer(host="dc03.corp.local", dc_hint="DC03.corp.local")
    assert not is_dc_computer(sql_rec, dc_hint="dc01.corp.local")

    assert matches_exclude_pattern("sql01.corp.local", ["sql*"], record=sql_rec)
    assert matches_exclude_pattern("10.0.0.5", ["10.0.0.5"])
    assert not matches_exclude_pattern("fs01.corp.local", ["sql*", "backup*"], record=fs_rec)

    assert host_exclusion_reason("dc01.corp.local", [], record=dc_rec, skip_dc=True) == "skipped-dc"
    assert host_exclusion_reason("sql01.corp.local", ["sql*"], record=sql_rec, skip_dc=True) == "excluded"
    assert host_exclusion_reason("fs01.corp.local", ["sql*"], record=fs_rec, skip_dc=True) is None


def test_executor_blocks_dc_and_excluded_hosts(tmp_path):
    from test_agent import FakeSMB
    from credshrike.agent.audit import AuditLog
    from credshrike.agent.executor import ToolExecutor
    from credshrike.agent.session import AgentSession

    policy = Policy()
    policy.skip_dc = True
    policy.exclude_hosts = ["sql*", "10.0.0.9"]
    session = AgentSession(
        Credential.from_args("password", "svc", "corp.local", password="pw"),
        policy, AuditLog.new_run(str(tmp_path)), dc="dc01.corp.local",
    )
    session.domain_computers.append({
        "cn": "DC02", "dns_name": "dc02.corp.local", "is_dc": True,
    })
    session.smb = lambda host: FakeSMB()
    ex = ToolExecutor(session, policy, session.audit)

    # Configured --dc blocked
    r1 = ex.execute("smb_list_shares", {"host": "dc01.corp.local"})
    assert r1["is_error"] and "skip_dc" in r1["content"]

    # AD-discovered DC blocked
    r2 = ex.execute("smb_list_shares", {"host": "dc02.corp.local"})
    assert r2["is_error"] and "skip_dc" in r2["content"]

    # Wildcard excluded host blocked
    r3 = ex.execute("smb_list_shares", {"host": "sql01.corp.local"})
    assert r3["is_error"] and "exclude_hosts" in r3["content"]

    # Normal host allowed
    r4 = ex.execute("smb_list_shares", {"host": "fs01.corp.local"})
    assert not r4["is_error"], r4


def test_orchestrator_skips_dc_and_excluded_hosts(tmp_path, monkeypatch):
    import credshrike.agent.orchestrator as orch
    import credshrike.agent.session as session_mod
    import credshrike.smb_session as smb_mod
    from test_agent import FakeSMB

    touched: list[str] = []

    def fake_smb(self, host):
        touched.append(host)
        return FakeSMB()

    monkeypatch.setattr(session_mod.AgentSession, "smb", fake_smb)
    monkeypatch.setattr(smb_mod, "create_smb_session",
                        lambda *a, **k: (_ for _ in ()).throw(ConnectionError("no real smb")))
    monkeypatch.setattr(orch, "_port_open", lambda host, port=445, timeout=3: True)

    computers = [
        ComputerRecord(cn="DC01", dns_name="dc01.corp.local", is_dc=True),
        ComputerRecord(cn="SQL01", dns_name="sql01.corp.local", is_dc=False),
        ComputerRecord(cn="FS01", dns_name="fs01.corp.local", is_dc=False),
    ]
    policy = Policy()
    policy.skip_dc = True
    policy.exclude_hosts = ["sql*"]

    class Ok:
        def create(self, **kw):
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text="ok")])

    summary = orch.run_domain_sweep(
        credential=Credential.from_args("password", "svc", "corp.local", password="pw"),
        policy=policy, audit_dir=str(tmp_path), dc="dc01.corp.local",
        source_override=lambda: computers,
        client_factory=lambda: SimpleNamespace(messages=Ok()),
        echo=lambda _: None,
    )
    statuses = {h["host"]: h["status"] for h in summary["hosts"]}
    assert statuses["dc01.corp.local"] == "skipped-dc"
    assert statuses["sql01.corp.local"] == "excluded"
    assert statuses["fs01.corp.local"] == "done"
    assert "dc01.corp.local" not in touched
    assert "sql01.corp.local" not in touched


# =========================================================================== #
# Track A: PDF, Word, Excel, ODF, RTF, UTF-16 Document Scanning
# =========================================================================== #
def test_triage_routes_documents_by_default_and_respects_toggle():
    for path in ("docs/handover.pdf", "hr/payroll.xlsx", "fin/macro.xlsm",
                 "fin/bin.xlsb", "legacy/old.xls", "it/runbook.docx",
                 "it/old.doc", "decks/arch.pptx", "calc/sheet.ods",
                 "writer/notes.odt", "notes/readme.rtf"):
        assert triage(path)["kind"] == "relay", path
        assert triage(path, scan_documents=False)["kind"] is None, path


def test_extract_xlsx_preserves_sheets_numbers_and_rows():
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "VPN_Creds"
    ws.append(["Username", "Password", "Port"])
    ws.append(["svc_vpn", "Winter2026!", 1194])
    ws2 = wb.create_sheet("Backup")
    ws2.append(["PIN", 984210])
    buf = io.BytesIO()
    wb.save(buf)

    res = extract_document(buf.getvalue(), "handover.xlsx")
    assert not res.error
    assert "=== Sheet: VPN_Creds ===" in res.text
    assert "svc_vpn | Winter2026! | 1194" in res.text
    assert "=== Sheet: Backup ===" in res.text
    assert "PIN | 984210" in res.text


def test_extract_docx_paragraphs_and_tables():
    import docx

    doc = docx.Document()
    doc.add_paragraph("Internal IT Handover Guide")
    table = doc.add_table(rows=2, cols=2)
    table.cell(0, 0).text = "Account"
    table.cell(0, 1).text = "Secret"
    table.cell(1, 0).text = "CORP\\backup_admin"
    table.cell(1, 1).text = "Sup3rSecr3t!"
    buf = io.BytesIO()
    doc.save(buf)

    res = extract_document(buf.getvalue(), "guide.docx")
    assert "Internal IT Handover Guide" in res.text
    assert "CORP\\backup_admin | Sup3rSecr3t!" in res.text


def test_extract_pdf_and_encrypted_pdf():
    from pypdf import PdfWriter

    # Build a minimal valid PDF using pymupdf (fitz) if available, else pypdf
    import pymupdf
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "VPN Password: PdfSecret99!")
    pdf_bytes = doc.tobytes()
    doc.close()

    res = extract_document(pdf_bytes, "vpn_setup.pdf")
    assert not res.encrypted
    assert "PdfSecret99!" in res.text

    # Encrypted PDF detection
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt("TopSecretOpenPw")
    enc_buf = io.BytesIO()
    writer.write(enc_buf)
    enc_res = extract_document(enc_buf.getvalue(), "locked.pdf")
    assert enc_res.encrypted is True
    assert "ENCRYPTED PDF" in enc_res.text


def test_extract_ods_rtf_and_utf16_csv():
    # Minimal .ods ZIP
    ods_buf = io.BytesIO()
    with zipfile.ZipFile(ods_buf, "w") as zf:
        zf.writestr("content.xml", (
            '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
            'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
            '<office:body><office:spreadsheet><table:table table:name="Creds">'
            '<table:table-row><table:table-cell><text:p>admin</text:p></table:table-cell>'
            '<table:table-cell><text:p>OdsPass42</text:p></table:table-cell></table:table-row>'
            '</table:table></office:spreadsheet></office:body></office:document-content>'
        ))
    ods_res = extract_document(ods_buf.getvalue(), "accounts.ods")
    assert "=== Sheet: Creds ===" in ods_res.text
    assert "admin | OdsPass42" in ods_res.text

    # Minimal .rtf
    rtf_bytes = rb"{\rtf1\ansi{\fonttbl\f0 Arial;}Router admin\par Password: RtfSecret7!\par}"
    rtf_res = extract_document(rtf_bytes, "notes.rtf")
    assert "RtfSecret7!" in rtf_res.text

    # UTF-16LE CSV with BOM (PowerShell Export-Csv style)
    csv_bytes = "user,pass\r\njdoe,CsvPw88!\r\n".encode("utf-16")
    assert "CsvPw88!" in decode_text_bytes(csv_bytes)
    assert is_binary_document("report.pdf") and is_binary_document("sheet.xlsx")


# =========================================================================== #
# Track B: Experience Store, Sanitization, Distillation & 4-Point AI Injection
# =========================================================================== #
def test_experience_sanitization_distill_and_injection(tmp_path, monkeypatch):
    monkeypatch.setenv("CREDSHRIKE_EXPERIENCE_DIR", str(tmp_path))

    # Sanitizer masks PII & secrets before persisting globally
    sanitized = sanitize_experience_text("Contact alice@victim.org with PASSWORD=RealClientPass99!")
    assert "alice@victim.org" not in sanitized
    assert "RealClientPass99!" not in sanitized

    # Create a fake checkpoint run to ingest
    run_state = tmp_path / "runs" / "domain_20261220T010101Z" / "state" / "fs01"
    run_state.mkdir(parents=True)
    verdicts = {f"dir{i}/packages.config": {"verdict": "CLEAN", "detail": ""} for i in range(6)}
    verdicts["it/creds.xlsx"] = {"verdict": "FOUND", "detail": "cred"}
    (run_state / "it.json").write_text(json.dumps({
        "host": "fs01", "share": "IT",
        "ledger": {"verdicts": verdicts},
    }), encoding="utf-8")

    store = ExperienceStore()
    ing = store.ingest_runs(tmp_path / "runs")
    assert ing["runs_scanned"] == 1 and ing["files_ingested"] == 7

    store.record_feedback(
        verdict="fp", path="docs/sample.env", category="credential",
        reason_tag="example/doc", note="Ignore placeholder passwords inside *.sample files",
    )
    store.record_feedback(
        verdict="tp", path="it/printer.cfg", category="credential",
        reason_tag="base64-cfg", note="Decode base64 auth fields in printer .cfg files",
    )

    pb = distill_playbook(store)
    pb_path = pb.save()
    assert pb_path.is_file()
    assert any(d["name"] == "packages.config" and d["approved"] is False for d in pb.extra_discard_names)

    # 1. Pre-LLM triage overlay respects approved discard names only
    assert triage("app/packages.config", extra_discard_names=pb.approved_discard_names())["kind"] == "relay"
    pb.extra_discard_names[0]["approved"] = True
    assert triage("app/packages.config", extra_discard_names=pb.approved_discard_names())["kind"] == "discard"

    # 2. Static system prompt injection
    block = pb.render_system_block()
    assert "Learned Assessment Playbook" in block
    assert "Avoid known false positives" in block
    assert "High-value patterns to watch closely" in block

    from credshrike.agent.prompts import build_system_prompt
    sys_prompt = build_system_prompt(
        Credential.from_args("password", "svc", "corp.local", password="pw"),
        Policy(), ["fs01"], "dc01",
    )
    assert "Learned Assessment Playbook" in sys_prompt

    # 3. Selective per-batch file-type hints
    hints = pb.render_batch_hints(["finance/q4.xlsx", "notes/plain.txt"])
    assert "(.xlsx)" in hints and "(.pdf)" not in hints

    # 4. Post-LLM soft calibration (never deletes)
    findings = [
        {"path": "app/packages.config", "secret": "ChangeMe123", "category": "credential"},
        {"path": "it/real.ps1", "secret": "UniqueProdPass#91", "category": "credential"},
    ]
    pb.annotate_findings(findings)
    assert len(findings) == 2
    assert "likely_fp" in findings[0].get("triage_hint", "")
    assert "triage_hint" not in findings[1]


def test_webapp_experience_and_new_ui_controls(tmp_path, monkeypatch):
    import credshrike.webapp as webapp
    monkeypatch.setenv("CREDSHRIKE_EXPERIENCE_DIR", str(tmp_path))
    monkeypatch.setattr(webapp, "DEFAULT_AUDIT_DIR", str(tmp_path / "runs"))
    webapp.app.config["TESTING"] = True

    with webapp.app.test_client() as client:
        html = client.get("/").get_data(as_text=True)
        for cid in ("excludeHosts", "skipDc", "skipDcBtn", "scanDocuments", "usePlaybook", "docMaxMb"):
            assert f'id="{cid}"' in html, cid
        skip_dc_line = next(l for l in html.splitlines() if 'id="skipDc"' in l)
        assert "checked" in skip_dc_line

        r_fb = client.post("/api/experience/feedback", json={
            "verdict": "fp", "path": "docs/readme.env",
            "reason_tag": "example", "note": "Skip example env templates",
        })
        assert r_fb.status_code == 200 and r_fb.get_json()["ok"] is True

        r_di = client.post("/api/experience/distill", json={})
        assert r_di.status_code == 200
        data = r_di.get_json()
        assert data["ok"] is True
        assert "Learned Assessment Playbook" in data["rendered_prompt"]

        r_get = client.get("/api/experience")
        assert r_get.status_code == 200 and r_get.get_json()["stats"]["feedback"]["fp"] == 1

        # Verify policy overrides for skip_dc / exclude_hosts / scan_documents
        p = Policy()
        webapp._apply_policy_overrides(p, {
            "skip_dc": True, "exclude_hosts": "sql*, 10.0.0.5",
            "scan_documents": False, "doc_max_mb": 10, "use_playbook": False,
        })
        assert p.skip_dc is True
        assert p.exclude_hosts == ["sql*", "10.0.0.5"]
        assert p.scan_documents is False
        assert p.doc_max_file_bytes == 10 * 1024 * 1024
        assert p.use_playbook is False
