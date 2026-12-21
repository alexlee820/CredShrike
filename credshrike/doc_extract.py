"""Document text extraction for CredShrike (PDF, Excel, Word, PowerPoint, ODF, RTF).

Supports binary document containers that cannot be read as raw UTF-8 text:
  - PDF          : .pdf  (pypdf -> pymupdf fallback; flags encrypted PDFs)
  - Excel        : .xlsx, .xlsm, .xltx, .xltm (openpyxl -> full XML fallback
                   preserving sheet names, numbers & row layout), .xlsb (pyxlsb),
                   .xls (xlrd)
  - Word         : .docx, .docm, .dotx, .dotm (OOXML paragraphs + tables +
                   headers/footers/comments), .doc (olefile -> text run fallback)
  - PowerPoint   : .pptx, .pptm (slides + speaker notes), .ppt (OLE2 text runs)
  - OpenDocument : .ods, .odt, .odp (pure-Python ZIP + content.xml)
  - Rich Text    : .rtf (pure-Python control-word stripper)

Design principles:
  - Read-only, pure in-memory BytesIO parsing (never writes temp files or invokes
    macros/external Office binaries).
  - Container bytes must be read up to ``policy.doc_max_file_bytes`` (default 5 MiB)
    so ZIP Central Directories and PDF xref trailers at EOF are intact; the
    *extracted text* is then truncated to the caller's ``max_chars`` budget.
  - Password-protected / encrypted documents are explicitly flagged so the AI and
    operator see them as high-value artifacts rather than silent empty files.
"""

from __future__ import annotations

import io
import re
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass

# Extensions that require binary container parsing (must NOT be truncated at 16 KiB
# before parsing, because ZIP Central Directory / PDF xref live at EOF).
BINARY_DOC_EXTS: frozenset[str] = frozenset({
    ".pdf",
    ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlsb", ".xls",
    ".docx", ".docm", ".dotx", ".dotm", ".doc",
    ".pptx", ".pptm", ".ppt",
    ".ods", ".odt", ".odp",
})

# All document extensions routed into RELAY when scan_documents=True
DOCUMENT_EXTS: frozenset[str] = BINARY_DOC_EXTS | frozenset({".rtf"})

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


@dataclass
class ExtractResult:
    text: str
    encrypted: bool = False
    truncated: bool = False
    error: str = ""
    method: str = ""


def is_binary_document(path_or_ext: str) -> bool:
    ext = _norm_ext(path_or_ext)
    return ext in BINARY_DOC_EXTS


def is_extractable_document(path_or_ext: str) -> bool:
    ext = _norm_ext(path_or_ext)
    return ext in DOCUMENT_EXTS


def _norm_ext(path_or_ext: str) -> str:
    s = (path_or_ext or "").strip().lower()
    if not s:
        return ""
    if "/" in s or "\\" in s or not s.startswith("."):
        name = s.replace("\\", "/").rsplit("/", 1)[-1]
        return ("." + name.rsplit(".", 1)[-1]) if "." in name else ""
    return s


def decode_text_bytes(raw_bytes: bytes) -> str:
    """Decode plain-text files (CSV/TSV/PS1/INI/TXT/XML) with BOM & UTF-16 support.
    PowerShell Export-Csv / Out-File commonly produces UTF-16LE files on Windows."""
    if not raw_bytes:
        return ""
    if raw_bytes.startswith(b"\xff\xfe") or raw_bytes.startswith(b"\xfe\xff"):
        return raw_bytes.decode("utf-16", errors="replace")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes[3:].decode("utf-8", errors="replace")
    # Heuristic: UTF-16LE without BOM (many NULs in odd byte positions)
    sample = raw_bytes[:512]
    if len(sample) >= 8:
        nul_odd = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        nul_even = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        half = len(sample) // 2
        if nul_odd > half * 0.6 and nul_even < half * 0.15:
            return raw_bytes.decode("utf-16-le", errors="replace")
        if nul_even > half * 0.6 and nul_odd < half * 0.15:
            return raw_bytes.decode("utf-16-be", errors="replace")
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return raw_bytes.decode("utf-8", errors="replace")


def _clip(text: str, max_chars: int) -> tuple[str, bool]:
    text = text.strip()
    if max_chars > 0 and len(text) > max_chars:
        return text[:max_chars] + "\n... [document text truncated]", True
    return text, False


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #
def _extract_pdf(raw_bytes: bytes, max_chars: int) -> ExtractResult:
    # 1. Try pypdf
    try:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(raw_bytes))
        if reader.is_encrypted:
            try:
                # Some PDFs have an empty user password (permissions-only lock)
                if reader.decrypt("") == 0:
                    return ExtractResult(
                        text="[ENCRYPTED PDF — password-protected document]",
                        encrypted=True, method="pypdf")
            except Exception:  # noqa: BLE001
                return ExtractResult(
                    text="[ENCRYPTED PDF — password-protected document]",
                    encrypted=True, method="pypdf")
        pages: list[str] = []
        total = 0
        for idx, page in enumerate(reader.pages, 1):
            t = (page.extract_text() or "").strip()
            if t:
                chunk = f"--- Page {idx} ---\n{t}"
                pages.append(chunk)
                total += len(chunk)
                if max_chars > 0 and total > max_chars + 1024:
                    break
        clipped, trunc = _clip("\n\n".join(pages), max_chars)
        return ExtractResult(text=clipped, truncated=trunc, method="pypdf")
    except ImportError:
        pass
    except Exception as exc:  # noqa: BLE001
        if "encrypt" in str(exc).lower() or "password" in str(exc).lower():
            return ExtractResult(
                text="[ENCRYPTED PDF — password-protected document]",
                encrypted=True, method="pypdf")

    # 2. Fallback: pymupdf (fitz)
    try:
        import pymupdf
        doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
        try:
            if doc.needs_pass:
                return ExtractResult(
                    text="[ENCRYPTED PDF — password-protected document]",
                    encrypted=True, method="pymupdf")
            pages = []
            total = 0
            for idx, page in enumerate(doc, 1):
                t = (page.get_text("text") or "").strip()
                if t:
                    chunk = f"--- Page {idx} ---\n{t}"
                    pages.append(chunk)
                    total += len(chunk)
                    if max_chars > 0 and total > max_chars + 1024:
                        break
            clipped, trunc = _clip("\n\n".join(pages), max_chars)
            return ExtractResult(text=clipped, truncated=trunc, method="pymupdf")
        finally:
            doc.close()
    except ImportError:
        pass
    except Exception as exc:  # noqa: BLE001
        return ExtractResult(text="", error=f"pdf extract failed: {exc}", method="pymupdf")

    # 3. Minimal pure-Python PDF literal string fallback (uncompressed streams)
    if b"/Encrypt" in raw_bytes:
        return ExtractResult(
            text="[ENCRYPTED PDF — password-protected document]",
            encrypted=True, method="pdf-fallback")
    strings = re.findall(rb"\(([^()\\]{3,200})\)", raw_bytes)
    decoded = [s.decode("latin-1", errors="ignore").strip() for s in strings]
    clipped, trunc = _clip("\n".join(x for x in decoded if x), max_chars)
    return ExtractResult(text=clipped, truncated=trunc, method="pdf-fallback")


# --------------------------------------------------------------------------- #
# Excel (.xlsx / .xlsm / .xltx / .xltm / .xlsb / .xls)
# --------------------------------------------------------------------------- #
def _is_encrypted_ole_ooxml(raw_bytes: bytes) -> bool:
    return raw_bytes.startswith(_OLE2_MAGIC) and (
        b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e" in raw_bytes
        or b"EncryptedPackage" in raw_bytes
    )


def _format_row(values) -> str:
    cells = ["" if v is None else str(v).replace("\r", " ").replace("\n", " ").strip()
             for v in values]
    while cells and not cells[-1]:
        cells.pop()
    if not any(cells):
        return ""
    return " | ".join(cells)


def _extract_xlsx_xml_fallback(raw_bytes: bytes, max_chars: int) -> ExtractResult:
    """Pure-Python OOXML spreadsheet extractor: resolves sharedStrings, inline
    strings, numeric/formula values, sheet names, and comments."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except Exception as exc:  # noqa: BLE001
        return ExtractResult(text="", error=f"invalid xlsx zip: {exc}", method="xlsx-xml")

    shared: list[str] = []
    if "xl/sharedStrings.xml" in zf.namelist():
        try:
            root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    parts = [el.text or "" for el in si.iter()
                             if el.tag.endswith("}t") or el.tag == "t"]
                    shared.append("".join(parts))
        except Exception:  # noqa: BLE001
            pass

    # Map sheet filenames to sheet names via workbook.xml when present
    sheet_names: list[str] = []
    if "xl/workbook.xml" in zf.namelist():
        try:
            wb = ET.fromstring(zf.read("xl/workbook.xml"))
            for el in wb.iter():
                if el.tag.endswith("}sheet") or el.tag == "sheet":
                    if el.attrib.get("name"):
                        sheet_names.append(el.attrib["name"])
        except Exception:  # noqa: BLE001
            pass

    sheet_files = sorted(
        n for n in zf.namelist()
        if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
    )
    out: list[str] = []
    total = 0
    for idx, sfile in enumerate(sheet_files):
        title = sheet_names[idx] if idx < len(sheet_names) else sfile.rsplit("/", 1)[-1]
        rows_txt: list[str] = []
        try:
            root = ET.fromstring(zf.read(sfile))
            for row in root.iter():
                if not (row.tag.endswith("}row") or row.tag == "row"):
                    continue
                vals = []
                for c in row:
                    if not (c.tag.endswith("}c") or c.tag == "c"):
                        continue
                    ctype = c.attrib.get("t", "")
                    val = ""
                    if ctype == "inlineStr":
                        val = "".join(el.text or "" for el in c.iter()
                                      if el.tag.endswith("}t") or el.tag == "t")
                    else:
                        v_el = next((el for el in c if el.tag.endswith("}v") or el.tag == "v"), None)
                        raw_v = (v_el.text or "") if v_el is not None else ""
                        if ctype == "s" and raw_v.isdigit():
                            si_idx = int(raw_v)
                            val = shared[si_idx] if 0 <= si_idx < len(shared) else raw_v
                        else:
                            val = raw_v
                    vals.append(val)
                line = _format_row(vals)
                if line:
                    rows_txt.append(line)
                    total += len(line) + 1
                    if max_chars > 0 and total > max_chars + 1024:
                        break
        except Exception:  # noqa: BLE001
            continue
        if rows_txt:
            out.append(f"=== Sheet: {title} ===\n" + "\n".join(rows_txt))

    # Comments
    for name in sorted(zf.namelist()):
        if name.startswith("xl/comments") and name.endswith(".xml"):
            try:
                xml = zf.read(name).decode("utf-8", errors="replace")
                notes = [t.strip() for t in re.findall(r"<t[^>]*>([^<]+)</t>", xml) if t.strip()]
                if notes:
                    out.append("=== Comments ===\n" + "\n".join(notes))
            except Exception:  # noqa: BLE001
                pass

    clipped, trunc = _clip("\n\n".join(out), max_chars)
    return ExtractResult(text=clipped, truncated=trunc, method="xlsx-xml")


def _extract_xlsx(raw_bytes: bytes, max_chars: int) -> ExtractResult:
    if _is_encrypted_ole_ooxml(raw_bytes):
        return ExtractResult(
            text="[ENCRYPTED EXCEL — password-protected workbook]",
            encrypted=True, method="xlsx")
    try:
        import openpyxl
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
        try:
            out: list[str] = []
            total = 0
            for name in wb.sheetnames:
                ws = wb[name]
                rows_txt: list[str] = []
                for row in ws.iter_rows(values_only=True):
                    line = _format_row(row)
                    if line:
                        rows_txt.append(line)
                        total += len(line) + 1
                        if max_chars > 0 and total > max_chars + 1024:
                            break
                if rows_txt:
                    out.append(f"=== Sheet: {name} ===\n" + "\n".join(rows_txt))
                if max_chars > 0 and total > max_chars + 1024:
                    break
            # Also pull OOXML comments (read_only openpyxl skips comments)
            try:
                zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
                for cname in sorted(zf.namelist()):
                    if cname.startswith("xl/comments") and cname.endswith(".xml"):
                        xml = zf.read(cname).decode("utf-8", errors="replace")
                        notes = [t.strip() for t in re.findall(r"<t[^>]*>([^<]+)</t>", xml) if t.strip()]
                        if notes:
                            out.append("=== Comments ===\n" + "\n".join(notes))
            except Exception:  # noqa: BLE001
                pass
            clipped, trunc = _clip("\n\n".join(out), max_chars)
            return ExtractResult(text=clipped, truncated=trunc, method="openpyxl")
        finally:
            wb.close()
    except ImportError:
        return _extract_xlsx_xml_fallback(raw_bytes, max_chars)
    except Exception:  # noqa: BLE001 — fall back to raw XML parser on quirky sheets
        return _extract_xlsx_xml_fallback(raw_bytes, max_chars)


def _extract_xlsb(raw_bytes: bytes, max_chars: int) -> ExtractResult:
    if _is_encrypted_ole_ooxml(raw_bytes):
        return ExtractResult(
            text="[ENCRYPTED EXCEL (.xlsb) — password-protected workbook]",
            encrypted=True, method="pyxlsb")
    try:
        from pyxlsb import open_workbook
        out: list[str] = []
        total = 0
        with open_workbook(io.BytesIO(raw_bytes)) as wb:
            for name in wb.sheets:
                rows_txt: list[str] = []
                with wb.get_sheet(name) as sheet:
                    for row in sheet.rows():
                        line = _format_row(c.v for c in row)
                        if line:
                            rows_txt.append(line)
                            total += len(line) + 1
                            if max_chars > 0 and total > max_chars + 1024:
                                break
                if rows_txt:
                    out.append(f"=== Sheet: {name} ===\n" + "\n".join(rows_txt))
                if max_chars > 0 and total > max_chars + 1024:
                    break
        clipped, trunc = _clip("\n\n".join(out), max_chars)
        return ExtractResult(text=clipped, truncated=trunc, method="pyxlsb")
    except Exception as exc:  # noqa: BLE001
        return ExtractResult(text="", error=f"xlsb extract failed: {exc}", method="pyxlsb")


def _extract_xls(raw_bytes: bytes, max_chars: int) -> ExtractResult:
    try:
        import xlrd
        wb = xlrd.open_workbook(file_contents=raw_bytes)
        out: list[str] = []
        total = 0
        for sheet in wb.sheets():
            rows_txt: list[str] = []
            for r in range(sheet.nrows):
                line = _format_row(sheet.row_values(r))
                if line:
                    rows_txt.append(line)
                    total += len(line) + 1
                    if max_chars > 0 and total > max_chars + 1024:
                        break
            if rows_txt:
                out.append(f"=== Sheet: {sheet.name} ===\n" + "\n".join(rows_txt))
            if max_chars > 0 and total > max_chars + 1024:
                break
        clipped, trunc = _clip("\n\n".join(out), max_chars)
        return ExtractResult(text=clipped, truncated=trunc, method="xlrd")
    except Exception as exc:  # noqa: BLE001
        if "encrypt" in str(exc).lower() or "password" in str(exc).lower():
            return ExtractResult(
                text="[ENCRYPTED EXCEL (.xls) — password-protected workbook]",
                encrypted=True, method="xlrd")
        return ExtractResult(text="", error=f"xls extract failed: {exc}", method="xlrd")


# --------------------------------------------------------------------------- #
# Word (.docx / .docm / .dotx / .dotm / .doc) & PowerPoint (.pptx / .ppt)
# --------------------------------------------------------------------------- #
def _extract_docx_xml_part(xml_bytes: bytes) -> list[str]:
    """Extract paragraphs and table rows in document order from WordprocessingML."""
    lines: list[str] = []
    try:
        root = ET.fromstring(xml_bytes)
    except Exception:  # noqa: BLE001
        text = xml_bytes.decode("utf-8", errors="replace")
        return re.findall(r"<w:t[^>]*>([^<]+)</w:t>", text)

    def _p_text(p_el) -> str:
        chunks = []
        for el in p_el.iter():
            tag = el.tag.rsplit("}", 1)[-1]
            if tag == "t" and el.text:
                chunks.append(el.text)
            elif tag == "tab":
                chunks.append("\t")
            elif tag in ("br", "cr"):
                chunks.append("\n")
        return "".join(chunks).strip()

    body = next((el for el in root if el.tag.endswith("}body") or el.tag == "body"), root)
    for child in body:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            t = _p_text(child)
            if t:
                lines.append(t)
        elif tag == "tbl":
            for tr in child:
                if tr.tag.rsplit("}", 1)[-1] != "tr":
                    continue
                row_cells = []
                for tc in tr:
                    if tc.tag.rsplit("}", 1)[-1] != "tc":
                        continue
                    cell_parts = [_p_text(p) for p in tc if p.tag.rsplit("}", 1)[-1] == "p"]
                    row_cells.append(" ".join(x for x in cell_parts if x))
                row_line = _format_row(row_cells)
                if row_line:
                    lines.append(row_line)
        else:
            # footnotes / comments / headers may nest paragraphs directly
            for p in child.iter():
                if p.tag.rsplit("}", 1)[-1] == "p":
                    t = _p_text(p)
                    if t:
                        lines.append(t)
    return lines


def _extract_docx(raw_bytes: bytes, max_chars: int) -> ExtractResult:
    if _is_encrypted_ole_ooxml(raw_bytes):
        return ExtractResult(
            text="[ENCRYPTED WORD DOCUMENT — password-protected]",
            encrypted=True, method="docx")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except Exception as exc:  # noqa: BLE001
        return ExtractResult(text="", error=f"invalid docx zip: {exc}", method="docx-xml")

    names = zf.namelist()
    ordered = [n for n in ("word/document.xml",) if n in names]
    ordered += sorted(n for n in names if re.match(r"^word/(header|footer)\d*\.xml$", n))
    ordered += [n for n in ("word/footnotes.xml", "word/endnotes.xml", "word/comments.xml") if n in names]

    lines: list[str] = []
    for part in ordered:
        lines.extend(_extract_docx_xml_part(zf.read(part)))
    clipped, trunc = _clip("\n".join(lines), max_chars)
    return ExtractResult(text=clipped, truncated=trunc, method="docx-xml")


def _extract_pptx(raw_bytes: bytes, max_chars: int) -> ExtractResult:
    if _is_encrypted_ole_ooxml(raw_bytes):
        return ExtractResult(
            text="[ENCRYPTED POWERPOINT — password-protected]",
            encrypted=True, method="pptx")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except Exception as exc:  # noqa: BLE001
        return ExtractResult(text="", error=f"invalid pptx zip: {exc}", method="pptx-xml")

    parts: list[str] = []
    for name in sorted(zf.namelist()):
        if (name.startswith("ppt/slides/slide") or name.startswith("ppt/notesSlides/")) and name.endswith(".xml"):
            xml = zf.read(name).decode("utf-8", errors="replace")
            runs = [t.strip() for t in re.findall(r"<a:t[^>]*>([^<]+)</a:t>", xml) if t.strip()]
            if runs:
                label = name.rsplit("/", 1)[-1].replace(".xml", "")
                parts.append(f"--- {label} ---\n" + "\n".join(runs))
    clipped, trunc = _clip("\n\n".join(parts), max_chars)
    return ExtractResult(text=clipped, truncated=trunc, method="pptx-xml")


def _extract_ole_text_runs(raw_bytes: bytes, stream_names: tuple[str, ...], max_chars: int) -> ExtractResult:
    """Safe pure-Python / olefile printable-text extractor for legacy .doc / .ppt."""
    blobs: list[bytes] = []
    method = "ole-raw"
    try:
        import olefile
        if olefile.isOleFile(io.BytesIO(raw_bytes)):
            method = "olefile"
            with olefile.OleFileIO(io.BytesIO(raw_bytes)) as ole:
                if ole.exists("EncryptedPackage") or ole.exists("EncryptionInfo"):
                    return ExtractResult(
                        text="[ENCRYPTED LEGACY OFFICE DOCUMENT — password-protected]",
                        encrypted=True, method="olefile")
                for sname in stream_names:
                    if ole.exists(sname):
                        blobs.append(ole.openstream(sname).read())
                if not blobs:
                    blobs.append(raw_bytes)
    except Exception:  # noqa: BLE001
        blobs = [raw_bytes]

    chunks: list[str] = []
    for blob in blobs:
        # Extract UTF-16LE runs (4+ printable chars) and ASCII runs (6+ printable chars)
        u16 = re.findall(rb"(?:[\x20-\x7e\t\r\n]\x00){4,}", blob)
        for m in u16:
            s = m.decode("utf-16-le", errors="ignore").strip()
            if s:
                chunks.append(s)
        ascii_runs = re.findall(rb"[\x20-\x7e\t]{6,}", blob)
        for m in ascii_runs:
            s = m.decode("ascii", errors="ignore").strip()
            if s and not s.startswith(("Root Entry", "Microsoft", "Normal.dot")):
                chunks.append(s)
    # Deduplicate adjacent identical runs
    deduped: list[str] = []
    for c in chunks:
        if not deduped or deduped[-1] != c:
            deduped.append(c)
    clipped, trunc = _clip("\n".join(deduped), max_chars)
    return ExtractResult(text=clipped, truncated=trunc, method=method)


# --------------------------------------------------------------------------- #
# OpenDocument (.ods / .odt / .odp) & RTF (.rtf)
# --------------------------------------------------------------------------- #
def _extract_odf(raw_bytes: bytes, ext: str, max_chars: int) -> ExtractResult:
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except Exception as exc:  # noqa: BLE001
        return ExtractResult(text="", error=f"invalid odf zip: {exc}", method="odf-xml")

    if "META-INF/manifest.xml" in zf.namelist():
        if b"encryption-data" in zf.read("META-INF/manifest.xml"):
            return ExtractResult(
                text=f"[ENCRYPTED OPENDOCUMENT ({ext}) — password-protected]",
                encrypted=True, method="odf-xml")
    if "content.xml" not in zf.namelist():
        return ExtractResult(text="", method="odf-xml")

    root = ET.fromstring(zf.read("content.xml"))
    out: list[str] = []
    if ext == ".ods":
        for tbl in root.iter():
            if tbl.tag.rsplit("}", 1)[-1] != "table":
                continue
            tname = next((v for k, v in tbl.attrib.items() if k.endswith("name")), "Sheet")
            rows_txt = []
            for tr in tbl:
                if tr.tag.rsplit("}", 1)[-1] != "table-row":
                    continue
                vals = []
                for tc in tr:
                    if tc.tag.rsplit("}", 1)[-1] != "table-cell":
                        continue
                    cell_txt = " ".join("".join(p.itertext()).strip()
                                        for p in tc if p.tag.rsplit("}", 1)[-1] == "p")
                    vals.append(cell_txt)
                line = _format_row(vals)
                if line:
                    rows_txt.append(line)
            if rows_txt:
                out.append(f"=== Sheet: {tname} ===\n" + "\n".join(rows_txt))
    else:
        for el in root.iter():
            tag = el.tag.rsplit("}", 1)[-1]
            if tag in ("p", "h"):
                t = "".join(el.itertext()).strip()
                if t:
                    out.append(t)
    clipped, trunc = _clip("\n".join(out), max_chars)
    return ExtractResult(text=clipped, truncated=trunc, method="odf-xml")


def _extract_rtf(raw_bytes: bytes, max_chars: int) -> ExtractResult:
    text = raw_bytes.decode("latin-1", errors="replace")
    # Remove header groups like fonttbl/colortbl/stylesheet
    text = re.sub(r"\{\\\*?[a-z]+[^}]*\}", "", text)
    # Decode \'hh hex escapes
    text = re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m.group(1)).decode("cp1252", errors="replace"), text)
    text = re.sub(r"\\(par|line)\b\s?", "\n", text)
    text = re.sub(r"\\tab\b\s?", "\t", text)
    text = re.sub(r"\\[a-zA-Z]+-?\d*\s?", "", text)
    text = text.replace("{", "").replace("}", "")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    clipped, trunc = _clip("\n".join(lines), max_chars)
    return ExtractResult(text=clipped, truncated=trunc, method="rtf")


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #
def extract_document(raw_bytes: bytes, path_or_ext: str,
                     max_chars: int = 32768) -> ExtractResult:
    """Extract clean, LLM-readable text from a supported document format."""
    if not raw_bytes:
        return ExtractResult(text="", method="empty")
    ext = _norm_ext(path_or_ext)
    if ext == ".pdf":
        return _extract_pdf(raw_bytes, max_chars)
    if ext in (".xlsx", ".xlsm", ".xltx", ".xltm"):
        return _extract_xlsx(raw_bytes, max_chars)
    if ext == ".xlsb":
        return _extract_xlsb(raw_bytes, max_chars)
    if ext == ".xls":
        return _extract_xls(raw_bytes, max_chars)
    if ext in (".docx", ".docm", ".dotx", ".dotm"):
        return _extract_docx(raw_bytes, max_chars)
    if ext in (".pptx", ".pptm"):
        return _extract_pptx(raw_bytes, max_chars)
    if ext == ".doc":
        return _extract_ole_text_runs(raw_bytes, ("WordDocument",), max_chars)
    if ext == ".ppt":
        return _extract_ole_text_runs(raw_bytes, ("PowerPoint Document",), max_chars)
    if ext in (".ods", ".odt", ".odp"):
        return _extract_odf(raw_bytes, ext, max_chars)
    if ext == ".rtf":
        return _extract_rtf(raw_bytes, max_chars)
    clipped, trunc = _clip(decode_text_bytes(raw_bytes), max_chars)
    return ExtractResult(text=clipped, truncated=trunc, method="text")
