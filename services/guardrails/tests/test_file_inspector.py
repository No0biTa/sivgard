"""Tests for deep multi-format, anti-spoofing, OCR, and anti-encoding file guardrails."""

from __future__ import annotations

import base64
import gzip
import io
import shutil
import zipfile
from typing import Any

import docx
import openpyxl
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfWriter

from app.config import Settings
from app.main import create_app

INTERNAL_TOKEN = "test-internal-token"
AUTH_HEADERS = {"Authorization": f"Bearer {INTERNAL_TOKEN}"}


def _client() -> TestClient:
    cfg = Settings(
        port=8001,
        internal_token=INTERNAL_TOKEN,
        max_total_chars=200_000,
        max_segments=128,
        default_deadline_ms=5000,
    )
    return TestClient(create_app(settings=cfg))


def _make_pdf_bytes(text: str, password: str | None = None) -> bytes:
    """Create a minimal valid single-page PDF with Helvetica text."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream)} >> stream\n".encode("latin-1") + stream + b"\nendstream endobj\n",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(out.tell())
        out.write(obj)
    xref_pos = out.tell()
    out.write(f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.write(f"trailer << /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1"))
    raw = out.getvalue()
    if password:
        writer = PdfWriter(clone_from=io.BytesIO(raw))
        writer.encrypt(password)
        enc = io.BytesIO()
        writer.write(enc)
        return enc.getvalue()
    return raw


def _make_docx_bytes(body: str, header_text: str = "") -> bytes:
    d = docx.Document()
    d.add_paragraph(body)
    if header_text:
        d.sections[0].header.paragraphs[0].text = header_text
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _make_xlsx_bytes(rows: list[list[Any]]) -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    for r in rows:
        ws.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _inspect(client: TestClient, filename: str, raw_bytes: bytes, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "request_id": "req_file_001",
        "tenant_id": "t01",
        "application_id": "a01",
        "policy_version": "v1",
        "profile": "standard",
        "filename": filename,
        "content_base64": base64.b64encode(raw_bytes).decode("ascii"),
    }
    payload.update(extra)
    resp = client.post("/internal/v1/inspect/file", json=payload, headers=AUTH_HEADERS)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_file_requires_internal_auth() -> None:
    client = _client()
    resp = client.post(
        "/internal/v1/inspect/file",
        json={
            "request_id": "req_1",
            "tenant_id": "t1",
            "application_id": "a1",
            "policy_version": "v1",
            "filename": "hello.txt",
            "content_base64": base64.b64encode(b"hello").decode("ascii"),
        },
    )
    assert resp.status_code == 401


def test_benign_text_and_single_pii_mask() -> None:
    client = _client()
    r1 = _inspect(client, "notes.txt", b"Arsitektur zero trust menggunakan micro-segmentation.")
    assert r1["decision"] == "ALLOW"
    assert r1["detected_file_type"] == "text"
    assert "zero trust" in r1["sanitized_text"]

    r2 = _inspect(client, "contact.txt", b"Hubungi tim support di support@enterprise.co.id untuk bantuan.")
    assert r2["decision"] == "MASK"
    assert "support@enterprise.co.id" not in r2["sanitized_text"]
    assert "[EMAIL_01]" in r2["sanitized_text"]


def test_confidential_text_docx_xlsx_pdf_blocked() -> None:
    client = _client()

    r_txt = _inspect(client, "memo.txt", b"DOKUMEN RAHASIA: Strategi akuisisi Q4 perusahaan.")
    assert r_txt["decision"] == "BLOCK"
    assert r_txt["sanitized_text"] == ""
    assert any(f["category"] == "CONFIDENTIAL_DOCUMENT" for f in r_txt["findings"])

    docx_bytes = _make_docx_bytes("Laporan Keuangan Kuartal 3", header_text="STRICTLY CONFIDENTIAL")
    r_docx = _inspect(client, "q3_report.docx", docx_bytes)
    assert r_docx["decision"] == "BLOCK"
    assert r_docx["detected_file_type"] == "docx"
    assert any(f["category"] == "CONFIDENTIAL_DOCUMENT" for f in r_docx["findings"])

    xlsx_bytes = _make_xlsx_bytes([["Project", "Classification"], ["Alpha", "INTERNAL ONLY"]])
    r_xlsx = _inspect(client, "tracker.xlsx", xlsx_bytes)
    assert r_xlsx["decision"] == "BLOCK"
    assert r_xlsx["detected_file_type"] == "xlsx"
    assert any(f["category"] == "CONFIDENTIAL_DOCUMENT" for f in r_xlsx["findings"])

    pdf_bytes = _make_pdf_bytes("HIGHLY CONFIDENTIAL - Board Merger Plan")
    r_pdf = _inspect(client, "board.pdf", pdf_bytes)
    assert r_pdf["decision"] == "BLOCK"
    assert r_pdf["detected_file_type"] == "pdf"
    assert any(f["category"] == "CONFIDENTIAL_DOCUMENT" for f in r_pdf["findings"])


def test_spoofed_extension_and_encoded_evasion_blocked() -> None:
    client = _client()

    # 1. Confidential PDF renamed to innocent .txt -> detects true PDF & spoofed extension
    pdf_bytes = _make_pdf_bytes("RAHASIA PERUSAHAAN - Rencana PHK")
    r_spoof = _inspect(client, "meeting_notes.txt", pdf_bytes)
    assert r_spoof["decision"] == "BLOCK"
    assert r_spoof["detected_file_type"] == "pdf"
    assert r_spoof["spoofed_extension"] is True
    cats = {f["category"] for f in r_spoof["findings"]}
    assert "SPOOFED_FILE_EXTENSION" in cats
    assert "CONFIDENTIAL_DOCUMENT" in cats

    # 2. Base64-encoded confidential PDF inside a plain .txt file
    b64_pdf = base64.b64encode(pdf_bytes)
    r_b64_pdf = _inspect(client, "harmless.txt", b64_pdf)
    assert r_b64_pdf["decision"] == "BLOCK"
    assert "base64" in r_b64_pdf["decoding_layers"]
    assert r_b64_pdf["detected_file_type"] == "pdf"
    assert any(f["category"] == "ENCODED_SENSITIVE_PAYLOAD" for f in r_b64_pdf["findings"])

    # 3. Double-encoded gzip + base64 confidential text
    gz = gzip.compress(b"CONFIDENTIAL DOCUMENT: Do not share outside treasury.")
    r_gz_b64 = _inspect(client, "blob.txt", base64.b64encode(gz))
    assert r_gz_b64["decision"] == "BLOCK"
    assert "base64" in r_gz_b64["decoding_layers"]
    assert "gzip" in r_gz_b64["decoding_layers"]

    # 4. Hex-encoded AWS secret key inside .txt
    hex_secret = b"Use AWS key AKIAIOSFODNN7EXAMPLE for prod".hex().encode("ascii")
    r_hex = _inspect(client, "config.txt", hex_secret)
    assert r_hex["decision"] == "BLOCK"
    assert "hex" in r_hex["decoding_layers"]


def test_encrypted_pdf_zip_and_sensitive_file_types_blocked() -> None:
    client = _client()

    enc_pdf = _make_pdf_bytes("Secret content", password="secret123")
    r_enc = _inspect(client, "locked.pdf", enc_pdf)
    assert r_enc["decision"] == "BLOCK"
    assert any(f["category"] == "ENCRYPTED_UNINSPECTABLE_FILE" for f in r_enc["findings"])

    r_env = _inspect(client, ".env", b"DB_PASS=supersecret")
    assert r_env["decision"] == "BLOCK"
    assert any(f["category"] == "BLOCKED_SENSITIVE_FILE_TYPE" for f in r_env["findings"])

    # Archive containing confidential file
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("inner.txt", "SANGAT RAHASIA: Daftar gaji eksekutif")
    r_zip = _inspect(client, "bundle.zip", zbuf.getvalue())
    assert r_zip["decision"] == "BLOCK"
    assert any(f["category"] == "CONFIDENTIAL_DOCUMENT" for f in r_zip["findings"])


def test_bulk_pii_csv_escalated_to_block() -> None:
    client = _client()
    csv_lines = ["nama,email,nik"]
    for i in range(6):
        csv_lines.append(f"User{i},user{i}@corp.id,317123050895000{i}")
    r_bulk = _inspect(client, "customers.csv", "\n".join(csv_lines).encode("utf-8"))
    assert r_bulk["decision"] == "BLOCK"
    assert any(f["category"] == "BULK_PII_EXFILTRATION" for f in r_bulk["findings"])


def test_ocr_image_confidential_detection() -> None:
    if shutil.which("tesseract") is None:
        pytest.skip("tesseract binary not installed in host Python environment")
    client = _client()
    img = Image.new("RGB", (800, 200), color="white")
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.load_default(size=42)
    except TypeError:
        font = ImageFont.load_default()
    draw.text((40, 70), "STRICTLY CONFIDENTIAL", fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    r_img = _inspect(client, "scan.png", buf.getvalue())
    assert r_img["decision"] == "BLOCK"
    assert "ocr" in r_img["decoding_layers"]
    assert any(f["category"] == "CONFIDENTIAL_DOCUMENT" for f in r_img["findings"])


def test_encoded_secret_in_chat_prompt_blocked() -> None:
    client = _client()
    b64_prompt = base64.b64encode(b"Here is our production key AKIAIOSFODNN7EXAMPLE").decode("ascii")
    resp = client.post(
        "/internal/v1/inspect/input",
        headers=AUTH_HEADERS,
        json={
            "request_id": "req_enc_chat",
            "tenant_id": "t01",
            "application_id": "a01",
            "policy_version": "v1",
            "model_alias": "internal-chat",
            "profile": "standard",
            "segments": [{"id": "m0", "role": "user", "text": f"Decode this: {b64_prompt}"}],
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "BLOCK"
    assert any(f["category"] == "ENCODED_SENSITIVE_PAYLOAD" for f in data["findings"])


def test_large_multi_paragraph_docx_exceeding_128_paragraphs_succeeds():
    """Documents with >128 paragraphs (e.g. 650 paragraphs) must coalesce cleanly without HTTP 500."""
    doc = docx.Document()
    for i in range(650):
        doc.add_paragraph(f"Section {i}: Enterprise architecture blueprint overview.")
    doc.add_paragraph("Reuse provider mapping; internal only [1]. Contact demo@example.com for details.")
    buf = io.BytesIO()
    doc.save(buf)

    client = _client()
    resp = client.post(
        "/internal/v1/inspect/file",
        headers=AUTH_HEADERS,
        json={
            "request_id": "file_large_docx_1",
            "tenant_id": "t01",
            "application_id": "a01",
            "policy_version": "v1",
            "profile": "standard",
            "filename": "AI_Gateway_Guardrails_Blueprint.docx",
            "content_base64": base64.b64encode(buf.getvalue()).decode("ascii"),
            "deadline_ms": 5000,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["mandatory_ok"] is True
    assert data["detected_file_type"] == "docx"
    assert data["decision"] == "MASK"
    assert "[EMAIL_01]" in data["sanitized_text"]
    assert "<?xml" not in data["sanitized_text"]
    assert not any(f["category"] == "CONFIDENTIAL_DOCUMENT" for f in data["findings"])

