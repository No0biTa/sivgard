"""Deep multi-format, anti-spoofing, and anti-encoding file guardrails inspector."""

from __future__ import annotations

import base64
import binascii
import gzip
import io
import os
import re
import tarfile
import time
import zipfile
from typing import Any

from pypdf import PdfReader

from app.orchestrator import GuardrailsOrchestrator, PayloadTooLargeError
from app.scanners.base import ScanStatus
from app.scanners.confidential_scanner import (
    ConfidentialDocumentScanner,
    detect_sensitive_filename,
)
from app.scanners.custom_rules_scanner import CustomRulesScanner
from app.scanners.encoded_scanner import EncodedPayloadScanner, decode_candidate_blobs
from app.scanners.injection_scanner import PromptInjectionScanner
from app.scanners.pii_scanner import PIIScanner
from app.scanners.secret_scanner import SecretScanner
from app.schemas import CustomRule, FileInspectRequest, FileInspectResponse, Finding, Segment

MAX_DECODED_BYTES = 10 * 1024 * 1024  # 10 MB uncompressed ceiling
MAX_ARCHIVE_ENTRIES = 20
MAX_RECURSION_DEPTH = 3
BULK_PII_THRESHOLD = 5

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".jsonl", ".yaml", ".yml",
    ".xml", ".html", ".htm", ".log", ".ini", ".cfg", ".conf", ".toml", ".sql",
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".cs", ".rs", ".rb",
    ".php", ".sh", ".ps1", ".bat", ".c", ".cpp", ".h",
}

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff", ".tif", ".gif"}
ARCHIVE_EXTENSIONS = {".zip", ".gz", ".tgz", ".tar"}
OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx"}


def _detect_ooxml_or_zip(raw: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = set(zf.namelist())
            if any(n.startswith("word/") for n in names):
                return "docx"
            if any(n.startswith("xl/") for n in names):
                return "xlsx"
            if any(n.startswith("ppt/") for n in names):
                return "pptx"
            return "zip"
    except Exception:
        return "zip"


def _is_likely_text(raw: bytes) -> bool:
    if not raw:
        return True
    sample = raw[:32768]
    if b"\x00" in sample:
        # Handle UTF-16 BOM
        if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
            return True
        return False
    try:
        decoded = sample.decode("utf-8")
    except UnicodeDecodeError:
        try:
            decoded = sample.decode("latin-1")
        except Exception:
            return False
    printable = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t")
    return (printable / max(1, len(decoded))) >= 0.85


def _is_tar_bytes(raw: bytes) -> bool:
    return len(raw) >= 265 and raw[257:262] == b"ustar"


def detect_magic_type(raw: bytes) -> str:
    """Identify the real underlying file type by magic bytes, ignoring file extension."""
    if raw.startswith(b"%PDF-"):
        return "pdf"
    if raw.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return _detect_ooxml_or_zip(raw)
    if raw.startswith(b"\x1f\x8b"):
        return "gzip"
    if _is_tar_bytes(raw):
        return "tar"
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if raw.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "webp"
    if raw.startswith(b"BM"):
        return "bmp"
    if raw.startswith((b"II*\x00", b"MM\x00*")):
        return "tiff"
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2_encrypted" if b"EncryptedPackage" in raw or b"EncryptionInfo" in raw else "ole2_legacy"
    if raw.startswith((b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")):
        return "executable"
    if raw.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if b"-----BEGIN " in raw[:256]:
        return "pem_key"
    if _is_likely_text(raw):
        return "text"
    return "binary_unknown"


def _expected_family(ext: str) -> str:
    ext = ext.lower()
    if ext == ".pdf":
        return "pdf"
    if ext == ".docx":
        return "docx"
    if ext == ".xlsx":
        return "xlsx"
    if ext == ".pptx":
        return "pptx"
    if ext == ".zip":
        return "zip"
    if ext in (".gz", ".tgz"):
        return "gzip"
    if ext == ".tar":
        return "tar"
    if ext == ".png":
        return "png"
    if ext in (".jpg", ".jpeg"):
        return "jpeg"
    if ext == ".gif":
        return "gif"
    if ext == ".webp":
        return "webp"
    if ext == ".bmp":
        return "bmp"
    if ext in (".tif", ".tiff"):
        return "tiff"
    if ext in TEXT_EXTENSIONS:
        return "text"
    return ""


def is_extension_spoofed(declared_ext: str, detected_type: str) -> bool:
    if not declared_ext:
        return False
    expected = _expected_family(declared_ext)
    if not expected:
        return False
    if expected == detected_type:
        return False
    # Allow gzip wrapper on .tgz/.tar.gz or legacy office vs ole2
    if expected == "ole2_legacy" or (expected in ("docx", "xlsx", "pptx") and detected_type in ("ole2_legacy", "ole2_encrypted")):
        return False
    return True


def _decode_whole_text(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="ignore")


def _ocr_image_bytes(img_bytes: bytes) -> str:
    from PIL import Image
    import pytesseract

    with Image.open(io.BytesIO(img_bytes)) as im:
        rgb = im.convert("RGB")
        if rgb.height < 300 or rgb.width < 600:
            rgb = rgb.resize((rgb.width * 2, rgb.height * 2), Image.Resampling.BICUBIC)
        try:
            text = pytesseract.image_to_string(rgb, lang="eng+ind")
        except Exception:
            text = pytesseract.image_to_string(rgb, lang="eng")
    return text.strip()


def _extract_pdf(raw: bytes) -> tuple[list[str], str | None]:
    """Return (extracted_texts, block_category_if_failed)."""
    try:
        reader = PdfReader(io.BytesIO(raw))
        if reader.is_encrypted:
            try:
                if reader.decrypt("") == 0:
                    return [], "ENCRYPTED_UNINSPECTABLE_FILE"
            except Exception:
                return [], "ENCRYPTED_UNINSPECTABLE_FILE"

        chunks: list[str] = []
        if reader.metadata:
            meta_parts = [f"{k}: {v}" for k, v in reader.metadata.items() if v]
            if meta_parts:
                chunks.append("\n".join(meta_parts))

        for idx, page in enumerate(reader.pages[:40]):
            page_txt = (page.extract_text() or "").strip()
            if page_txt:
                chunks.append(page_txt)
            # Run OCR if page text is sparse and page contains images
            if len(page_txt) < 40:
                try:
                    for img in getattr(page, "images", [])[:4]:
                        ocr_txt = _ocr_image_bytes(img.data)
                        if ocr_txt:
                            chunks.append(f"[PDF Page {idx + 1} OCR]\n{ocr_txt}")
                except Exception:
                    pass
        return chunks, None
    except Exception:
        return [], "UNINSPECTABLE_FILE"


def _coalesce_segments(
    segments: list[Segment],
    max_total_chars: int = 180_000,
    max_chunks: int = 48,
) -> list[Segment]:
    """Merge many small extracted lines/paragraphs into bounded multi-paragraph chunks."""
    non_empty = [s.text for s in segments if s.text and s.text.strip()]
    if not non_empty:
        return []

    budgeted: list[str] = []
    running_chars = 0
    for txt in non_empty:
        sep = 2 if budgeted else 0
        remaining = max_total_chars - running_chars - sep
        if remaining <= 0:
            break
        piece = txt[:remaining]
        budgeted.append(piece)
        running_chars += sep + len(piece)

    if not budgeted:
        return []

    max_chunks = max(1, max_chunks)
    if len(budgeted) <= max_chunks:
        return [Segment(id=f"seg_{i}", role="user", text=t) for i, t in enumerate(budgeted)]

    target_chunk_chars = max(1, (running_chars + max_chunks - 1) // max_chunks)
    coalesced: list[Segment] = []
    buf: list[str] = []
    buf_chars = 0
    for piece in budgeted:
        sep = 2 if buf else 0
        if buf and buf_chars + sep + len(piece) > target_chunk_chars and len(coalesced) < max_chunks - 1:
            coalesced.append(Segment(id=f"seg_{len(coalesced)}", role="user", text="\n\n".join(buf)))
            buf = [piece]
            buf_chars = len(piece)
        else:
            buf.append(piece)
            buf_chars += sep + len(piece)
    if buf:
        coalesced.append(Segment(id=f"seg_{len(coalesced)}", role="user", text="\n\n".join(buf)))
    return coalesced


def _extract_ole2_legacy_text(raw: bytes) -> list[str]:
    """Extract readable UTF-16LE and ASCII/Latin-1 text runs from legacy .doc/.xls/.ppt OLE2 binaries."""
    chunks: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(rb"(?:[\x20-\x7e\r\n\t]\x00){6,}", raw):
        try:
            txt = match.group(0).decode("utf-16-le", errors="ignore").strip()
        except Exception:
            continue
        if len(txt) >= 6 and txt not in seen:
            seen.add(txt)
            chunks.append(txt)
    for match in re.finditer(rb"[\x20-\x7e\r\n\t]{8,}", raw):
        txt = match.group(0).decode("latin-1", errors="ignore").strip()
        if len(txt) >= 8 and txt not in seen:
            seen.add(txt)
            chunks.append(txt)
    return chunks


def _extract_docx(raw: bytes) -> tuple[list[str], str | None]:
    import docx

    try:
        chunks: list[str] = []
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            if "docProps/custom.xml" in zf.namelist():
                xml_txt = zf.read("docProps/custom.xml").decode("utf-8", errors="ignore")
                plain_props = re.sub(r"<[^>]+>", " ", xml_txt)
                plain_props = re.sub(r"\s+", " ", plain_props).strip()
                if plain_props:
                    chunks.append(plain_props)

        doc = docx.Document(io.BytesIO(raw))
        cp = doc.core_properties
        props = [cp.title, cp.subject, cp.keywords, cp.category, cp.comments, cp.author]
        prop_text = " | ".join(str(p) for p in props if p)
        if prop_text:
            chunks.append(prop_text)

        for p in doc.paragraphs:
            if p.text.strip():
                chunks.append(p.text)
        for tbl in doc.tables:
            for row in tbl.rows:
                row_vals = [c.text.strip() for c in row.cells if c.text.strip()]
                if row_vals:
                    chunks.append(" | ".join(row_vals))
        for sec in doc.sections:
            for hf in (sec.header, sec.footer):
                for p in hf.paragraphs:
                    if p.text.strip():
                        chunks.append(p.text)
        return chunks, None
    except Exception:
        return [], "UNINSPECTABLE_FILE"


def _extract_xlsx(raw: bytes) -> tuple[list[str], str | None]:
    import openpyxl

    try:
        wb = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        chunks: list[str] = []
        if wb.properties:
            props = [wb.properties.title, wb.properties.subject, wb.properties.keywords, wb.properties.category]
            prop_text = " | ".join(str(p) for p in props if p)
            if prop_text:
                chunks.append(prop_text)
        for name in wb.sheetnames[:15]:
            ws = wb[name]
            rows_text: list[str] = [f"[Sheet: {name}]"]
            row_count = 0
            for row in ws.iter_rows(values_only=True):
                vals = [str(v).strip() for v in row if v is not None and str(v).strip()]
                if vals:
                    rows_text.append(" | ".join(vals))
                    row_count += 1
                if row_count >= 500:
                    break
            chunks.append("\n".join(rows_text))
        wb.close()
        return chunks, None
    except Exception:
        return [], "UNINSPECTABLE_FILE"


def _extract_pptx(raw: bytes) -> tuple[list[str], str | None]:
    from pptx import Presentation

    try:
        prs = Presentation(io.BytesIO(raw))
        chunks: list[str] = []
        for idx, slide in enumerate(prs.slides[:60]):
            parts: list[str] = []
            for shape in slide.shapes:
                if getattr(shape, "has_text_frame", False) and shape.text_frame.text.strip():
                    parts.append(shape.text_frame.text.strip())
                if getattr(shape, "has_table", False):
                    for row in shape.table.rows:
                        vals = [c.text.strip() for c in row.cells if c.text.strip()]
                        if vals:
                            parts.append(" | ".join(vals))
            if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
                nt = slide.notes_slide.notes_text_frame.text.strip()
                if nt:
                    parts.append(nt)
            if parts:
                chunks.append(f"[Slide {idx + 1}]\n" + "\n".join(parts))
        return chunks, None
    except Exception:
        return [], "UNINSPECTABLE_FILE"


def _try_decode_whole_encoded_text(text: str) -> tuple[str, bytes] | None:
    """Detect when an entire text file is actually Base64, Data-URI, Hex, or Unicode-escaped."""
    stripped = text.strip()
    if len(stripped) < 24:
        return None

    m_uri = re.fullmatch(r"data:([a-zA-Z0-9.+/-]+)?(?:;base64)?,([A-Za-z0-9+/=_\-\s]+)", stripped, re.IGNORECASE)
    if m_uri:
        compact = re.sub(r"\s+", "", m_uri.group(2))
        pad = (-len(compact)) % 4
        try:
            decoded = base64.b64decode(compact + ("=" * pad), validate=False)
            if decoded:
                return "data_uri_base64", decoded
        except Exception:
            pass

    compact = re.sub(r"\s+", "", stripped)
    # Continuous hex check first if strictly hex and >= 32 chars
    if len(compact) >= 32 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        try:
            decoded = bytes.fromhex(compact)
            if decoded:
                return "hex", decoded
        except ValueError:
            pass

    # Base64 check (standard or URL-safe) across entire file
    if len(compact) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        # Avoid interpreting plain natural words without padding or numbers/uppercase variance
        has_b64_markers = ("=" in compact) or ("+" in compact) or ("/" in compact) or (
            any(c.isupper() for c in compact) and any(c.islower() for c in compact) and any(c.isdigit() for c in compact)
        )
        if has_b64_markers or (compact.startswith("JVBER") or compact.startswith("UEsDB") or compact.startswith("H4sIA") or compact.startswith("iVBOR")):
            pad = (-len(compact)) % 4
            for fn in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    decoded = fn(compact + ("=" * pad))
                    if decoded and len(decoded) >= 12:
                        return "base64", decoded
                except (binascii.Error, ValueError):
                    continue

    # Unicode \uXXXX escape sequence density
    if len(re.findall(r"\\u[0-9a-fA-F]{4}", stripped)) >= 6:
        try:
            decoded_str = stripped.encode("utf-8").decode("unicode_escape")
            if decoded_str != stripped:
                return "unicode_escape", decoded_str.encode("utf-8", errors="replace")
        except Exception:
            pass

    return None


class FileGuardrailsInspector:
    """Deep file inspection combining magic-bytes, decoding, OCR, and full GuardrailsOrchestrator."""

    def __init__(self, orchestrator: GuardrailsOrchestrator | None = None) -> None:
        self._orchestrator = orchestrator or GuardrailsOrchestrator(
            scanners=[
                SecretScanner(),
                PIIScanner(),
                PromptInjectionScanner(),
                CustomRulesScanner(),
                ConfidentialDocumentScanner(),
                EncodedPayloadScanner(),
            ],
            max_total_chars=400_000,
            max_segments=256,
        )
        # Ensure confidential scanner is always present even if parent orchestrator was passed
        self._confidential_scanner = ConfidentialDocumentScanner()

    def _add_blocking_finding(
        self,
        extra_findings: list[Finding],
        category: str,
        severity: str = "critical",
        scanner: str = "file_gatekeeper",
    ) -> None:
        extra_findings.append(
            Finding(
                segment_id="file_meta",
                start=0,
                end=1,
                category=category,
                severity=severity,  # type: ignore[arg-type]
                scanner=scanner,
                confidence=1.0,
            )
        )

    def _collect_bytes(
        self,
        raw: bytes,
        filename: str,
        depth: int,
        decoding_layers: list[str],
        segments: list[Segment],
        extra_findings: list[Finding],
        detected_types: list[str],
    ) -> None:
        if depth > MAX_RECURSION_DEPTH:
            self._add_blocking_finding(extra_findings, "MAX_ENCODING_DEPTH_EXCEEDED", "high")
            return

        if len(raw) > MAX_DECODED_BYTES:
            self._add_blocking_finding(extra_findings, "PAYLOAD_TOO_LARGE", "high")
            return

        dtype = detect_magic_type(raw)
        detected_types.append(dtype)

        # Sensitive filename / extension check at top level
        if depth == 0:
            fn_cat = detect_sensitive_filename(filename)
            if fn_cat:
                self._add_blocking_finding(extra_findings, fn_cat, "critical", "confidential")
            _, decl_ext = os.path.splitext(os.path.basename(filename or "").lower())
            if is_extension_spoofed(decl_ext, dtype):
                self._add_blocking_finding(extra_findings, "SPOOFED_FILE_EXTENSION", "high")

        if dtype in ("executable", "sqlite"):
            self._add_blocking_finding(extra_findings, "BLOCKED_SENSITIVE_FILE_TYPE", "critical")
            return

        if dtype == "ole2_encrypted":
            self._add_blocking_finding(extra_findings, "ENCRYPTED_UNINSPECTABLE_FILE", "critical")
            return

        if dtype == "ole2_legacy":
            chunks = _extract_ole2_legacy_text(raw)
            if not chunks:
                self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical")
                return
            for i, c in enumerate(chunks):
                segments.append(Segment(id=f"ole2_{depth}_{i}", role="user", text=c))
            return

        if dtype == "pem_key":
            self._add_blocking_finding(extra_findings, "PRIVATE_KEY", "critical", "secrets")
            return

        # Archive types: gzip / zip / tar
        if dtype == "gzip":
            decoding_layers.append("gzip")
            try:
                inner = gzip.decompress(raw)[: MAX_DECODED_BYTES + 1]
                if len(inner) > MAX_DECODED_BYTES or (len(raw) > 0 and len(inner) / len(raw) > 80 and len(inner) > 2_000_000):
                    self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical")
                    return
                self._collect_bytes(inner, filename, depth + 1, decoding_layers, segments, extra_findings, detected_types)
            except Exception:
                self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical")
            return

        if dtype == "zip":
            decoding_layers.append("zip")
            try:
                total_uncompressed = 0
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    infos = zf.infolist()[:MAX_ARCHIVE_ENTRIES]
                    for info in infos:
                        if info.is_dir():
                            continue
                        if info.flag_bits & 0x1:
                            self._add_blocking_finding(extra_findings, "ENCRYPTED_UNINSPECTABLE_FILE", "critical")
                            return
                        total_uncompressed += info.file_size
                        if total_uncompressed > MAX_DECODED_BYTES:
                            self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical")
                            return
                        entry_bytes = zf.read(info.filename)
                        self._collect_bytes(entry_bytes, info.filename, depth + 1, decoding_layers, segments, extra_findings, detected_types)
            except Exception:
                self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical")
            return

        if dtype == "tar":
            decoding_layers.append("tar")
            try:
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
                    count = 0
                    for member in tf.getmembers():
                        if not member.isfile():
                            continue
                        count += 1
                        if count > MAX_ARCHIVE_ENTRIES or member.size > MAX_DECODED_BYTES:
                            self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical")
                            return
                        f = tf.extractfile(member)
                        if f is not None:
                            self._collect_bytes(f.read(), member.name, depth + 1, decoding_layers, segments, extra_findings, detected_types)
            except Exception:
                self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical")
            return

        # Structured office/PDF documents
        if dtype == "pdf":
            chunks, err_cat = _extract_pdf(raw)
            if err_cat:
                self._add_blocking_finding(extra_findings, err_cat, "critical")
                return
            for i, c in enumerate(chunks):
                segments.append(Segment(id=f"pdf_{depth}_{i}", role="user", text=c))
            return

        if dtype == "docx":
            chunks, err_cat = _extract_docx(raw)
            if err_cat:
                self._add_blocking_finding(extra_findings, err_cat, "critical")
                return
            for i, c in enumerate(chunks):
                segments.append(Segment(id=f"docx_{depth}_{i}", role="user", text=c))
            return

        if dtype == "xlsx":
            chunks, err_cat = _extract_xlsx(raw)
            if err_cat:
                self._add_blocking_finding(extra_findings, err_cat, "critical")
                return
            for i, c in enumerate(chunks):
                segments.append(Segment(id=f"xlsx_{depth}_{i}", role="user", text=c))
            return

        if dtype == "pptx":
            chunks, err_cat = _extract_pptx(raw)
            if err_cat:
                self._add_blocking_finding(extra_findings, err_cat, "critical")
                return
            for i, c in enumerate(chunks):
                segments.append(Segment(id=f"pptx_{depth}_{i}", role="user", text=c))
            return

        if dtype in ("png", "jpeg", "gif", "webp", "bmp", "tiff"):
            decoding_layers.append("ocr")
            try:
                ocr_txt = _ocr_image_bytes(raw)
                if ocr_txt:
                    segments.append(Segment(id=f"ocr_{depth}", role="user", text=ocr_txt))
            except Exception:
                self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical", "ocr")
            return

        if dtype == "text":
            txt = _decode_whole_text(raw)
            # Check if whole text file is an encoded binary/text container
            whole_dec = _try_decode_whole_encoded_text(txt)
            if whole_dec:
                enc_kind, decoded_bytes = whole_dec
                decoding_layers.append(enc_kind)
                inner_type = detect_magic_type(decoded_bytes)
                if inner_type != "binary_unknown":
                    self._collect_bytes(decoded_bytes, filename, depth + 1, decoding_layers, segments, extra_findings, detected_types)
                    return

            # Also decode any inline Base64/Hex/Data-URI blobs inside text/code/markdown
            for idx, (blob_kind, _, _, blob_bytes) in enumerate(decode_candidate_blobs(txt, max_depth=2)[:8]):
                blob_type = detect_magic_type(blob_bytes)
                if blob_type != "binary_unknown":
                    decoding_layers.append(blob_kind)
                    self._collect_bytes(blob_bytes, f"{filename}#blob{idx}", depth + 1, decoding_layers, segments, extra_findings, detected_types)

            if txt.strip():
                segments.append(Segment(id=f"txt_{depth}_{len(segments)}", role="user", text=txt))
            return

        # Unrecognized binary -> fail closed
        self._add_blocking_finding(extra_findings, "UNINSPECTABLE_FILE", "critical")

    async def inspect_file(self, req: FileInspectRequest) -> FileInspectResponse:
        started = time.monotonic()

        try:
            raw = base64.b64decode(req.content_base64, validate=False)
        except Exception:
            return FileInspectResponse(
                decision="BLOCK",
                policy_version=req.policy_version,
                detected_file_type="invalid_base64",
                declared_extension=os.path.splitext(req.filename or "")[1].lower(),
                spoofed_extension=False,
                decoding_layers=[],
                findings=[
                    Finding(
                        segment_id="file_meta",
                        start=0,
                        end=1,
                        category="UNINSPECTABLE_FILE",
                        severity="critical",
                        scanner="file_gatekeeper",
                        confidence=1.0,
                    )
                ],
                sanitized_text="",
                extracted_chars=0,
                mandatory_ok=True,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        if len(raw) > MAX_DECODED_BYTES:
            return FileInspectResponse(
                decision="BLOCK",
                policy_version=req.policy_version,
                detected_file_type="oversized",
                declared_extension=os.path.splitext(req.filename or "")[1].lower(),
                spoofed_extension=False,
                decoding_layers=[],
                findings=[
                    Finding(
                        segment_id="file_meta",
                        start=0,
                        end=1,
                        category="PAYLOAD_TOO_LARGE",
                        severity="high",
                        scanner="file_gatekeeper",
                        confidence=1.0,
                    )
                ],
                sanitized_text="",
                extracted_chars=0,
                mandatory_ok=True,
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        declared_ext = os.path.splitext(os.path.basename(req.filename or ""))[1].lower()
        top_detected = detect_magic_type(raw)
        spoofed = is_extension_spoofed(declared_ext, top_detected)

        decoding_layers: list[str] = []
        segments: list[Segment] = []
        extra_findings: list[Finding] = []
        detected_types: list[str] = []

        self._collect_bytes(
            raw=raw,
            filename=req.filename,
            depth=0,
            decoding_layers=decoding_layers,
            segments=segments,
            extra_findings=extra_findings,
            detected_types=detected_types,
        )

        # Deduplicate decoding_layers preserving order; report inner detected type if decoded from text
        ordered_layers = list(dict.fromkeys(decoding_layers))
        reported_type = top_detected
        if top_detected == "text" and len(detected_types) > 1 and detected_types[-1] != "text":
            reported_type = detected_types[-1]

        total_extracted_chars = sum(len(s.text) for s in segments)

        # Inspect all extracted text segments using Confidential + Core Guardrails scanners
        from app.canonicalize import canonicalize
        from app.masking import apply_masking, resolve_overlaps
        from app.schemas import InspectRequest

        combined_findings: list[Finding] = list(extra_findings)
        has_block = len(extra_findings) > 0
        sanitized_text = ""

        # Coalesce extracted lines/paragraphs into bounded multi-paragraph chunks
        # so large .docx/.xlsx/.pdf files stay safely under orchestrator segment limits.
        max_total = min(180_000, max(1024, getattr(self._orchestrator, "_max_total_chars", 200_000) - 4096))
        max_segs = min(48, max(1, getattr(self._orchestrator, "_max_segments", 128) - 8))
        capped_segments = _coalesce_segments(segments, max_total_chars=max_total, max_chunks=max_segs) if segments else []

        if capped_segments:
            # Build orchestrator request + explicit Confidential scan
            inspect_req = InspectRequest(
                request_id=req.request_id,
                tenant_id=req.tenant_id,
                application_id=req.application_id,
                policy_version=req.policy_version,
                model_alias="file-attachment",
                profile=req.profile,
                segments=capped_segments,
                deadline_ms=req.deadline_ms,
                custom_rules=req.custom_rules,
            )

            # Run core orchestrator (Secrets, PII, Injection, Custom Rules, Encoded)
            try:
                core_res = await self._orchestrator.inspect(inspect_req, direction="input")
            except PayloadTooLargeError:
                return FileInspectResponse(
                    decision="BLOCK",
                    policy_version=req.policy_version,
                    detected_file_type=reported_type,
                    declared_extension=declared_ext,
                    spoofed_extension=spoofed,
                    decoding_layers=ordered_layers,
                    findings=combined_findings
                    + [
                        Finding(
                            segment_id="file_meta",
                            start=0,
                            end=1,
                            category="PAYLOAD_TOO_LARGE",
                            severity="high",
                            scanner="file_dlp",
                            confidence=1.0,
                        )
                    ],
                    sanitized_text="",
                    extracted_chars=total_extracted_chars,
                    mandatory_ok=True,
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            if not core_res.mandatory_ok:
                return FileInspectResponse(
                    decision="BLOCK",
                    policy_version=req.policy_version,
                    detected_file_type=reported_type,
                    declared_extension=declared_ext,
                    spoofed_extension=spoofed,
                    decoding_layers=ordered_layers,
                    findings=combined_findings,
                    sanitized_text="",
                    extracted_chars=total_extracted_chars,
                    mandatory_ok=False,
                    duration_ms=int((time.monotonic() - started) * 1000),
                )

            # Run ConfidentialDocumentScanner over the same segments
            canon_pairs = [(s.id, canonicalize(s.text)) for s in capped_segments]
            conf_res = await self._confidential_scanner.inspect(
                {"request_id": req.request_id, "profile": req.profile},
                canon_pairs,
                max(0.1, req.deadline_ms / 1000.0),
            )
            if conf_res.status != ScanStatus.OK:
                return FileInspectResponse(
                    decision="BLOCK",
                    policy_version=req.policy_version,
                    detected_file_type=reported_type,
                    declared_extension=declared_ext,
                    spoofed_extension=spoofed,
                    decoding_layers=ordered_layers,
                    findings=combined_findings,
                    sanitized_text="",
                    extracted_chars=total_extracted_chars,
                    mandatory_ok=False,
                    duration_ms=int((time.monotonic() - started) * 1000),
                )

            conf_findings_resolved = resolve_overlaps(conf_res.findings)
            for cf in conf_findings_resolved:
                combined_findings.append(
                    Finding(
                        segment_id=cf.segment_id,
                        start=cf.start,
                        end=cf.end,
                        category=cf.category,
                        severity=cf.severity,
                        scanner=cf.scanner,
                        confidence=cf.confidence,
                    )
                )

            combined_findings.extend(core_res.findings)

            # Check Bulk PII exfiltration threshold
            pii_count = sum(1 for f in core_res.findings if f.scanner == "pii")
            if pii_count >= BULK_PII_THRESHOLD:
                has_block = True
                combined_findings.append(
                    Finding(
                        segment_id="file_meta",
                        start=0,
                        end=1,
                        category="BULK_PII_EXFILTRATION",
                        severity="high",
                        scanner="file_dlp",
                        confidence=0.99,
                    )
                )

            if core_res.decision == "BLOCK" or len(conf_findings_resolved) > 0:
                has_block = True

            # Escalate when obfuscation/encoding wrapped confidential or secret payloads
            enc_layers = {l.split("->")[0] for l in ordered_layers}
            if has_block and enc_layers.intersection({"base64", "data_uri_base64", "hex", "hex_escape", "url_encoded", "unicode_escape", "gzip"}) and not any(
                f.category == "ENCODED_SENSITIVE_PAYLOAD" for f in combined_findings
            ):
                combined_findings.append(
                    Finding(
                        segment_id="file_meta",
                        start=0,
                        end=1,
                        category="ENCODED_SENSITIVE_PAYLOAD",
                        severity="critical",
                        scanner="encoded_payload",
                        confidence=0.99,
                    )
                )

            if not has_block:
                if core_res.decision == "MASK" and core_res.sanitized_segments:
                    sanitized_text = "\n\n".join(s.text for s in core_res.sanitized_segments if s.text.strip())
                else:
                    sanitized_text = "\n\n".join(s.text for s in capped_segments if s.text.strip())

        if has_block:
            decision: str = "BLOCK"
            sanitized_text = ""
        elif any(f.scanner in ("pii", "custom_rules") for f in combined_findings):
            decision = "MASK"
        else:
            decision = "ALLOW"

        # Deduplicate finding categories if identical on file_meta
        dedup_findings: list[Finding] = []
        seen_meta: set[str] = set()
        for f in combined_findings:
            if f.segment_id == "file_meta":
                if f.category in seen_meta:
                    continue
                seen_meta.add(f.category)
            dedup_findings.append(f)

        return FileInspectResponse(
            decision=decision,  # type: ignore[arg-type]
            policy_version=req.policy_version,
            detected_file_type=reported_type,
            declared_extension=declared_ext,
            spoofed_extension=spoofed,
            decoding_layers=ordered_layers,
            findings=dedup_findings,
            sanitized_text=sanitized_text,
            extracted_chars=total_extracted_chars,
            mandatory_ok=True,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
