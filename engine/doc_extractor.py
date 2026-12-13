"""
Threadlock v1.2 — Lightweight Contract Text Extractor (.txt, .md, .docx, .pdf)
==============================================================================
Extracts plain text from uploaded SOWs/contracts without heavy native binaries:
- .txt / .md : UTF-8 decode
- .docx      : Pure Python stdlib zipfile + XML parser (word/document.xml)
- .pdf       : pypdf (if installed) with safe fallback message for scanned PDFs
"""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB safety limit
MAX_EXTRACTED_CHARS = 50_000


def _extract_docx(raw_bytes: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx file: missing word/document.xml")
        xml_bytes = zf.read("word/document.xml")
    root = ET.fromstring(xml_bytes)
    paragraphs = []
    # Collect text runs grouped by Word paragraph (<w:p>)
    for elem in root.iter():
        if elem.tag.endswith("}p") or elem.tag == "p":
            runs = [
                node.text
                for node in elem.iter()
                if (node.tag.endswith("}t") or node.tag == "t") and node.text
            ]
            line = "".join(runs).strip()
            if line:
                paragraphs.append(line)
    return "\n".join(paragraphs)


def _extract_pdf(raw_bytes: bytes) -> str:
    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(io.BytesIO(raw_bytes))
        pages = [(page.extract_text() or "").strip() for page in reader.pages]
        text = "\n\n".join(p for p in pages if p)
        if text.strip():
            return text
        raise ValueError("This PDF appears to be a scanned image with no selectable text.")
    except ImportError:
        # Pure-Python fallback for simple uncompressed text PDFs
        raw_str = raw_bytes.decode("latin-1", errors="ignore")
        chunks = re.findall(r"\(([^()]{3,300})\)\s*Tj", raw_str)
        cleaned = " ".join(c.replace("\\(", "(").replace("\\)", ")") for c in chunks).strip()
        if cleaned:
            return cleaned
        raise ValueError(
            "PDF text extraction requires 'pypdf' (add pypdf>=4.0.0 to requirements.txt) or upload as .docx/.txt."
        )


def extract_document_text(filename: str, raw_bytes: bytes) -> Dict[str, Any]:
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError("File exceeds 5 MB limit.")
    name = (filename or "contract.txt").strip()
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else "txt"

    if ext in ("txt", "md", "csv"):
        text = raw_bytes.decode("utf-8", errors="replace")
    elif ext == "docx":
        text = _extract_docx(raw_bytes)
    elif ext == "pdf":
        text = _extract_pdf(raw_bytes)
    else:
        raise ValueError(f"Unsupported file type '.{ext}'. Please upload .txt, .md, .docx, or .pdf.")

    text = text.replace("\x00", "").strip()[:MAX_EXTRACTED_CHARS]
    if not text:
        raise ValueError("No readable text found in the uploaded file.")

    return {
        "filename": name,
        "format": ext,
        "chars": len(text),
        "text": text,
    }
