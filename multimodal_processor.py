"""Multiformat document validation, extraction, OCR routing, numerical analysis, and classification."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from docx import Document as DocxDocument
from docx.oxml.table import CT_Tbl
from docx.oxml.text.paragraph import CT_P
from docx.table import Table
from docx.text.paragraph import Paragraph
import fitz  # PyMuPDF
import openpyxl
import pandas as pd
import pdfplumber

import config
from dlp import classify_data_sensitivity, detect_sensitive_data
from ocr_engine import analyze_image_with_vision_llm, run_ocr_on_image
from prompt_injection import inspect_and_sanitize_document


DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".dll",
    ".scr", ".hta", ".xlsm", ".docm", ".pptm", ".html", ".htm", ".svg", ".zip",
}

DLP_TO_DB_SENSITIVITY = {
    "PUBLIC": "Public",
    "INTERNAL": "Internal",
    "CONFIDENTIAL": "Confidential",
    "HIGHLY CONFIDENTIAL": "Restricted",
}


@dataclass
class DocumentChunk:
    """Single retrievable chunk preserving document, page, worksheet, and cell citations."""

    chunk_id: str
    filename: str
    title: str
    department: str
    sensitivity: str
    section_sensitivity: str
    file_type: str
    text: str
    page_number: int | None = None
    worksheet: str | None = None
    cell_range: str | None = None
    section: str | None = None
    ocr_used: bool = False


@dataclass
class ProcessedDocument:
    """Full structured extraction result for an uploaded or repository document."""

    success: bool
    filename: str
    file_type: str
    text: str
    page_count: int = 1
    ocr_used: bool = False
    ocr_engine: str = ""
    tables_count: int = 0
    charts_detected: int = 0
    records: list[dict[str, Any]] = field(default_factory=list)
    numeric_summary: dict[str, Any] = field(default_factory=dict)
    chunks: list[DocumentChunk] = field(default_factory=list)
    classification: str = "PUBLIC"
    db_sensitivity: str = "Public"
    sensitive_categories: list[str] = field(default_factory=list)
    injection_detected: bool = False
    error: str = ""


def validate_upload_file(filename: str, file_bytes: bytes) -> tuple[bool, str, str]:
    """Validate uploaded filename, extension, size, and untrusted active script markers."""
    safe_name = Path(filename or "").name.strip()
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", safe_name)
    if not safe_name or safe_name.startswith("."):
        return False, safe_name, "Invalid filename."

    ext = Path(safe_name).suffix.lower()
    if ext in DANGEROUS_EXTENSIONS:
        return False, safe_name, f"Rejected dangerous/macro-enabled file extension '{ext}'."
    if ext not in config.ALLOWED_UPLOAD_EXTENSIONS:
        allowed_str = ", ".join(sorted(config.ALLOWED_UPLOAD_EXTENSIONS))
        return False, safe_name, f"Unsupported file format '{ext}'. Allowed: {allowed_str}"

    if not file_bytes:
        return False, safe_name, "Uploaded file is empty."
    if len(file_bytes) > config.MAX_UPLOAD_SIZE_BYTES:
        return False, safe_name, f"File exceeds maximum allowed size of {config.MAX_UPLOAD_SIZE_MB} MB."

    # Check for embedded VBA macro / JavaScript signatures inside office/PDF uploads
    head_sample = file_bytes[:65536]
    if ext == ".pdf" and (b"/JS" in head_sample or b"/JavaScript" in head_sample or b"/Launch" in head_sample):
        return False, safe_name, "Rejected PDF containing active JavaScript or Launch action."
    if ext in (".xlsx", ".docx") and b"vbaProject.bin" in file_bytes:
        return False, safe_name, "Rejected Office file containing embedded VBA macros."

    return True, safe_name, "Valid upload file."


def _format_markdown_table(rows: list[list[Any]]) -> str:
    if not rows:
        return ""
    cleaned = [[str(c or "").replace("\n", " ").strip() for c in r] for r in rows if any(c is not None and str(c).strip() for c in r)]
    if not cleaned:
        return ""
    width = max(len(r) for r in cleaned)
    norm = [r + [""] * (width - len(r)) for r in cleaned]
    header = norm[0]
    lines = [
        "| " + " | ".join(header) + " |",
        "| " + " | ".join("---" for _ in header) + " |",
    ]
    for row in norm[1:]:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def _analyze_dataframe_numerics(df: pd.DataFrame, label: str) -> tuple[dict[str, Any], str]:
    """Compute totals, averages, min/max, and missing value counts for numeric & all columns."""
    if df.empty:
        return {"rows": 0, "columns": list(df.columns), "missing_values": {}, "numeric_stats": {}}, ""

    missing = {str(col): int(df[col].isna().sum()) for col in df.columns}
    numeric_stats: dict[str, dict[str, float]] = {}
    lines = [f"[Analytical Summary - {label}] Rows: {len(df)} | Columns: {', '.join(str(c) for c in df.columns)}"]

    missing_nonzero = {k: v for k, v in missing.items() if v > 0}
    if missing_nonzero:
        lines.append("Missing Values: " + ", ".join(f"{k}={v}" for k, v in missing_nonzero.items()))
    else:
        lines.append("Missing Values: None (0 missing cells)")

    for col in df.columns:
        series = pd.to_numeric(df[col], errors="coerce")
        valid = series.dropna()
        if len(valid) > 0 and len(valid) >= len(df) * 0.5:
            stats = {
                "sum": round(float(valid.sum()), 2),
                "mean": round(float(valid.mean()), 2),
                "min": round(float(valid.min()), 2),
                "max": round(float(valid.max()), 2),
            }
            numeric_stats[str(col)] = stats
            lines.append(
                f"  - {col}: Total={stats['sum']:,.2f} | Avg={stats['mean']:,.2f} | "
                f"Min={stats['min']:,.2f} | Max={stats['max']:,.2f}"
            )

    return {
        "rows": int(len(df)),
        "columns": [str(c) for c in df.columns],
        "missing_values": missing,
        "numeric_stats": numeric_stats,
    }, "\n".join(lines)


def _extract_pdf_multimodal(filepath: Path) -> dict[str, Any]:
    """Extract text, structured tables, embedded chart/image OCR, and scanned-page OCR from PDF."""
    page_blocks: list[dict[str, Any]] = []
    ocr_used = False
    ocr_engine = ""
    tables_count = 0
    charts_detected = 0

    fitz_doc = fitz.open(str(filepath))
    try:
        with pdfplumber.open(str(filepath)) as plumber_pdf:
            num_pages = len(fitz_doc)
            for idx in range(num_pages):
                page_num = idx + 1
                fitz_page = fitz_doc[idx]
                plumber_page = plumber_pdf.pages[idx] if idx < len(plumber_pdf.pages) else None

                native_text = (fitz_page.get_text("text") or "").strip()
                table_md_parts: list[str] = []
                if plumber_page is not None:
                    try:
                        tables = plumber_page.extract_tables() or []
                        for t_idx, tbl in enumerate(tables, start=1):
                            md = _format_markdown_table(tbl)
                            if md:
                                tables_count += 1
                                table_md_parts.append(f"[Page {page_num} | Table {t_idx}]\n{md}")
                    except Exception:
                        pass

                page_ocr_used = False
                page_text_parts: list[str] = []
                if len(native_text) >= 30:
                    page_text_parts.append(native_text)
                else:
                    # Scanned PDF page detected -> render to 200 DPI PNG and apply OCR
                    pix = fitz_page.get_pixmap(dpi=200)
                    ocr_res = run_ocr_on_image(pix.tobytes("png"), use_vision_llm=True)
                    page_ocr_used = True
                    ocr_used = True
                    ocr_engine = ocr_res.engine
                    if ocr_res.has_chart:
                        charts_detected += 1
                    if ocr_res.text:
                        page_text_parts.append(ocr_res.text)
                    elif ocr_res.error:
                        page_text_parts.append(f"[OCR Warning on Page {page_num}: {ocr_res.error}]")

                # Inspect embedded images/charts on native-text pages
                images = fitz_page.get_images(full=True)
                if images and not page_ocr_used:
                    for img_idx, img_info in enumerate(images[:3], start=1):
                        xref = img_info[0]
                        try:
                            base_img = fitz_doc.extract_image(xref)
                            img_bytes = base_img.get("image")
                            if img_bytes:
                                img_ocr = run_ocr_on_image(img_bytes, use_vision_llm=True)
                                if img_ocr.has_chart:
                                    charts_detected += 1
                                if img_ocr.has_table:
                                    tables_count += 1
                                if img_ocr.text:
                                    page_text_parts.append(
                                        f"[Page {page_num} | Embedded Visual {img_idx}]\n{img_ocr.text}"
                                    )
                        except Exception:
                            pass

                if table_md_parts:
                    page_text_parts.extend(table_md_parts)

                header = f"[Page {page_num} (OCR)]" if page_ocr_used else f"[Page {page_num}]"
                combined_page = f"{header}\n" + "\n\n".join(p for p in page_text_parts if p)
                page_blocks.append(
                    {
                        "page_number": page_num,
                        "text": combined_page.strip(),
                        "ocr_used": page_ocr_used,
                    }
                )
    finally:
        fitz_doc.close()

    full_text = "\n\n".join(b["text"] for b in page_blocks if b["text"])
    return {
        "page_count": len(page_blocks),
        "page_blocks": page_blocks,
        "text": full_text,
        "ocr_used": ocr_used,
        "ocr_engine": ocr_engine,
        "tables_count": tables_count,
        "charts_detected": charts_detected,
    }


def _extract_docx_multimodal(filepath: Path) -> dict[str, Any]:
    """Extract Word headings, paragraphs, and tables preserving document structure."""
    doc = DocxDocument(str(filepath))
    sections: list[dict[str, str]] = []
    current_heading = "Document Body"
    buffer: list[str] = []
    tables_count = 0

    for child in doc.element.body.iterchildren():
        if isinstance(child, CT_P):
            para = Paragraph(child, doc)
            txt = para.text.strip()
            if not txt:
                continue
            style_name = (para.style.name or "") if para.style else ""
            if style_name.startswith("Heading") or style_name == "Title":
                if buffer:
                    sections.append({"section": current_heading, "text": "\n".join(buffer)})
                    buffer = []
                current_heading = txt
                buffer.append(f"## {txt}")
            else:
                buffer.append(txt)
        elif isinstance(child, CT_Tbl):
            tbl = Table(child, doc)
            rows = [[c.text.strip() for c in r.cells] for r in tbl.rows]
            md = _format_markdown_table(rows)
            if md:
                tables_count += 1
                buffer.append(f"[Table {tables_count}]\n{md}")

    if buffer:
        sections.append({"section": current_heading, "text": "\n".join(buffer)})

    full_text = "\n\n".join(s["text"] for s in sections)
    return {
        "sections": sections,
        "text": full_text,
        "tables_count": tables_count,
    }


def _extract_excel_multimodal(
    filepath: Path,
    row_filter_employee_id: str | None = None,
) -> dict[str, Any]:
    """Extract .xlsx or .xls worksheets with headers, cell references, and numeric analytics."""
    ext = filepath.suffix.lower()
    all_records: list[dict[str, Any]] = []
    sheet_blocks: list[dict[str, Any]] = []
    numeric_summary: dict[str, Any] = {}

    if ext == ".xls":
        xl = pd.ExcelFile(str(filepath), engine="xlrd")
        for sheet_name in xl.sheet_names:
            df = xl.parse(sheet_name)
            if row_filter_employee_id is not None and "Employee_ID" in df.columns:
                df = df[df["Employee_ID"].astype(str).str.strip().str.upper() == row_filter_employee_id.strip().upper()]
            records = df.to_dict(orient="records")
            all_records.extend(records)
            if not df.empty:
                headers = [str(c) for c in df.columns]
                rows_list = [headers] + [[df.iloc[i][c] for c in df.columns] for i in range(len(df))]
                md = _format_markdown_table(rows_list)
                last_col = openpyxl.utils.get_column_letter(max(1, len(headers)))
                cell_ref = f"A1:{last_col}{len(df) + 1}"
                stats, stats_txt = _analyze_dataframe_numerics(df, sheet_name)
                numeric_summary[sheet_name] = stats
                block_txt = f"**Sheet: {sheet_name}** (`{cell_ref}`)\n\n{md}\n\n{stats_txt}"
                sheet_blocks.append({"worksheet": sheet_name, "cell_range": cell_ref, "text": block_txt})
    else:
        wb = openpyxl.load_workbook(str(filepath), data_only=True)
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            rows = list(ws.iter_rows(values_only=True))
            if not rows:
                continue
            headers = [str(h) if h is not None else f"Col_{i}" for i, h in enumerate(rows[0])]
            sheet_records: list[dict[str, Any]] = []
            for raw_row in rows[1:]:
                if all(v is None for v in raw_row):
                    continue
                rec = {headers[i]: raw_row[i] if i < len(raw_row) else None for i in range(len(headers))}
                if row_filter_employee_id is not None:
                    if str(rec.get("Employee_ID", "")).strip().upper() != row_filter_employee_id.strip().upper():
                        continue
                sheet_records.append(rec)
                all_records.append(rec)

            if sheet_records:
                df = pd.DataFrame(sheet_records)
                rows_list = [headers] + [[rec.get(h, "") for h in headers] for rec in sheet_records]
                md = _format_markdown_table(rows_list)
                last_col = openpyxl.utils.get_column_letter(max(1, len(headers)))
                cell_ref = f"A1:{last_col}{len(sheet_records) + 1}"
                stats, stats_txt = _analyze_dataframe_numerics(df, sheet_name)
                numeric_summary[sheet_name] = stats
                block_txt = f"**Sheet: {sheet_name}** (`{cell_ref}`)\n\n{md}"
                if row_filter_employee_id is None and stats_txt:
                    block_txt += f"\n\n{stats_txt}"
                sheet_blocks.append({"worksheet": sheet_name, "cell_range": cell_ref, "text": block_txt})

    full_text = "\n\n".join(b["text"] for b in sheet_blocks)
    return {
        "records": all_records,
        "sheet_blocks": sheet_blocks,
        "numeric_summary": numeric_summary,
        "text": full_text,
        "tables_count": len(sheet_blocks),
    }


def _extract_csv_multimodal(
    filepath: Path,
    row_filter_employee_id: str | None = None,
) -> dict[str, Any]:
    """Extract structured CSV dataset with column understanding and numeric analytics."""
    df = pd.read_csv(str(filepath))
    if row_filter_employee_id is not None and "Employee_ID" in df.columns:
        df = df[df["Employee_ID"].astype(str).str.strip().str.upper() == row_filter_employee_id.strip().upper()]

    records = df.to_dict(orient="records")
    if df.empty:
        return {"records": [], "text": "", "numeric_summary": {}, "tables_count": 0}

    headers = [str(c) for c in df.columns]
    rows_list = [headers] + [[df.iloc[i][c] for c in df.columns] for i in range(len(df))]
    md = _format_markdown_table(rows_list)
    last_col = openpyxl.utils.get_column_letter(max(1, len(headers)))
    cell_ref = f"A1:{last_col}{len(df) + 1}"
    stats, stats_txt = _analyze_dataframe_numerics(df, filepath.name)
    text = f"**CSV Dataset: {filepath.name}** (`{cell_ref}`)\n\n{md}\n\n{stats_txt}"
    return {
        "records": records,
        "text": text,
        "cell_range": cell_ref,
        "numeric_summary": {"CSV": stats},
        "tables_count": 1,
    }


def _build_chunks(
    doc_meta: dict[str, Any],
    ext: str,
    extracted: dict[str, Any],
    ocr_used: bool,
) -> list[DocumentChunk]:
    """Split extracted content into chunks preserving page, worksheet, cell range, and section sensitivity."""
    filename = doc_meta["filename"]
    title = doc_meta.get("title", filename)
    department = doc_meta.get("department", "General")
    base_sens = doc_meta.get("sensitivity", "Internal")
    chunks: list[DocumentChunk] = []

    def _add_chunk(
        raw_text: str,
        idx: int,
        page_number: int | None = None,
        worksheet: str | None = None,
        cell_range: str | None = None,
        section: str | None = None,
        page_ocr: bool = False,
    ) -> None:
        sanitized, _ = inspect_and_sanitize_document(filename, raw_text)
        sec_cls = classify_data_sensitivity(text=sanitized, base_doc_sensitivity=base_sens)
        chunks.append(
            DocumentChunk(
                chunk_id=f"{filename}::c{idx}",
                filename=filename,
                title=title,
                department=department,
                sensitivity=base_sens,
                section_sensitivity=sec_cls,
                file_type=ext.lstrip("."),
                text=sanitized,
                page_number=page_number,
                worksheet=worksheet,
                cell_range=cell_range,
                section=section,
                ocr_used=page_ocr or ocr_used,
            )
        )

    c_idx = 0
    if ext == ".pdf":
        for block in extracted.get("page_blocks", []):
            txt = block["text"]
            if len(txt) <= 1000:
                _add_chunk(txt, c_idx, page_number=block["page_number"], page_ocr=block["ocr_used"])
                c_idx += 1
            else:
                paras = [p.strip() for p in txt.split("\n\n") if p.strip()]
                buf: list[str] = []
                buf_len = 0
                for p in paras:
                    if buf_len + len(p) > 900 and buf:
                        _add_chunk("\n\n".join(buf), c_idx, page_number=block["page_number"], page_ocr=block["ocr_used"])
                        c_idx += 1
                        buf = [p]
                        buf_len = len(p)
                    else:
                        buf.append(p)
                        buf_len += len(p) + 2
                if buf:
                    _add_chunk("\n\n".join(buf), c_idx, page_number=block["page_number"], page_ocr=block["ocr_used"])
                    c_idx += 1
    elif ext == ".docx":
        for sec in extracted.get("sections", []):
            _add_chunk(sec["text"], c_idx, section=sec["section"])
            c_idx += 1
    elif ext in (".xlsx", ".xls"):
        for sb in extracted.get("sheet_blocks", []):
            _add_chunk(sb["text"], c_idx, worksheet=sb["worksheet"], cell_range=sb["cell_range"])
            c_idx += 1
    elif ext == ".csv":
        if extracted.get("text"):
            _add_chunk(extracted["text"], c_idx, worksheet="CSV", cell_range=extracted.get("cell_range"))
    else:
        # Image
        if extracted.get("text"):
            _add_chunk(extracted["text"], c_idx, page_number=1, section="Image/Visual OCR", page_ocr=True)

    return chunks


def process_document_file(
    filepath: Path | str,
    doc_meta: dict[str, Any] | None = None,
    row_filter_employee_id: str | None = None,
) -> ProcessedDocument:
    """Process any supported document format (PDF, scanned PDF, DOCX, XLSX, XLS, CSV, PNG/JPG)."""
    path = Path(filepath)
    if not path.exists():
        return ProcessedDocument(
            success=False,
            filename=path.name,
            file_type=path.suffix.lstrip(".").lower(),
            text="",
            error=f"File not found: {path}",
        )

    ext = path.suffix.lower()
    meta = doc_meta or {
        "filename": path.name,
        "title": path.name,
        "department": "General",
        "sensitivity": "Internal",
    }

    try:
        if ext == ".pdf":
            extracted = _extract_pdf_multimodal(path)
            page_count = extracted["page_count"]
            ocr_used = extracted["ocr_used"]
            ocr_engine = extracted["ocr_engine"]
            tables_count = extracted["tables_count"]
            charts_detected = extracted["charts_detected"]
            records: list[dict[str, Any]] = []
            numeric_summary: dict[str, Any] = {}
        elif ext == ".docx":
            extracted = _extract_docx_multimodal(path)
            page_count = 1
            ocr_used = False
            ocr_engine = ""
            tables_count = extracted["tables_count"]
            charts_detected = 0
            records = []
            numeric_summary = {}
        elif ext in (".xlsx", ".xls"):
            extracted = _extract_excel_multimodal(path, row_filter_employee_id=row_filter_employee_id)
            page_count = max(1, len(extracted["sheet_blocks"]))
            ocr_used = False
            ocr_engine = ""
            tables_count = extracted["tables_count"]
            charts_detected = 0
            records = extracted["records"]
            numeric_summary = extracted["numeric_summary"]
        elif ext == ".csv":
            extracted = _extract_csv_multimodal(path, row_filter_employee_id=row_filter_employee_id)
            page_count = 1
            ocr_used = False
            ocr_engine = ""
            tables_count = extracted["tables_count"]
            charts_detected = 0
            records = extracted["records"]
            numeric_summary = extracted["numeric_summary"]
        elif ext in (".png", ".jpg", ".jpeg"):
            ocr_res = run_ocr_on_image(path, use_vision_llm=True)
            if not ocr_res.success:
                return ProcessedDocument(
                    success=False,
                    filename=meta["filename"],
                    file_type=ext.lstrip("."),
                    text="",
                    ocr_used=True,
                    ocr_engine=ocr_res.engine,
                    error=ocr_res.error or "Image OCR extraction failed.",
                )
            extracted = {"text": ocr_res.text}
            page_count = 1
            ocr_used = True
            ocr_engine = ocr_res.engine
            tables_count = 1 if ocr_res.has_table else 0
            charts_detected = 1 if ocr_res.has_chart else 0
            records = []
            numeric_summary = {}
        else:
            return ProcessedDocument(
                success=False,
                filename=meta["filename"],
                file_type=ext.lstrip("."),
                text="",
                error=f"Unsupported extension '{ext}'.",
            )
    except Exception as exc:
        return ProcessedDocument(
            success=False,
            filename=meta["filename"],
            file_type=ext.lstrip("."),
            text="",
            error=f"Extraction failed: {exc}",
        )

    raw_text = extracted.get("text", "")
    sanitized_text, inj_res = inspect_and_sanitize_document(meta["filename"], raw_text)
    sensitive_entities = detect_sensitive_data(sanitized_text)
    classification = classify_data_sensitivity(
        text=sanitized_text,
        base_doc_sensitivity=meta.get("sensitivity", "Public"),
    )
    db_sens = DLP_TO_DB_SENSITIVITY.get(classification, meta.get("sensitivity", "Internal"))
    chunks = _build_chunks(meta, ext, extracted, ocr_used)

    return ProcessedDocument(
        success=True,
        filename=meta["filename"],
        file_type=ext.lstrip("."),
        text=sanitized_text,
        page_count=page_count,
        ocr_used=ocr_used,
        ocr_engine=ocr_engine,
        tables_count=tables_count,
        charts_detected=charts_detected,
        records=records,
        numeric_summary=numeric_summary,
        chunks=chunks,
        classification=classification,
        db_sensitivity=db_sens,
        sensitive_categories=sorted(sensitive_entities.keys()),
        injection_detected=inj_res.detected,
    )
