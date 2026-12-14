"""Document reading utilities for PDF, Word (.docx), and Excel (.xlsx) files."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from docx import Document as DocxDocument
import openpyxl
from pypdf import PdfReader


def read_pdf_text(filepath: Path | str) -> str:
    """Extract text from all pages of a PDF file using pypdf."""
    reader = PdfReader(str(filepath))
    pages: list[str] = []
    for idx, page in enumerate(reader.pages, start=1):
        extracted = (page.extract_text() or "").strip()
        if extracted:
            pages.append(f"[Page {idx}]\n{extracted}")
    return "\n\n".join(pages)


def read_docx_text(filepath: Path | str) -> str:
    """Extract paragraphs and tables from a Word (.docx) file."""
    doc = DocxDocument(str(filepath))
    parts: list[str] = []
    for para in doc.paragraphs:
        text = para.text.strip()
        if text:
            parts.append(text)
    for table in doc.tables:
        for row in table.rows:
            cells = [c.text.strip() for c in row.cells]
            if any(cells):
                parts.append(" | ".join(cells))
    return "\n".join(parts)


def read_xlsx_rows(
    filepath: Path | str,
    row_filter_employee_id: str | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Read an Excel workbook into structured rows and formatted text.

    When `row_filter_employee_id` is set, only rows whose `Employee_ID` matches
    that ID are returned so employees can view their own records without exposing
    other employees' private rows.
    """
    wb = openpyxl.load_workbook(str(filepath), data_only=True)
    all_records: list[dict[str, Any]] = []
    text_sections: list[str] = []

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
            record = {headers[i]: raw_row[i] if i < len(raw_row) else None for i in range(len(headers))}
            if row_filter_employee_id is not None:
                rec_emp_id = str(record.get("Employee_ID", "")).strip().upper()
                if rec_emp_id != row_filter_employee_id.strip().upper():
                    continue
            sheet_records.append(record)
            all_records.append(record)

        if sheet_records:
            lines = [
                f"**Sheet: {sheet_name}**",
                "",
                "| " + " | ".join(headers) + " |",
                "| " + " | ".join("---" for _ in headers) + " |",
            ]
            for rec in sheet_records:
                lines.append("| " + " | ".join(str(rec.get(h, "")) for h in headers) + " |")
            text_sections.append("\n".join(lines))

    return all_records, "\n\n".join(text_sections)


def read_document_content(
    doc_meta: dict[str, Any],
    row_filter_employee_id: str | None = None,
) -> dict[str, Any]:
    """Read any supported company document (pdf, scanned pdf, docx, xlsx, xls, csv, png/jpg)."""
    filepath = Path(doc_meta["filepath"])
    if not filepath.exists():
        raise FileNotFoundError(f"Document file not found on disk: {filepath}")

    file_type = doc_meta.get("file_type", filepath.suffix.lstrip(".")).lower()
    if file_type in ("pdf", "docx", "xlsx", "xls", "csv", "png", "jpg", "jpeg"):
        from multimodal_processor import process_document_file

        proc = process_document_file(
            filepath,
            doc_meta=doc_meta,
            row_filter_employee_id=row_filter_employee_id,
        )
        return {
            "filename": doc_meta["filename"],
            "title": doc_meta["title"],
            "department": doc_meta["department"],
            "sensitivity": doc_meta["sensitivity"],
            "file_type": file_type,
            "text": proc.text,
            "records": proc.records,
            "numeric_summary": proc.numeric_summary,
            "ocr_used": proc.ocr_used,
            "page_count": proc.page_count,
            "tables_count": proc.tables_count,
            "charts_detected": proc.charts_detected,
            "row_scoped": row_filter_employee_id is not None,
        }

    text = filepath.read_text(encoding="utf-8", errors="replace")
    return {
        "filename": doc_meta["filename"],
        "title": doc_meta["title"],
        "department": doc_meta["department"],
        "sensitivity": doc_meta["sensitivity"],
        "file_type": file_type,
        "text": text,
        "records": [],
        "row_scoped": row_filter_employee_id is not None,
    }
