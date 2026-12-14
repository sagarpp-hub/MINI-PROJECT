"""FAISS-backed Vector RAG engine with strict per-document and section-level access control."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import faiss
import joblib
import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize

import config
from access_control import check_document_access
from document_manager import list_all_documents
from multimodal_processor import DocumentChunk, process_document_file


class VectorRAGStore:
    """FAISS vector store managing semantic embeddings and metadata for authorized retrieval."""

    def __init__(self, index_dir: Path | str | None = None) -> None:
        self.index_dir = Path(index_dir) if index_dir is not None else config.VECTOR_INDEX_DIR
        self.index_dir.mkdir(parents=True, exist_ok=True)
        self.faiss_path = self.index_dir / "faiss.index"
        self.meta_path = self.index_dir / "chunks.json"
        self.embedder_path = self.index_dir / "embedder.joblib"

        self.chunks: list[dict[str, Any]] = []
        self.index: faiss.IndexFlatIP | None = None
        self.vectorizer: TfidfVectorizer | None = None
        self.svd: TruncatedSVD | None = None
        self._load()

    def _load(self) -> None:
        if self.faiss_path.exists() and self.meta_path.exists() and self.embedder_path.exists():
            try:
                self.index = faiss.read_index(str(self.faiss_path))
                self.chunks = json.loads(self.meta_path.read_text(encoding="utf-8"))
                emb = joblib.load(self.embedder_path)
                self.vectorizer = emb.get("vectorizer")
                self.svd = emb.get("svd")
            except Exception:
                self.index = None
                self.chunks = []

    def _save(self) -> None:
        if self.index is not None:
            faiss.write_index(self.index, str(self.faiss_path))
        self.meta_path.write_text(json.dumps(self.chunks, ensure_ascii=False, indent=2), encoding="utf-8")
        joblib.dump({"vectorizer": self.vectorizer, "svd": self.svd}, self.embedder_path)

    def _fit_and_build(self, chunks_dicts: list[dict[str, Any]]) -> None:
        self.chunks = chunks_dicts
        if not chunks_dicts:
            self.index = None
            self.vectorizer = None
            self.svd = None
            return

        corpus = [
            f"{c.get('title', '')} {c.get('filename', '')} {c.get('department', '')} "
            f"{c.get('section', '') or ''} {c.get('worksheet', '') or ''} {c.get('text', '')}"
            for c in chunks_dicts
        ]
        self.vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), sublinear_tf=True)
        tfidf = self.vectorizer.fit_transform(corpus)
        n_samples, n_features = tfidf.shape

        n_comp = min(96, max(2, min(n_samples - 1, n_features - 1)))
        if n_samples >= 3 and n_features >= 3:
            self.svd = TruncatedSVD(n_components=n_comp, random_state=42)
            dense = self.svd.fit_transform(tfidf)
        else:
            self.svd = None
            dense = tfidf.toarray()

        vectors = normalize(dense.astype(np.float32), norm="l2", axis=1)
        if vectors.shape[1] == 0:
            vectors = np.ones((len(chunks_dicts), 1), dtype=np.float32)

        self.index = faiss.IndexFlatIP(vectors.shape[1])
        self.index.add(vectors)
        self._save()

    def _encode_query(self, query: str) -> np.ndarray | None:
        if self.vectorizer is None or self.index is None:
            return None
        q_tfidf = self.vectorizer.transform([query])
        if self.svd is not None:
            dense = self.svd.transform(q_tfidf)
        else:
            dense = q_tfidf.toarray()
        vec = normalize(dense.astype(np.float32), norm="l2", axis=1)
        if np.all(vec == 0):
            return vec
        return vec

    def upsert_chunks(self, new_chunks: list[DocumentChunk]) -> int:
        """Replace chunks for the affected filename(s) and rebuild the FAISS index."""
        if not new_chunks:
            return 0
        target_files = {c.filename.lower() for c in new_chunks}
        preserved = [c for c in self.chunks if c.get("filename", "").lower() not in target_files]
        added = [asdict(c) for c in new_chunks]
        self._fit_and_build(preserved + added)
        return len(added)

    def index_repository_documents(
        self,
        docs_meta: list[dict[str, Any]] | None = None,
        db_path: Path | str | None = None,
    ) -> int:
        """Process and index all readable repository documents into FAISS."""
        docs = docs_meta if docs_meta is not None else list_all_documents(db_path=db_path)
        all_chunks: list[dict[str, Any]] = []
        for doc in docs:
            filepath = Path(doc["filepath"])
            if not filepath.exists():
                continue
            processed = process_document_file(filepath, doc_meta=doc)
            if processed.success:
                all_chunks.extend(asdict(c) for c in processed.chunks)
        self._fit_and_build(all_chunks)
        return len(all_chunks)

    def retrieve_authorized_chunks(
        self,
        query: str,
        user: dict[str, Any],
        docs_by_filename: dict[str, dict[str, Any]],
        top_k: int = 6,
        filter_filenames: list[str] | None = None,
        db_path: Path | str | None = None,
    ) -> list[dict[str, Any]]:
        """Semantic FAISS retrieval strictly filtered by per-document & section-level RBAC."""
        if self.index is None or not self.chunks:
            return []

        q_vec = self._encode_query(query)
        if q_vec is None:
            return []

        search_k = min(len(self.chunks), max(top_k * 6, 30))
        scores, indices = self.index.search(q_vec, search_k)
        allowed_filter = {f.lower() for f in filter_filenames} if filter_filenames else None
        q_tokens = {w for w in query.lower().split() if len(w) >= 3}

        results: list[dict[str, Any]] = []
        for sim, idx in zip(scores[0], indices[0]):
            if idx < 0 or idx >= len(self.chunks):
                continue
            chunk = self.chunks[idx]
            fn = chunk["filename"]
            if allowed_filter is not None and fn.lower() not in allowed_filter:
                continue

            doc_meta = docs_by_filename.get(fn.lower())
            if not doc_meta:
                continue

            dec = check_document_access(user, doc_meta, action="query", query_text=query, db_path=db_path)
            if not dec.allowed:
                continue

            # Section-level restriction for mixed-sensitivity documents
            sec_sens = chunk.get("section_sensitivity", "INTERNAL")
            if sec_sens == "HIGHLY CONFIDENTIAL" and user.get("role") not in ("CEO", "HR") and dec.row_filter_employee_id is None:
                # Allow Manager only if explicitly authorized for that document's department
                if not (user.get("role") == "Manager" and doc_meta.get("department") == user.get("department")):
                    continue

            # If row-scoped (e.g., own salary/attendance), re-read strictly filtered row instead of full-sheet chunk
            chunk_copy = dict(chunk)
            if dec.row_filter_employee_id is not None:
                scoped_proc = process_document_file(
                    doc_meta["filepath"],
                    doc_meta=doc_meta,
                    row_filter_employee_id=dec.row_filter_employee_id,
                )
                chunk_copy["text"] = scoped_proc.text
                chunk_copy["row_scoped"] = True

            hay = f"{fn} {chunk_copy.get('text', '')}".lower()
            lex_hits = sum(1 for tok in q_tokens if tok in hay)
            combined_score = float(sim) + 0.08 * lex_hits
            chunk_copy["score"] = round(combined_score, 4)
            chunk_copy["citation"] = format_citation(chunk_copy)
            results.append(chunk_copy)

        results.sort(key=lambda x: x["score"], reverse=True)
        return results[:top_k]


def format_citation(chunk: dict[str, Any]) -> str:
    """Format an explicit source citation with filename, page, worksheet, or cell reference."""
    parts = [chunk.get("filename", "unknown")]
    if chunk.get("page_number"):
        tag = f"Page {chunk['page_number']}"
        if chunk.get("ocr_used"):
            tag += " (OCR)"
        parts.append(tag)
    if chunk.get("worksheet"):
        parts.append(f"Sheet: {chunk['worksheet']}")
    if chunk.get("cell_range"):
        parts.append(f"Cells: {chunk['cell_range']}")
    if chunk.get("section"):
        parts.append(f"Section: {chunk['section']}")
    return " | ".join(parts)
