"""Knowledge-base management: extract, clean, chunk, embed and store documents."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import re
from pathlib import Path
from typing import Any

from langchain_text_splitters import RecursiveCharacterTextSplitter
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import DocumentChunk, KnowledgeDocument
from app.rag.embeddings import get_embedder
from app.rag.safety import clean_text, detect_injection

logger = logging.getLogger("causaltrace.knowledge")

ALLOWED_EXT = {".txt", ".md", ".pdf", ".json", ".csv"}
SOURCE_TYPES = {"mitre", "nist", "cve", "policy", "documentation", "upload"}
_SPLITTER = RecursiveCharacterTextSplitter(chunk_size=900, chunk_overlap=120,
                                           separators=["\n## ", "\n### ", "\n\n", "\n", ". ", " "])
_FRONT = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)


class KnowledgeError(ValueError):
    pass


def extract_text(content: bytes, filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXT:
        raise KnowledgeError(f"unsupported file type {ext}; allowed: {', '.join(sorted(ALLOWED_EXT))}")
    if ext == ".pdf":
        if not content.startswith(b"%PDF"):
            raise KnowledgeError("file does not look like a PDF")
        from pypdf import PdfReader

        try:
            reader = PdfReader(io.BytesIO(content))
            return "\n\n".join((p.extract_text() or "") for p in reader.pages[:500])
        except Exception as exc:  # malformed PDFs raise many exception types
            raise KnowledgeError(f"could not read PDF: {type(exc).__name__}") from None
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise KnowledgeError("text documents must be UTF-8") from None
    if ext == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            raise KnowledgeError("invalid JSON") from None
        return json.dumps(data, indent=1, ensure_ascii=False)
    if ext == ".csv":
        return _csv_text(text)
    return text


def _csv_text(text: str) -> str:
    """One ``column: value | ...`` line per row, blank-line separated so chunks keep whole rows."""
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    if not reader.fieldnames:
        raise KnowledgeError("CSV has no header row")
    lines = []
    for row in reader:
        cells = [f"{str(k).strip()}: {str(v).strip()}" for k, v in row.items() if k is not None and v and str(v).strip()]
        if cells:
            lines.append(" | ".join(cells))
    return "\n\n".join(lines)


def parse_front_matter(text: str) -> tuple[dict[str, Any], str]:
    m = _FRONT.match(text)
    if not m:
        return {}, text
    meta: dict[str, Any] = {}
    for line in m.group(1).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            v = v.strip()
            meta[k.strip()] = [x.strip() for x in v.strip("[]").split(",") if x.strip()] if v.startswith("[") else v
    return meta, text[m.end():]


def _sections(text: str) -> list[tuple[str, int]]:
    return [(m.group(2).strip(), m.start()) for m in re.finditer(r"^(#{1,3})\s+(.+)$", text, re.M)]


def ingest_document(db: Session, *, content: bytes, filename: str, title: str | None = None,
                    source_type: str = "upload", source_url: str | None = None, tags: list[str] | None = None,
                    user_id: int | None = None) -> KnowledgeDocument:
    sha = hashlib.sha256(content).hexdigest()
    existing = db.scalar(select(KnowledgeDocument).where(KnowledgeDocument.sha256 == sha))
    if existing:
        raise KnowledgeError(f"document already indexed as #{existing.id} ({existing.title})")
    raw = extract_text(content, filename)
    meta, body = parse_front_matter(raw)
    text = clean_text(body)
    if len(text) < 20:
        raise KnowledgeError("document contains no extractable text")
    st = (meta.get("source_type") or source_type or "upload").lower()
    if st not in SOURCE_TYPES:
        st = "upload"
    doc = KnowledgeDocument(
        title=(title or meta.get("title") or Path(filename).stem)[:255], source_type=st,
        source_url=(source_url or meta.get("source_url") or None), filename=Path(filename).name[:255], sha256=sha,
        mime_type="application/pdf" if filename.lower().endswith(".pdf") else "text/plain",
        tags=list(tags or meta.get("tags") or []), status="indexing", char_count=len(text), uploaded_by=user_id,
    )
    db.add(doc)
    db.flush()
    _index(db, doc, text)
    db.commit()
    return doc


def _index(db: Session, doc: KnowledgeDocument, text: str) -> None:
    emb = get_embedder()
    chunks = [c.strip() for c in _SPLITTER.split_text(text) if c.strip()]
    sections = _sections(text)
    vectors = emb.embed([f"{doc.title}\n{c}" for c in chunks])
    flagged = 0
    pos = 0
    for i, (c, v) in enumerate(zip(chunks, vectors, strict=True)):
        start = text.find(c[:80], pos)
        pos = max(pos, start) if start >= 0 else pos
        heading = next((h for h, at in reversed(sections) if at <= max(start, 0)), None)
        reasons = detect_injection(c)
        flagged += bool(reasons)
        db.add(DocumentChunk(
            document_id=doc.id, chunk_index=i, content=c, content_hash=hashlib.sha256(c.encode()).hexdigest(),
            token_estimate=max(1, len(c) // 4), embedding=v, embedding_model=emb.name,
            chunk_metadata={"section": heading, "title": doc.title, "source_type": doc.source_type,
                            "tags": doc.tags, "char_start": max(start, 0)},
            injection_suspected=bool(reasons), injection_reasons=reasons,
        ))
    doc.n_chunks = len(chunks)
    doc.injection_flags = flagged
    doc.status = "indexed"


def reindex(db: Session, doc: KnowledgeDocument) -> KnowledgeDocument:
    """Embed the document's chunks again with the active model. The chunks themselves stay as they are, so
    earlier citations remain valid."""
    emb = get_embedder()
    chunks = sorted(doc.chunks, key=lambda c: c.chunk_index)
    vectors = emb.embed([f"{doc.title}\n{c.content}" for c in chunks])
    for c, v in zip(chunks, vectors, strict=True):
        c.embedding, c.embedding_model = v, emb.name
    db.commit()
    return doc


def stale_documents(db: Session) -> list[int]:
    """Documents that the active embedding model cannot search yet, e.g. after switching models."""
    return list(db.scalars(select(DocumentChunk.document_id).where(
        DocumentChunk.embedding_model != get_embedder().name).distinct().order_by(DocumentChunk.document_id)))


def seed_knowledge_base(db: Session, directory: Path | None = None) -> list[str]:
    directory = directory or get_settings().knowledge_dir
    added = []
    for path in sorted(directory.rglob("*")):
        if path.suffix.lower() not in ALLOWED_EXT or not path.is_file() or path.name.lower() == "readme.md":
            continue
        content = path.read_bytes()
        if db.scalar(select(KnowledgeDocument.id).where(KnowledgeDocument.sha256 == hashlib.sha256(content).hexdigest())):
            continue
        try:
            doc = ingest_document(db, content=content, filename=path.name, source_type="documentation")
            added.append(doc.title)
        except KnowledgeError as exc:
            logger.warning("skipping %s: %s", path.name, exc)
    return added


def serialize_document(d: KnowledgeDocument) -> dict[str, Any]:
    return {"id": d.id, "title": d.title, "source_type": d.source_type, "source_url": d.source_url,
            "filename": d.filename, "sha256": d.sha256, "tags": d.tags, "status": d.status, "n_chunks": d.n_chunks,
            "injection_flags": d.injection_flags, "char_count": d.char_count, "created_at": d.created_at.isoformat()}
