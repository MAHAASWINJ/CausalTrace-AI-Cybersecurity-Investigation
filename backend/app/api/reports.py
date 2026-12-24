from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import require_analyst, require_viewer
from app.models import Investigation, InvestigationReport, User
from app.services.audit_service import audit
from app.services.report_service import generate_report

router = APIRouter(tags=["reports"])


def _ser(r: InvestigationReport) -> dict:
    return {"id": r.id, "investigation_id": r.investigation_id, "title": r.title, "file_name": r.file_name,
            "sha256": r.sha256, "size_bytes": r.size_bytes, "generated_by": r.generated_by,
            "content_summary": r.content_summary, "created_at": r.created_at.isoformat(),
            "download_url": f"/api/v1/reports/{r.id}/download"}


@router.post("/investigations/{inv_id}/reports", status_code=status.HTTP_201_CREATED)
def create_report(inv_id: int, request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    inv = db.get(Investigation, inv_id)
    if not inv:
        raise HTTPException(404, "Investigation not found")
    rep = generate_report(db, inv, user)
    audit(db, "report.generate", user_id=user.id, request=request, resource_type="report", resource_id=rep.id,
          details={"investigation_id": inv_id, "sha256": rep.sha256})
    return _ser(rep)


@router.get("/reports")
def list_reports(investigation_id: int | None = None, _: User = Depends(require_viewer),
                 db: Session = Depends(get_db)) -> list[dict]:
    stmt = select(InvestigationReport).order_by(InvestigationReport.id.desc())
    if investigation_id:
        stmt = stmt.where(InvestigationReport.investigation_id == investigation_id)
    return [_ser(r) for r in db.scalars(stmt.limit(200))]


@router.get("/reports/{report_id}/download")
def download(report_id: int, request: Request, user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    r = db.get(InvestigationReport, report_id)
    if not r:
        raise HTTPException(404, "Report not found")
    base = get_settings().report_dir.resolve()
    path = (base / r.file_name).resolve()
    if base not in path.parents or not path.is_file():  # path-traversal guard
        raise HTTPException(404, "Report file missing")
    audit(db, "report.download", user_id=user.id, request=request, resource_type="report", resource_id=r.id)
    return FileResponse(path, media_type="application/pdf", filename=r.file_name,
                        headers={"X-Content-SHA256": r.sha256})
