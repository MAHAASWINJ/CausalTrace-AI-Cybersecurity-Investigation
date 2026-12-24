"""Append-only audit trail for security-relevant actions."""
from __future__ import annotations

import logging
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog

logger = logging.getLogger("causaltrace.audit")


def client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    return request.client.host


def audit(
    db: Session,
    action: str,
    *,
    user_id: int | None = None,
    request: Request | None = None,
    resource_type: str | None = None,
    resource_id: Any = None,
    status: str = "success",
    details: dict | None = None,
    message: str | None = None,
    commit: bool = True,
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        status=status,
        details=details or {},
        ip_address=client_ip(request),
        user_agent=(request.headers.get("user-agent", "")[:255] if request else None),
        message=message,
    )
    db.add(entry)
    if commit:
        db.commit()
    logger.info("audit action=%s user=%s resource=%s:%s status=%s", action, user_id, resource_type, resource_id, status)
    return entry
