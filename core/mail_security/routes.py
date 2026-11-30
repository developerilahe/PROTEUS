"""Authenticated API for on-demand email configuration audits."""

from threading import BoundedSemaphore
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field, StringConstraints, model_validator

from auth.deps import require_csrf, require_trusted_origin

from .audit import MAX_SELECTORS, audit_domain, audit_inputs
from .models import MailAuditResult

MAIL_AUDIT_PATH = "/api/mail-shield/audit"
router = APIRouter(tags=["mail-shield"])
_audit_slots = BoundedSemaphore(4)
Selector = Annotated[str, StringConstraints(min_length=1, max_length=253)]


class MailAuditRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    selectors: tuple[Selector, ...] = Field(default=(), max_length=MAX_SELECTORS)

    @model_validator(mode="after")
    def validate_dns_names(self):
        self.domain, self.selectors = audit_inputs(self.domain, self.selectors)
        return self


@router.post(MAIL_AUDIT_PATH, dependencies=[Depends(require_trusted_origin), Depends(require_csrf)])
def create_audit(request: MailAuditRequest, response: Response) -> MailAuditResult:
    if not _audit_slots.acquire(blocking=False):
        raise HTTPException(429, "Mail Shield is busy. Try again shortly.", headers={"Retry-After": "5"})
    try:
        response.headers["Cache-Control"] = "no-store"
        return audit_domain(request.domain, request.selectors)
    finally:
        _audit_slots.release()
