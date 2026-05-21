"""
Small endpoints that expose the Admiralty System (NATO 6×6 evidence grading)
to the UI so it can render hover tooltips and a Help legend modal.

  GET /api/admiralty/legend     — full reliability + credibility tables
  GET /api/admiralty/grade      — compute grade for ?ioc_type=&source=
"""
from __future__ import annotations

from fastapi import APIRouter, Query

from ..utils.admiralty import grade, legend

router = APIRouter()


@router.get("/admiralty/legend")
async def admiralty_legend() -> dict:
    """Return the full Admiralty System reference tables for UI legend."""
    return legend()


@router.get("/admiralty/grade")
async def admiralty_grade(
    ioc_type: str = Query("", description="IOC type (ip / domain / sha256 / etc)"),
    source: str = Query("", description="Source name to grade"),
) -> dict:
    """Compute the Admiralty grade for an artifact + source combination.
    Exposed for ad-hoc lookups; the actor & stealer browse endpoints already
    include this on every IOC row."""
    return grade(ioc_type=ioc_type or None, source=source or None)
