"""Recon Hub API."""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from ..recon import (
    dns_recon, dorks, favicon, github, hibp,
    rdap, subdomains, tech_stack, username,
)

router = APIRouter()


class TargetIn(BaseModel):
    target: str


class GitHubLeakIn(BaseModel):
    query: str
    max_results: int = 30


@router.post("/recon/subdomains")
async def recon_subdomains(req: TargetIn) -> dict:
    return await subdomains.enumerate_subdomains(req.target)


@router.post("/recon/dns")
async def recon_dns(req: TargetIn) -> dict:
    return await dns_recon.query_dns(req.target)


@router.post("/recon/rdap")
async def recon_rdap(req: TargetIn) -> dict:
    return await rdap.lookup(req.target)


@router.post("/recon/hibp")
async def recon_hibp(req: TargetIn) -> dict:
    return await hibp.check_email(req.target)


@router.post("/recon/username")
async def recon_username(req: TargetIn) -> dict:
    return await username.check_username(req.target)


@router.post("/recon/github/user")
async def recon_github_user(req: TargetIn) -> dict:
    return await github.lookup_user(req.target)


@router.post("/recon/github/leaks")
async def recon_github_leaks(req: GitHubLeakIn) -> dict:
    return await github.search_leaks(req.query, max_results=req.max_results)


@router.get("/recon/github/leak-templates")
async def recon_github_templates() -> dict:
    return {"templates": github.LEAK_QUERY_TEMPLATES}


@router.post("/recon/tech")
async def recon_tech(req: TargetIn) -> dict:
    return await tech_stack.fingerprint(req.target)


@router.post("/recon/favicon")
async def recon_favicon(req: TargetIn) -> dict:
    return await favicon.hash_favicon(req.target)


@router.post("/recon/dorks")
async def recon_dorks(req: TargetIn) -> dict:
    return dorks.build(req.target)
