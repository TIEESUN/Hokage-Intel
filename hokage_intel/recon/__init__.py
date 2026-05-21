"""
Recon Hub — 10 OSINT sub-tools.

Each module exports a single async function returning a dict with:
  {ok, target, items|data, count, checked_at, [error]}

So the API and frontend can render them uniformly.
"""
