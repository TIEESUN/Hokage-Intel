"""
Domain squatting detector.

Generates typosquat candidates with our own permutation engine, checks which
actually resolve via DNS, and checks whether any have certificates (crt.sh) —
strong signal of an active phishing setup.

Risk tiers per candidate:
  - "critical" : resolves AND has cert
  - "high"     : resolves
  - "medium"   : has cert (registered, not yet pointed)
  - "info"     : neither (just a possible typo, not registered yet)

The permutation engine implements the standard squatting techniques used by
dnstwist and similar tools, but with zero external dependencies — pure stdlib.
Techniques implemented: addition, omission, substitution, transposition,
homoglyph, bitsquatting, repetition, hyphenation, vowel swap, TLD swap.
"""
from __future__ import annotations

import asyncio
import socket

from ..db import transaction
from ..enrichment.crtsh import CrtShBackend
from ..utils.timing import now_iso, sha256_id


# Keyboard-adjacent chars (QWERTY) — used for substitution
_KEYBOARD = {
    "a": "qwsz",   "b": "vghn",   "c": "xdfv",   "d": "serfcx",
    "e": "wsdr",   "f": "drgvc",  "g": "ftyhbv", "h": "gyujnb",
    "i": "ujko",   "j": "huikmn", "k": "jiolm",  "l": "kop",
    "m": "njk",    "n": "bhjm",   "o": "iklp",   "p": "ol",
    "q": "wa",     "r": "edft",   "s": "awedxz", "t": "rfgy",
    "u": "yhji",   "v": "cfgb",   "w": "qase",   "x": "zsdc",
    "y": "tghu",   "z": "asx",
    "0": "9o",     "1": "2q",     "2": "13qw",   "3": "24we",
    "4": "35er",   "5": "46rt",   "6": "57ty",   "7": "68yu",
    "8": "79ui",   "9": "80io",
}

# ASCII-only homoglyphs (numbers/letters that look alike). Conservative on
# purpose — we skip Unicode lookalikes because most resolvers IDN-encode
# them and they FP heavily.
_HOMOGLYPHS = {
    "a": ["4"], "b": ["8"],  "e": ["3"], "g": ["9", "q"],
    "i": ["1", "l"], "l": ["1", "i"], "o": ["0"], "s": ["5"],
    "z": ["2"], "0": ["o"],  "1": ["i", "l"], "5": ["s"],
}

_VOWELS = "aeiou"

# Common alt-TLDs squatters use
_ALT_TLDS = [
    "com", "net", "org", "co", "io", "info", "biz", "us",
    "online", "site", "shop", "xyz", "top", "club", "store",
    "support", "live", "icu", "vip", "cc", "tv", "me",
]


def _split(domain: str) -> tuple[str, str]:
    parts = domain.split(".")
    if len(parts) < 2:
        return domain, ""
    return ".".join(parts[:-1]), parts[-1]


def _addition(name: str) -> set[str]:
    out = set()
    chars = "abcdefghijklmnopqrstuvwxyz0123456789-"
    for c in chars:
        out.add(name + c)
        out.add(c + name)
    return out


def _omission(name: str) -> set[str]:
    return {name[:i] + name[i + 1:] for i in range(len(name)) if len(name) > 3}


def _substitution(name: str) -> set[str]:
    out = set()
    for i, ch in enumerate(name):
        for k in _KEYBOARD.get(ch.lower(), ""):
            out.add(name[:i] + k + name[i + 1:])
    return out


def _transposition(name: str) -> set[str]:
    out = set()
    for i in range(len(name) - 1):
        out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])
    return out


def _homoglyph(name: str) -> set[str]:
    out = set()
    for i, ch in enumerate(name):
        for h in _HOMOGLYPHS.get(ch.lower(), []):
            out.add(name[:i] + h + name[i + 1:])
    return out


def _bitsquatting(name: str) -> set[str]:
    out = set()
    masks = [1, 2, 4, 8, 16, 32, 64, 128]
    for i, ch in enumerate(name):
        for m in masks:
            flipped = chr(ord(ch) ^ m)
            if flipped.isalnum() or flipped == "-":
                out.add(name[:i] + flipped + name[i + 1:])
    return out


def _repetition(name: str) -> set[str]:
    return {name[:i] + name[i] + name[i:] for i in range(len(name))}


def _hyphenation(name: str) -> set[str]:
    return {name[:i] + "-" + name[i:] for i in range(1, len(name)) if name[i - 1] != "-"}


def _vowel_swap(name: str) -> set[str]:
    out = set()
    for i, ch in enumerate(name):
        if ch.lower() in _VOWELS:
            for v in _VOWELS:
                if v != ch.lower():
                    out.add(name[:i] + v + name[i + 1:])
    return out


def _generate_candidates(target: str, max_count: int) -> list[str]:
    """Generate typosquat candidates for a domain."""
    base, tld = _split(target.lower())
    if not base:
        return []

    seeds: set[str] = set()
    seeds |= _addition(base)
    seeds |= _omission(base)
    seeds |= _substitution(base)
    seeds |= _transposition(base)
    seeds |= _homoglyph(base)
    seeds |= _bitsquatting(base)
    seeds |= _repetition(base)
    seeds |= _hyphenation(base)
    seeds |= _vowel_swap(base)

    seeds = {
        s for s in seeds
        if s and s != base and len(s) >= 2
        and all(c.isalnum() or c in ".-" for c in s)
        and not s.startswith("-") and not s.endswith("-")
    }

    out: list[str] = []
    seen: set[str] = set()
    for s in seeds:
        candidate = f"{s}.{tld}" if tld else s
        if candidate not in seen and candidate != target:
            seen.add(candidate)
            out.append(candidate)

    if tld:
        for alt in _ALT_TLDS:
            if alt != tld:
                candidate = f"{base}.{alt}"
                if candidate not in seen:
                    seen.add(candidate)
                    out.append(candidate)

    return out[:max_count]


async def scan(target: str, max_candidates: int = 60) -> dict:
    target = (target or "").strip().lower()
    if not target or "." not in target:
        return {"ok": False, "error": "Invalid domain.", "target": target}

    candidates = _generate_candidates(target, max_candidates)
    if not candidates:
        return {
            "ok": False, "error": "Could not generate typosquat candidates.",
            "target": target,
        }

    sem = asyncio.Semaphore(20)

    async def _resolve(domain: str):
        async with sem:
            try:
                loop = asyncio.get_running_loop()
                ips = await loop.run_in_executor(
                    None, lambda: list({i[4][0] for i in socket.getaddrinfo(domain, None)})
                )
                return domain, ips
            except (socket.gaierror, OSError, UnicodeError):
                return domain, []

    resolution_results = await asyncio.gather(*[_resolve(d) for d in candidates])
    resolved_map = {d: ips for d, ips in resolution_results}

    crtsh = CrtShBackend()
    cert_seen: dict[str, bool] = {}

    async def _has_cert(domain: str) -> tuple[str, bool]:
        if not resolved_map.get(domain):
            return domain, False
        try:
            res = await crtsh.enrich("domain", domain)
            count = (res.data or {}).get("cert_count", 0)
            return domain, bool(count)
        except Exception:
            return domain, False

    cert_results = await asyncio.gather(*[_has_cert(d) for d in candidates])
    for d, has in cert_results:
        cert_seen[d] = has

    items = []
    ts = now_iso()
    with transaction() as conn:
        for d in candidates:
            ips = resolved_map.get(d, [])
            has_cert = cert_seen.get(d, False)
            if ips and has_cert:
                risk = "critical"
            elif ips:
                risk = "high"
            elif has_cert:
                risk = "medium"
            else:
                risk = "info"
            items.append({
                "candidate": d,
                "resolved": bool(ips),
                "ips": ips,
                "cert_seen": has_cert,
                "risk": risk,
            })
            sid = sha256_id("squat", target, d, ts)[:32]
            conn.execute(
                """
                INSERT INTO squat_checks
                  (id, target, candidate, resolved, cert_seen, risk, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sid, target, d, 1 if ips else 0, 1 if has_cert else 0, risk, ts),
            )

    items.sort(
        key=lambda x: (
            {"critical": 0, "high": 1, "medium": 2, "info": 3}[x["risk"]],
            x["candidate"],
        )
    )

    counts = {
        "critical": sum(1 for i in items if i["risk"] == "critical"),
        "high": sum(1 for i in items if i["risk"] == "high"),
        "medium": sum(1 for i in items if i["risk"] == "medium"),
        "info": sum(1 for i in items if i["risk"] == "info"),
    }

    return {
        "ok": True,
        "target": target,
        "checked_at": ts,
        "candidates_total": len(candidates),
        "items": items,
        "counts": counts,
    }
