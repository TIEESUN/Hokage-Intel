#!/usr/bin/env python3
"""
Comprehensive smoke test for Hokage Intel.

Runs every page, every read-only API endpoint, and a handful of representative
workflows. Used as the pre-ship gate before tarballing.

Exit code 0 = all pass, 1 = anything failed.

Usage:
    python -m scripts.smoke
"""
from __future__ import annotations

import re
import sys
import json

# Make the package importable when running this directly
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient

# Lazy-import the app so we can clean DB first
import shutil
DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
for f in ("platform.db", "platform.db-wal", "platform.db-shm"):
    p = os.path.join(DATA_DIR, f)
    if os.path.exists(p): os.remove(p)

from hokage_intel.app import app
from hokage_intel.db import transaction
from hokage_intel.utils.timing import now_iso

PASS = "\033[32m✓\033[0m"
FAIL = "\033[31m✗\033[0m"
WARN = "\033[33m⚠\033[0m"

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    icon = PASS if ok else FAIL
    print(f"  {icon}  {name}" + (f"  ({detail})" if detail else ""))
    if not ok:
        failures.append(f"{name}: {detail}")


def section(title: str) -> None:
    print(f"\n── {title} ──")


def main() -> int:
    with TestClient(app) as client:
        # =====================================================
        section("All pages render")
        # =====================================================
        pages = [
            "/", "/feeds", "/iocs", "/enrich", "/cert", "/recon",
            "/actors", "/extras", "/campaigns", "/sources",
            "/settings", "/stealers", "/c2", "/cves",
            "/actors/test_id", "/campaigns/test_id", "/stealers/win.lumma",
        ]
        for p in pages:
            r = client.get(p)
            check(p, r.status_code == 200, f"HTTP {r.status_code}")
        # /ai must be gone
        r = client.get("/ai")
        check("/ai (must 404)", r.status_code == 404, f"HTTP {r.status_code}")
        # /alerts must be gone
        r = client.get("/alerts")
        check("/alerts (must 404)", r.status_code == 404, f"HTTP {r.status_code}")

        # =====================================================
        section("Core API GETs (read-only)")
        # =====================================================
        api_paths = [
            "/api/feeds", "/api/iocs", "/api/sources", "/api/actors",
            "/api/stealers", "/api/campaigns",
            "/api/keys", "/api/enrich/tools",
            "/api/ai/providers", "/api/ai/config",
            "/api/admiralty/legend",
            "/api/admiralty/grade?source=mitre-attack&ioc_type=sha256",
            "/api/recon/github/leak-templates",
            "/api/c2",
            "/api/c2/stats",
        ]
        for path in api_paths:
            r = client.get(path)
            check(path, r.status_code == 200, f"HTTP {r.status_code}")

        # =====================================================
        section("Seed data present")
        # =====================================================
        sources = client.get("/api/sources").json().get("items", [])
        check("RSS sources seeded", len(sources) >= 30, f"{len(sources)} total")
        rss = [s for s in sources if s["type"] == "rss"]
        tg  = [s for s in sources if s["type"] == "telegram"]
        check("RSS source count >= 25", len(rss) >= 25, f"{len(rss)} RSS")
        check("Telegram channels seeded", len(tg) >= 5, f"{len(tg)} channels")

        stealers = client.get("/api/stealers").json().get("items", [])
        check("Stealer families seeded", len(stealers) >= 24, f"{len(stealers)} families")

        providers = client.get("/api/ai/providers").json().get("providers", [])
        check("AI providers catalogue", len(providers) == 8, f"{len(providers)} providers")
        names = {p["name"] for p in providers}
        for n in ("anthropic", "openai", "gemini", "groq", "xai", "openrouter", "ollama", "custom"):
            check(f"AI provider '{n}' in catalogue", n in names)

        # =====================================================
        section("Admiralty grading (artifact-aware)")
        # =====================================================
        cases = [
            ("mitre-attack", "ipv4",   "D4"),  # IP baseline caps at D
            ("mitre-attack", "sha256", "B2"),  # hash baseline B2
            ("alienvault_otx", "sha256", "C2"),  # OTX drags B2 to C2
            ("alienvault_otx", "ipv4",   "D4"),  # IP still D
            ("mitre-attack", "cve",    "A1"),
        ]
        for src, t, expected in cases:
            r = client.get(f"/api/admiralty/grade?source={src}&ioc_type={t}").json()
            check(f"{src}+{t} → {expected}", r.get("code") == expected, f"got {r.get('code')}")

        # =====================================================
        section("Diamond Model rhombus rendering")
        # =====================================================
        with transaction() as conn:
            conn.execute("""INSERT OR REPLACE INTO threat_actors
                (id, name, aliases, origin_country, suspected_origin, motivation,
                 first_seen, last_seen, target_sectors, target_countries, ttps, software,
                 description, external_refs, source_dataset, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("test_apt", "TestAPT",
                 json.dumps(["FancyTester"]), "RU", "", json.dumps(["Espionage"]),
                 "", "", json.dumps(["Defense"]), json.dumps(["US"]),
                 "[]", "[]",
                 "This group exploited CVE-2017-0144 and CVE-2021-44228 in targeted attacks.",
                 "[]", "mitre-attack", now_iso()))
        page = client.get("/actors/test_apt").text
        check("rhombus container",     "diamond-wrap" in page)
        check("N vertex",              "vx-n" in page)
        check("E vertex",              "vx-e" in page)
        check("S vertex",              "vx-s" in page)
        check("W vertex",              "vx-w" in page)
        check("SVG perimeter",         'class="diamond-edges"' in page)
        check("central event marker",  "diamond-center" in page)
        check("mobile fallback CSS",   "@media (max-width: 760px)" in page)

        # =====================================================
        section("CVE extraction from actor description")
        # =====================================================
        # The API must return the description verbatim; the JS regex on the page
        # extracts the CVEs at render time. We verify (a) the data flows through
        # the API and (b) the rendering code includes the regex on description.
        api = client.get("/api/actors/test_apt").json()
        desc = api.get("description", "")
        cves_in_desc = re.findall(r"CVE-\d{4}-\d{4,7}", desc)
        check("API surfaces description verbatim",
              len(cves_in_desc) == 2,
              f"found {cves_in_desc}")
        check("Page regex scans a.description",
              "a.description ||" in page,
              "description-scan code path absent")

        # =====================================================
        section("Pivot Matrix (dynamic, per-IOC)")
        # =====================================================
        # Clean IOC = should still produce some baseline pivots
        r = client.post("/api/enrich/pivots", json={
            "type": "ip", "value": "8.8.8.8",
            "results": [{"tool": "VirusTotal", "status": "ok",
                         "data": {"malicious": 0, "asn": 15169, "country": "US"}}]
        }).json()
        check("clean IP yields pivots", len(r["pivots"]) >= 1, f"{len(r['pivots'])} pivots")

        # VT-flagged + Feodo = should produce critical + high severity pivots
        r2 = client.post("/api/enrich/pivots", json={
            "type": "ip", "value": "185.220.101.50",
            "results": [
                {"tool": "VirusTotal", "status": "ok", "data": {"malicious": 8}},
                {"tool": "Feodo Tracker", "status": "ok", "data": {}},
            ],
        }).json()
        sevs = [p["severity"] for p in r2["pivots"]]
        check("malicious IP produces critical", "critical" in sevs, f"sevs={sevs}")
        check("pivots differ from clean IP",
              [p["label"] for p in r["pivots"]] != [p["label"] for p in r2["pivots"]])

        # =====================================================
        section("Pivots tab (fingerprints + related artifacts)")
        # =====================================================
        r = client.post("/api/enrich/pivots-tab", json={
            "type": "domain", "value": "evil.example.com",
            "results": [
                {"tool": "crt.sh", "status": "ok", "data": {
                    "certs": [{"serial": "abc123", "common_name": "evil.example.com"}],
                    "unique_sans": ["evil.example.com", "alt.evil.example.com", "also-evil.com"],
                    "unique_issuers": ["Lets Encrypt R3"],
                }},
                {"tool": "URLscan", "status": "ok", "data": {
                    "results": [{"domain": "redirect.evil.example.com", "ip": "1.2.3.4"}],
                }},
                {"tool": "VirusTotal", "status": "ok", "data": {
                    "malicious": 5, "asn": 200052, "as_owner": "Test Hosting",
                }},
            ],
        }).json()
        check("pivots-tab returns rows", len(r.get("pivots", [])) >= 5,
              f"got {len(r.get('pivots', []))}")
        kinds = {p["kind"] for p in r.get("pivots", [])}
        check("includes cert SANs", "cert_san" in kinds, f"kinds={kinds}")
        check("includes cert issuer", "cert_issuer" in kinds)
        check("includes related host from URLscan", "related_host" in kinds)
        check("includes related IP from URLscan", "related_ip" in kinds)
        check("includes ASN row", "asn" in kinds)
        check("group_counts present",
              isinstance(r.get("group_counts"), dict) and len(r["group_counts"]) >= 1)
        check("limitations note present",
              isinstance(r.get("limitations"), list) and len(r["limitations"]) >= 1)
        # Each SAN should have a pivot_url to /enrich
        sans = [p for p in r["pivots"] if p["kind"] == "cert_san"]
        check("each SAN has pivot_url",
              all(p.get("pivot_url") for p in sans),
              f"SANs={[p.get('fingerprint') for p in sans]}")
        # Empty results case
        r_empty = client.post("/api/enrich/pivots-tab", json={
            "type": "ip", "value": "8.8.8.8", "results": [],
        }).json()
        check("empty results → empty pivots list",
              len(r_empty.get("pivots", [])) == 0)

        # =====================================================
        section("C2 Listing aggregation + dedupe")
        # =====================================================
        # Seed two sources pointing at the same C2 host:port to verify
        # the aggregator merges them and lists both sources.
        from hokage_intel.utils.timing import sha256_id
        with transaction() as conn:
            # Ensure a malware family exists so JOIN populates the name
            conn.execute(
                "INSERT OR IGNORE INTO malware_families (id, common_name, source_dataset, updated_at) VALUES (?, ?, ?, ?)",
                ("win.lumma_test", "LummaTest", "smoke", now_iso()),
            )
            # ThreatFox-source row with ip:port format
            conn.execute(
                """INSERT OR IGNORE INTO stealer_iocs
                   (id, family_id, indicator, indicator_type, source, source_ref,
                    confidence, first_seen, last_seen, ingested_at)
                   VALUES (?, ?, ?, 'ip', 'threatfox', NULL, 80, ?, ?, ?)""",
                (sha256_id("stealer_ioc", "win.lumma_test", "9.9.9.9:8080", "ip", "threatfox")[:32],
                 "win.lumma_test", "9.9.9.9:8080", "2026-05-01", "2026-05-15", now_iso()),
            )
            # Maltrail-source row for SAME ip+port
            conn.execute(
                """INSERT OR IGNORE INTO stealer_iocs
                   (id, family_id, indicator, indicator_type, source, source_ref,
                    confidence, first_seen, last_seen, ingested_at)
                   VALUES (?, ?, ?, 'ip', 'maltrail', NULL, 60, ?, ?, ?)""",
                (sha256_id("stealer_ioc", "win.lumma_test", "9.9.9.9:8080", "ip", "maltrail")[:32],
                 "win.lumma_test", "9.9.9.9:8080", "2026-04-01", "2026-05-10", now_iso()),
            )
            # Different host from a different source
            conn.execute(
                """INSERT OR IGNORE INTO stealer_iocs
                   (id, family_id, indicator, indicator_type, source, source_ref,
                    confidence, first_seen, last_seen, ingested_at)
                   VALUES (?, ?, ?, 'ip', 'threatfox', NULL, 70, ?, ?, ?)""",
                (sha256_id("stealer_ioc", "win.lumma_test", "10.10.10.10:443", "ip", "threatfox")[:32],
                 "win.lumma_test", "10.10.10.10:443", "2026-05-12", "2026-05-15", now_iso()),
            )

        r = client.get("/api/c2?q=9.9.9.9").json()
        check("C2 search finds seeded IP", r["total"] >= 1, f"total={r['total']}")
        merged = next((x for x in r["items"] if x["host"] == "9.9.9.9"), None)
        check("merged row found", merged is not None)
        if merged:
            check("two sources merged on same host:port",
                  set(merged.get("sources", [])) >= {"threatfox", "maltrail"},
                  f"sources={merged.get('sources')}")
            check("port preserved", merged.get("port") == 8080, f"port={merged.get('port')}")
            check("malware name resolved via family JOIN",
                  merged.get("malware") == "LummaTest",
                  f"malware={merged.get('malware')!r}")
            check("earliest first_seen kept", merged.get("first_seen") == "2026-04-01",
                  f"first_seen={merged.get('first_seen')!r}")
            check("latest last_seen kept", merged.get("last_seen") == "2026-05-15",
                  f"last_seen={merged.get('last_seen')!r}")
            check("Admiralty graded as D-level (IP baseline)",
                  (merged.get("admiralty", {}).get("reliability") or "") == "D",
                  f"reliability={merged.get('admiralty', {}).get('reliability')}")

        r2 = client.get("/api/c2?source=threatfox").json()
        all_have_threatfox = all("threatfox" in (it.get("sources") or []) for it in r2["items"])
        check("source filter restricts results", all_have_threatfox,
              f"items={len(r2['items'])}")

        s = client.get("/api/c2/stats").json()
        check("stats endpoint returns total", isinstance(s.get("total"), int))
        check("stats has by_source breakdown", isinstance(s.get("by_source"), dict))

        # ---- c2_inventory bulk-ingest path -------------------
        # The root cause of "only 7 entries": bulk-imported C2 data wasn't
        # being persisted anywhere, so the page only saw stealer_iocs +
        # actor_iocs + a per-process Feodo cache. Seed c2_inventory directly
        # and prove it flows through /api/c2.
        with transaction() as conn:
            conn.execute(
                """INSERT OR IGNORE INTO c2_inventory
                   (id, host, port, hostname, malware, country, asn, asn_name,
                    source, source_ref, confidence, first_seen, last_seen, ingested_at)
                   VALUES (?, ?, ?, NULL, ?, ?, ?, ?, 'threatfox_bulk',
                           'https://threatfox.abuse.ch/ioc/999/', 80,
                           '2026-05-10', '2026-05-15', ?)""",
                (sha256_id("c2", "203.0.113.42", "443", "threatfox_bulk")[:32],
                 "203.0.113.42", 443, "AsyncRAT", "RU", 12345, "Test ASN", now_iso()),
            )
            conn.execute(
                """INSERT OR IGNORE INTO c2_inventory
                   (id, host, port, hostname, malware, country, asn, asn_name,
                    source, source_ref, confidence, first_seen, last_seen, ingested_at)
                   VALUES (?, ?, ?, NULL, ?, ?, NULL, NULL, 'feodo_tracker',
                           'https://feodotracker.abuse.ch/browse/host/198.51.100.7/',
                           NULL, '2026-05-01', '2026-05-15', ?)""",
                (sha256_id("c2", "198.51.100.7", "8443", "feodo_tracker")[:32],
                 "198.51.100.7", 8443, "Emotet", "DE", now_iso()),
            )

        r_inv = client.get("/api/c2?q=203.0.113.42").json()
        check("c2_inventory ThreatFox row surfaces in /api/c2",
              r_inv["total"] >= 1, f"total={r_inv['total']}")
        if r_inv["items"]:
            row = r_inv["items"][0]
            check("ThreatFox bulk row has port", row.get("port") == 443)
            check("ThreatFox bulk row has malware", row.get("malware") == "AsyncRAT")
            check("ThreatFox bulk row has country", row.get("country") == "RU")
            check("ThreatFox bulk row has hosting/ASN name",
                  row.get("hosting") == "Test ASN")
            check("source flagged as threatfox_bulk",
                  "threatfox_bulk" in (row.get("sources") or []),
                  f"sources={row.get('sources')}")

        r_feodo = client.get("/api/c2?q=198.51.100.7").json()
        check("c2_inventory Feodo row surfaces in /api/c2",
              r_feodo["total"] >= 1)

        # Refresh endpoints exist and return graceful no-key error
        # (without a real abuse.ch key in CI we just confirm the endpoint
        # is wired and handles the no-key case cleanly)
        r_tf = client.post("/api/c2/refresh/threatfox?days=7").json()
        check("threatfox refresh endpoint wired",
              "configured" in r_tf and "rows_fetched" in r_tf)
        check("threatfox refresh no-key error is graceful",
              r_tf.get("configured") is False and "abuse.ch" in (r_tf.get("error") or ""))

        # Feodo refresh hits the live blocklist URL — in CI we can't actually
        # fetch it. We just confirm the endpoint exists and returns the right
        # shape regardless of network result.
        r_fd = client.post("/api/c2/refresh/feodo").json()
        check("feodo refresh endpoint wired",
              "rows_fetched" in r_fd and "source" in r_fd,
              f"keys={list(r_fd.keys())}")

        # =====================================================
        section("Campaign Generator (LLM-mocked)")
        # =====================================================
        from unittest.mock import patch

        # Autocomplete for actors should return what's in our DB
        r_ac = client.get("/api/campaigns/generate/autocomplete?mode=actor&q=test").json()
        check("autocomplete returns items list", "items" in r_ac)
        check("autocomplete finds seeded test actor",
              any(it.get("value") == "TestAPT" for it in r_ac.get("items", [])),
              f"items={[it.get('value') for it in r_ac.get('items', [])]}")

        # Country autocomplete works without DB data
        r_c = client.get("/api/campaigns/generate/autocomplete?mode=country&q=united").json()
        check("country autocomplete returns items",
              any("United" in it.get("value", "") for it in r_c.get("items", [])))

        # Generate without a configured LLM should return a clean error
        r_no_llm = client.post("/api/campaigns/generate", json={
            "mode": "actor", "query": "Lazarus",
        }).json()
        check("no-LLM error is graceful",
              r_no_llm.get("ok") is False and "AI provider" in (r_no_llm.get("error") or ""),
              f"error={r_no_llm.get('error')!r}")

        # With a configured AI provider + mocked LLM response, should produce proposals
        # Skip this whole sub-section if litellm isn't installed in the test env
        try:
            import litellm as _litellm  # noqa: F401
            litellm_available = True
        except ImportError:
            litellm_available = False
            print("  \033[33m⚠\033[0m  litellm not installed — skipping LLM-mocked proposal tests")

        if litellm_available:
            client.post("/api/ai/config", json={"provider": "gemini", "key": "fake-test-key"})

            async def fake_llm(**kwargs):
                class Msg:
                    content = '''[
                      {
                        "name": "Operation TestPivot",
                        "description": "A test campaign.",
                        "attribution": "TestAPT",
                        "target_sectors": ["Defense"],
                        "target_countries": ["United States"],
                        "date_window": "2024-2025",
                        "malware_families": [],
                        "confidence": "high",
                        "sources_cited": ["https://example.com/report"]
                      },
                      {
                        "name": "Operation Second",
                        "description": "Another test campaign.",
                        "attribution": "Unknown",
                        "target_sectors": ["Finance"],
                        "target_countries": ["United Kingdom"],
                        "date_window": "2025",
                        "malware_families": [],
                        "confidence": "medium",
                        "sources_cited": []
                      }
                    ]'''
                class Choice:
                    message = Msg()
                class Resp:
                    choices = [Choice()]
                return Resp()

            with patch("litellm.acompletion", new=fake_llm):
                r_gen = client.post("/api/campaigns/generate", json={
                    "mode": "actor", "query": "TestAPT",
                }).json()
            check("generate ok with mocked LLM", r_gen.get("ok"), f"resp={r_gen}")
            proposals = r_gen.get("proposals", [])
            check("generate returns 2 proposals", len(proposals) == 2)
            if len(proposals) >= 1:
                first = proposals[0]
                check("proposal has name", first.get("name") == "Operation TestPivot")
                check("proposal attribution echoes input", first.get("attribution") == "TestAPT")
                check("proposal actor_id resolved from name", first.get("actor_id") == "test_apt",
                      f"actor_id={first.get('actor_id')!r}")

            # Accept one proposal — should create a real campaign row
            if proposals:
                r_acc = client.post("/api/campaigns/generate/accept", json={
                    "proposal": proposals[0]
                }).json()
                check("accept returns campaign id", r_acc.get("ok") and r_acc.get("id"))
                camp_id = r_acc.get("id")
                r_cmp = client.get(f"/api/campaigns/{camp_id}").json()
                check("created campaign retrievable",
                      r_cmp.get("name") == "Operation TestPivot",
                      f"got={r_cmp.get('name')!r}")
                check("attribution preserved",
                      r_cmp.get("attribution") == "TestAPT")

            client.delete("/api/ai/config")  # cleanup

        # Invalid mode (works regardless of litellm)
        r_bad = client.post("/api/campaigns/generate", json={
            "mode": "nonsense", "query": "x",
        }).json()
        check("invalid mode rejected", r_bad.get("ok") is False)

        # =====================================================
        section("OTX SSE streaming (the network-error fix)")
        # =====================================================
        # The stream should respond with SSE content-type and yield a clean
        # 'error' event when no API key is configured (rather than hanging).
        r_stream = client.get("/api/actors/import/otx-iocs/stream?max_actors=1")
        check("SSE endpoint returns 200", r_stream.status_code == 200)
        check("SSE content-type is event-stream",
              "text/event-stream" in (r_stream.headers.get("content-type") or ""),
              f"content-type={r_stream.headers.get('content-type')!r}")
        check("SSE body contains the no-key error event",
              '"kind": "error"' in r_stream.text and "OTX API key" in r_stream.text)

        # =====================================================
        section("Maltrail auto-create + file discovery")
        # =====================================================
        # The user reported "0 IOCs imported across 0 actor file(s). 0 files
        # had no matching actor in DB." — meaning file discovery itself
        # failed. We now have a multi-tier fallback (contents-api → trees-api
        # → cache → hardcoded seed) and auto-create skeleton actors for
        # unmatched filenames. The unit test below mocks the file discovery
        # to return a known list and a known file body, then asserts:
        #   - auto-create produces a real actor row
        #   - the IOC gets attached to that actor
        from hokage_intel.actors import maltrail as mt_mod
        import asyncio

        # Wipe any existing maltrail seed in cache so the test is deterministic
        async def fake_list(): return ["apt_testautocreate.txt"], "github_contents_api"
        async def fake_fetch(filename, force_refresh=False):
            # Maltrail data lines are bare IPs/domains/URLs — no inline
            # `# comment` after them. References go on their own `# Reference:`
            # lines (parser captures those as source_ref for subsequent data).
            return (
                "# Copyright (c) test\n"
                "# Aliases: test-alpha, test-beta\n"
                "# Reference: https://example.com/test-report\n"
                "9.9.9.99\n"
                "test-c2.example.com\n"
                "http://malicious.test/payload\n"
            )

        from unittest.mock import patch
        with patch.object(mt_mod, "_list_apt_files", new=fake_list), \
             patch.object(mt_mod, "_fetch_apt_file", new=fake_fetch):
            stats = asyncio.get_event_loop().run_until_complete(
                mt_mod.import_maltrail_for_actors(auto_create=True)
            )

        check("discovery returned 1 file", stats["files_discovered"] == 1,
              f"discovered={stats['files_discovered']}")
        check("discovery_source recorded",
              stats.get("discovery_source") in
              ("github_contents_api", "github_trees_api", "cache", "stale_cache", "seed_list"),
              f"source={stats.get('discovery_source')!r}")
        check("auto-create kicked in for unmatched file",
              stats["files_auto_created"] >= 1,
              f"auto_created={stats['files_auto_created']}")
        check("at least 1 indicator imported", stats["indicators_total"] >= 1,
              f"total={stats['indicators_total']}")

        # Confirm the skeleton actor exists in DB
        actors_resp = client.get("/api/actors").json()
        names = [a["name"] for a in actors_resp.get("items", [])]
        check("auto-created actor visible in API",
              any("Testautocreate" in n or "TestAutoCreate" in n or "testautocreate" in n.lower() for n in names),
              f"names sample: {names[:10]}")

        # The actor's source_dataset must be 'maltrail' so future MITRE/Malpedia
        # runs can identify it as a skeleton
        from hokage_intel.db import get_db
        conn = get_db()
        skel = conn.execute(
            "SELECT source_dataset FROM threat_actors WHERE id = 'actor_testautocreate'"
        ).fetchone()
        check("skeleton actor marked source_dataset='maltrail'",
              skel is not None and skel["source_dataset"] == "maltrail",
              f"row={dict(skel) if skel else None}")

        # ---- Maltrail SSE streaming endpoint (per-file progress) ----
        # The blocking POST risks hitting browser fetch timeouts on the
        # 75-file walk; the SSE variant streams per-file events. Test the
        # endpoint by mocking the same fetch helpers we already mocked for
        # the auto-create test, so the SSE stream completes in milliseconds
        # instead of waiting on real GitHub.
        with patch.object(mt_mod, "_list_apt_files", new=fake_list), \
             patch.object(mt_mod, "_fetch_apt_file", new=fake_fetch):
            r_sse = client.get(
                "/api/actors/import/maltrail/stream?force_refresh=false"
            )
        check("Maltrail SSE endpoint returns 200", r_sse.status_code == 200,
              f"status={r_sse.status_code}")
        check("Maltrail SSE content-type is event-stream",
              "text/event-stream" in (r_sse.headers.get("content-type") or ""),
              f"ct={r_sse.headers.get('content-type')!r}")
        # Verify the body contains at least a 'start' and a 'done' event
        body = r_sse.text
        check("SSE stream contains 'start' event",
              '"kind": "start"' in body or '"kind":"start"' in body,
              f"body[:200]={body[:200]!r}")
        check("SSE stream contains 'done' event",
              '"kind": "done"' in body or '"kind":"done"' in body)

        # Force-refresh kwarg threads through to _fetch_apt_file
        import inspect
        from hokage_intel.actors.maltrail import _fetch_apt_file as _fapf
        sig = inspect.signature(_fapf)
        check("_fetch_apt_file accepts force_refresh kwarg",
              "force_refresh" in sig.parameters,
              f"params={list(sig.parameters)}")

        # =====================================================
        section("CVE Encyclopedia + actor mapping")
        # =====================================================
        # Empty state — endpoints should respond correctly
        s0 = client.get("/api/cves/stats").json()
        check("CVE stats endpoint shape",
              "total" in s0 and "kev" in s0 and "by_severity" in s0)

        # Seed a feed item that mentions both a known actor AND a CVE-ID,
        # then trigger seed-from-feeds to verify auto-linking works
        with transaction() as conn:
            from hokage_intel.utils.timing import sha256_id as _sid
            conn.execute(
                """INSERT OR IGNORE INTO feeds
                   (id, source_id, source_name, source_type, title, content,
                    url, ingested_at, severity, tags)
                   VALUES (?, NULL, 'Smoke', 'rss', ?, ?, ?, ?, 'high', '[]')""",
                (_sid("feed", "smoke-cve-seed"),
                 "Lazarus exploits CVE-2026-1234 in new campaign",
                 "Lazarus group has been observed exploiting CVE-2026-1234, "
                 "a critical RCE in widget framework.",
                 "https://example.com/lazarus-cve",
                 now_iso()),
            )
            # Also create a known actor named Lazarus (smoke fixture)
            conn.execute(
                """INSERT OR IGNORE INTO threat_actors
                   (id, name, aliases, source_dataset, updated_at)
                   VALUES ('actor_lazarus_smoke', 'Lazarus',
                           '[\"Hidden Cobra\"]', 'smoke', ?)""",
                (now_iso(),),
            )

        r_seed = client.post("/api/cves/seed-from-feeds?limit=100").json()
        check("seed scans feeds", r_seed.get("feeds_scanned", 0) >= 1,
              f"scanned={r_seed.get('feeds_scanned')}")
        check("seed discovers CVE-IDs", r_seed.get("cves_discovered", 0) >= 1,
              f"discovered={r_seed.get('cves_discovered')}")
        check("seed creates actor link", r_seed.get("actor_links_new", 0) >= 1,
              f"links={r_seed.get('actor_links_new')}")

        # Verify the CVE appears in list
        r_cves = client.get("/api/cves?q=CVE-2026-1234").json()
        check("seeded CVE listed", r_cves.get("total", 0) >= 1,
              f"total={r_cves.get('total')}")

        # Verify the actor → CVE mapping flows through
        r_actor_cves = client.get(
            "/api/cves?actor_id=actor_lazarus_smoke"
        ).json()
        check("CVE filterable by actor_id", r_actor_cves.get("total", 0) >= 1,
              f"total={r_actor_cves.get('total')}")

        # CVE detail returns the actor in its actors array
        r_detail = client.get("/api/cves/CVE-2026-1234").json()
        actor_names = [a.get("actor_name") for a in r_detail.get("actors") or []]
        check("CVE detail includes linked actor", "Lazarus" in actor_names,
              f"actors={actor_names}")

        # ---- Dedup test: multiple evidence rows for same (cve,actor) ----
        # If the seed-from-feeds path created a link AND OTX also created one,
        # the actor should appear ONCE in the CVE detail and the CVE should
        # appear ONCE in actor_id filter — not duplicated per evidence row.
        with transaction() as conn:
            conn.execute(
                """INSERT OR IGNORE INTO cve_actors
                   (cve_id, actor_id, source, source_ref, confidence, created_at)
                   VALUES ('CVE-2026-1234', 'actor_lazarus_smoke', 'otx',
                           'https://otx.test/pulse/abc', 70, ?)""",
                (now_iso(),),
            )

        r_detail2 = client.get("/api/cves/CVE-2026-1234").json()
        lazarus_rows = [a for a in r_detail2.get("actors") or []
                        if a.get("actor_name") == "Lazarus"]
        check("CVE detail dedupes actor across evidence sources",
              len(lazarus_rows) == 1,
              f"got {len(lazarus_rows)} rows for Lazarus")
        if lazarus_rows:
            check("dedup aggregates source list",
                  "feed" in (lazarus_rows[0].get("sources") or "") and
                  "otx" in (lazarus_rows[0].get("sources") or ""),
                  f"sources={lazarus_rows[0].get('sources')!r}")
            check("evidence_count reflects both rows",
                  lazarus_rows[0].get("evidence_count") == 2,
                  f"got {lazarus_rows[0].get('evidence_count')}")

        # actor_id filter: one CVE, not two
        r_filt = client.get("/api/cves?actor_id=actor_lazarus_smoke").json()
        cve_2026 = [it for it in r_filt.get("items", [])
                    if it.get("cve_id") == "CVE-2026-1234"]
        check("actor_id filter dedupes CVE across evidence sources",
              len(cve_2026) == 1,
              f"got {len(cve_2026)} rows for CVE-2026-1234")

        # Stats: new shape
        s2 = client.get("/api/cves/stats").json()
        check("stats reports actor_links as unique pairs", isinstance(s2.get("actor_links"), int))
        check("stats includes actor_evidence count", "actor_evidence" in s2)
        check("stats includes links_by_source breakdown",
              isinstance(s2.get("links_by_source"), dict) and
              "feed" in s2["links_by_source"] and
              "otx" in s2["links_by_source"],
              f"by_source={s2.get('links_by_source')}")
        check("unique pairs < raw evidence rows",
              s2["actor_links"] < s2["actor_evidence"],
              f"actor_links={s2['actor_links']}, actor_evidence={s2['actor_evidence']}")

        # Endpoints exist for ingest paths even if network unreachable in CI
        check("CISA KEV endpoint wired",
              client.post("/api/cves/import/cisa-kev").status_code in (200, 502, 503),
              "endpoint must be reachable")

        # =====================================================
        section("Toolkit / extras")
        # =====================================================
        r = client.post("/api/extras/defang", json={"text": "http://example.com"}).json()
        check("defang", r.get("output") == "hxxp[://]example[.]com", f"got {r.get('output')!r}")

        r = client.post("/api/extras/extract", json={
            "text": "Connect to 8.8.8.8 via evil.example.com, hash abc123def456" + "0"*52
        }).json()
        iocs = r.get("iocs", [])
        if isinstance(iocs, dict):
            iocs_list = [i for vs in iocs.values() for i in vs]
        else:
            iocs_list = iocs
        types_found = {i.get("type") for i in iocs_list if isinstance(i, dict)}
        check("ioc extract finds at least 2 types",
              len(types_found) >= 2,
              f"got types: {types_found}")

        # =====================================================
        section("AI config end-to-end")
        # =====================================================
        r = client.post("/api/ai/config", json={"provider": "gemini", "key": "fake-test"}).json()
        check("save valid config", r.get("ok"), f"resp={r}")
        cfg = client.get("/api/ai/config").json()
        check("config persists", cfg["configured"] and cfg["resolved"]["model"] == "gemini/gemini-2.5-flash")
        r = client.post("/api/ai/config", json={"provider": "custom", "key": "x"}).json()
        check("custom needs base URL", not r.get("ok"), f"ok={r.get('ok')}")
        r = client.delete("/api/ai/config").json()
        check("config deletes", r.get("ok"))

    # =====================================================
    print()
    if failures:
        print(f"\033[31m{len(failures)} FAILURE(S):\033[0m")
        for f in failures: print(f"  • {f}")
        return 1
    print(f"\033[32mAll checks passed.\033[0m")
    return 0


if __name__ == "__main__":
    sys.exit(main())
