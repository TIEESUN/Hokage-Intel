"""
Hokage Intel database schema.

All statements are idempotent (CREATE TABLE IF NOT EXISTS).
Timestamps are ISO-8601 strings stored as TEXT.
JSON fields are stored as TEXT and parsed on read.
"""

SCHEMA_STATEMENTS: list[str] = [

    # --- Sources (where intel comes from) -----------------------
    """
    CREATE TABLE IF NOT EXISTS sources (
        id            TEXT PRIMARY KEY,
        name          TEXT NOT NULL,
        type          TEXT NOT NULL CHECK(type IN ('rss','telegram','article','manual','json','html')),
        identifier    TEXT NOT NULL,
        category      TEXT,
        active        INTEGER NOT NULL DEFAULT 1,
        last_scraped  TEXT,
        scrape_count  INTEGER NOT NULL DEFAULT 0,
        last_error    TEXT,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        retired       INTEGER NOT NULL DEFAULT 0,
        created_at    TEXT NOT NULL
    )
    """,

    # --- Feeds (ingested items) ---------------------------------
    """
    CREATE TABLE IF NOT EXISTS feeds (
        id            TEXT PRIMARY KEY,
        source_id     TEXT,
        source_name   TEXT,
        source_type   TEXT,
        title         TEXT,
        content       TEXT,
        url           TEXT UNIQUE,
        author        TEXT,
        published_at  TEXT,
        ingested_at   TEXT NOT NULL,
        tags          TEXT,
        severity      TEXT NOT NULL DEFAULT 'info',
        ioc_count     INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (source_id) REFERENCES sources(id) ON DELETE SET NULL
    )
    """,

    # --- IOCs (extracted indicators) ----------------------------
    """
    CREATE TABLE IF NOT EXISTS iocs (
        id              TEXT PRIMARY KEY,
        type            TEXT NOT NULL,
        value           TEXT NOT NULL,
        context         TEXT,
        source_feed_id  TEXT,
        tags            TEXT,
        severity        TEXT NOT NULL DEFAULT 'info',
        first_seen      TEXT NOT NULL,
        last_seen       TEXT NOT NULL,
        enriched        INTEGER NOT NULL DEFAULT 0,
        enrichment_data TEXT,
        tlp             TEXT NOT NULL DEFAULT 'WHITE',
        confidence      INTEGER NOT NULL DEFAULT 50,
        analyst_notes   TEXT,
        campaign_ids    TEXT,
        actor_links     TEXT,
        UNIQUE (type, value)
    )
    """,

    # --- Enrichment cache --------------------------------------
    """
    CREATE TABLE IF NOT EXISTS enrichment_cache (
        id           TEXT PRIMARY KEY,
        tool         TEXT NOT NULL,
        ioc_type     TEXT NOT NULL,
        ioc_value    TEXT NOT NULL,
        result       TEXT NOT NULL,
        cached_at    TEXT NOT NULL,
        ttl_seconds  INTEGER NOT NULL,
        layer_used   TEXT NOT NULL DEFAULT 'api'
    )
    """,

    # --- Campaigns ---------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS campaigns (
        id             TEXT PRIMARY KEY,
        name           TEXT NOT NULL,
        description    TEXT,
        status         TEXT NOT NULL DEFAULT 'growing',
        created_at     TEXT NOT NULL,
        last_activity  TEXT,
        analyst_notes  TEXT,
        ioc_ids        TEXT,
        tags           TEXT,
        attribution    TEXT
    )
    """,

    # --- Alerts ------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS alerts (
        id             TEXT PRIMARY KEY,
        severity       TEXT NOT NULL,
        rule_name      TEXT NOT NULL,
        ioc_value      TEXT,
        cluster_id     TEXT,
        triggered_at   TEXT NOT NULL,
        acknowledged   INTEGER NOT NULL DEFAULT 0,
        details        TEXT
    )
    """,

    # --- API keys (per tool) -----------------------------------
    """
    CREATE TABLE IF NOT EXISTS api_keys (
        tool             TEXT PRIMARY KEY,
        key_value        TEXT NOT NULL,
        added_at         TEXT NOT NULL,
        last_validated   TEXT,
        quota_remaining  TEXT,
        valid            INTEGER NOT NULL DEFAULT 1
    )
    """,

    # --- CT log certificates -----------------------------------
    """
    CREATE TABLE IF NOT EXISTS ct_certificates (
        id              TEXT PRIMARY KEY,
        domain          TEXT NOT NULL,
        sans            TEXT,
        ca              TEXT,
        issued_at       TEXT NOT NULL,
        asn             TEXT,
        country         TEXT,
        urlhaus_status  TEXT,
        cluster_id      TEXT
    )
    """,

    # --- AI module: raw items ----------------------------------
    """
    CREATE TABLE IF NOT EXISTS ai_threat_items (
        id              TEXT PRIMARY KEY,
        source_feed_id  TEXT,
        source_url      TEXT,
        source_title    TEXT,
        source_type     TEXT,
        raw_content     TEXT,
        ingested_at     TEXT NOT NULL,
        analyzed        INTEGER NOT NULL DEFAULT 0,
        analyzed_at     TEXT,
        model_used      TEXT,
        prompt_version  TEXT
    )
    """,

    # --- AI module: extracted threats --------------------------
    """
    CREATE TABLE IF NOT EXISTS ai_threats (
        id                    TEXT PRIMARY KEY,
        intelligence_item_id  TEXT,
        title                 TEXT NOT NULL,
        description           TEXT,
        threat_type           TEXT,
        severity              TEXT NOT NULL DEFAULT 'info',
        confidence            INTEGER NOT NULL DEFAULT 50,
        affected_component    TEXT,
        mcp_ids               TEXT,
        mitre_ids             TEXT,
        stride_categories     TEXT,
        ioc_refs              TEXT,
        feed_ref_ids          TEXT,
        cve_refs              TEXT,
        created_at            TEXT NOT NULL,
        analyst_notes         TEXT,
        dismissed             INTEGER NOT NULL DEFAULT 0
    )
    """,

    # --- Threat Actor Encyclopedia -----------------------------
    """
    CREATE TABLE IF NOT EXISTS threat_actors (
        id                  TEXT PRIMARY KEY,
        name                TEXT NOT NULL,
        aliases             TEXT,
        origin_country      TEXT,
        suspected_origin    TEXT,
        motivation          TEXT,
        first_seen          TEXT,
        last_seen           TEXT,
        target_sectors      TEXT,
        target_countries    TEXT,
        ttps                TEXT,
        software            TEXT,
        description         TEXT,
        external_refs       TEXT,
        source_dataset      TEXT NOT NULL,
        updated_at          TEXT NOT NULL
    )
    """,

    # --- Actor IOC sets (historical infra attributed) ----------
    """
    CREATE TABLE IF NOT EXISTS actor_iocs (
        id          TEXT PRIMARY KEY,
        actor_id    TEXT NOT NULL,
        ioc_type    TEXT NOT NULL,
        ioc_value   TEXT NOT NULL,
        first_seen  TEXT,
        last_seen   TEXT,
        source      TEXT,
        source_ref  TEXT,
        confidence  INTEGER NOT NULL DEFAULT 50,
        FOREIGN KEY (actor_id) REFERENCES threat_actors(id) ON DELETE CASCADE,
        UNIQUE (actor_id, ioc_type, ioc_value)
    )
    """,

    # --- Malware families (Malpedia) ----------------------------
    """
    CREATE TABLE IF NOT EXISTS malware_families (
        id              TEXT PRIMARY KEY,         -- malpedia family_id e.g. 'win.ryuk'
        common_name     TEXT NOT NULL,            -- 'Ryuk'
        platform        TEXT,                     -- win / elf / osx / apk / etc.
        description     TEXT,
        aliases         TEXT,                     -- JSON array
        actors          TEXT,                     -- JSON array of actor names attributed
        urls            TEXT,                     -- JSON array of canonical reference URLs
        malpedia_url    TEXT,
        updated         TEXT,
        source_dataset  TEXT DEFAULT 'malpedia',
        category        TEXT,                     -- 'stealer' / 'ransomware' / 'rat' / etc.
        updated_at      TEXT NOT NULL
    )
    """,

    # --- IOCs per stealer family ------------------------------------
    # Stores IPs / domains / URLs / hashes attributed to a specific malware
    # family, with per-source attribution so users can see whether an
    # indicator came from Maltrail (historical), ThreatFox (live), or RST.
    """
    CREATE TABLE IF NOT EXISTS stealer_iocs (
        id              TEXT PRIMARY KEY,         -- sha256(family_id + indicator + indicator_type)[:32]
        family_id       TEXT NOT NULL,            -- FK to malware_families.id
        indicator       TEXT NOT NULL,            -- the actual IP / domain / URL / hash
        indicator_type  TEXT NOT NULL,            -- 'ip' / 'domain' / 'url' / 'hash_md5' / 'hash_sha256'
        source          TEXT NOT NULL,            -- 'maltrail' / 'threatfox' / 'rstcloud'
        source_ref      TEXT,                     -- reference URL / report citation
        confidence      INTEGER,                  -- 0-100 (only ThreatFox/RST provide this)
        first_seen      TEXT,                     -- ISO date, if known
        last_seen       TEXT,                     -- ISO date, if known
        ingested_at     TEXT NOT NULL
    )
    """,

    # Index for fast browsing by family
    """
    CREATE INDEX IF NOT EXISTS idx_stealer_iocs_family
        ON stealer_iocs (family_id, indicator_type)
    """,

    # --- C2 inventory (bulk-imported, not family-scoped) -------
    # Distinct from stealer_iocs because:
    #   - Not all C2 entries map to a stealer family (could be RATs, banking
    #     trojans, ransomware, loaders, etc.)
    #   - Bulk imports (ThreatFox get_iocs, Feodo) write here so the C2 page
    #     can show thousands of entries even if you only seeded 24 families
    #   - first_seen / last_seen are first-class (upstream sources provide them)
    """
    CREATE TABLE IF NOT EXISTS c2_inventory (
        id              TEXT PRIMARY KEY,    -- sha256(host + port + source)[:32]
        host            TEXT NOT NULL,       -- IP or domain (no port suffix here)
        port            INTEGER,             -- destination port (null if not in source data)
        hostname        TEXT,                -- if the source provided a hostname alongside IP
        malware         TEXT,                -- malware family name as reported by source
        country         TEXT,                -- 2-letter or canonical country
        asn             INTEGER,
        asn_name        TEXT,
        source          TEXT NOT NULL,       -- 'threatfox_bulk' / 'feodo_tracker' / 'urlhaus_bulk'
        source_ref      TEXT,                -- external URL for the entry
        confidence      INTEGER,             -- 0-100 (ThreatFox provides this)
        first_seen      TEXT,
        last_seen       TEXT,
        ingested_at     TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_c2_inventory_host
        ON c2_inventory (host, port)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_c2_inventory_source
        ON c2_inventory (source)
    """,

    # --- CVE Encyclopedia --------------------------------------
    # Central registry of CVEs we know about. Seeded from feed CVE
    # extraction; can be enriched in bulk from NVD 2.0 / VulnCheck.
    """
    CREATE TABLE IF NOT EXISTS cves (
        cve_id          TEXT PRIMARY KEY,        -- 'CVE-2024-12345' canonical
        description     TEXT,                    -- short summary (CVE description)
        published       TEXT,                    -- ISO date
        last_modified   TEXT,                    -- ISO date
        cvss3_score     REAL,                    -- 0.0-10.0
        cvss3_severity  TEXT,                    -- 'LOW' / 'MEDIUM' / 'HIGH' / 'CRITICAL'
        cvss3_vector    TEXT,                    -- raw CVSS3 vector string
        cwe_ids         TEXT,                    -- JSON array of CWE-IDs
        vendors         TEXT,                    -- JSON array of vendor names from CPEs
        products        TEXT,                    -- JSON array of product names from CPEs
        kev             INTEGER NOT NULL DEFAULT 0,  -- 1 if on CISA KEV list
        kev_added       TEXT,                    -- date added to KEV
        kev_due_date    TEXT,                    -- federal patch deadline
        kev_ransomware  INTEGER NOT NULL DEFAULT 0, -- 1 if used in ransomware (CISA KEV flag)
        references_json TEXT,                    -- JSON array of {url, source, tags}
        sources         TEXT,                    -- JSON array of where we sourced this entry ('nvd', 'feed', 'otx', 'cisa_kev')
        enriched        INTEGER NOT NULL DEFAULT 0, -- 1 once we've pulled the full record from NVD
        first_seen_local TEXT NOT NULL,           -- when this row first appeared in OUR db
        updated_at      TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cves_severity
        ON cves (cvss3_severity, kev)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cves_kev
        ON cves (kev)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cves_published
        ON cves (published)
    """,

    # --- CVE → Actor mapping (many-to-many) --------------------
    """
    CREATE TABLE IF NOT EXISTS cve_actors (
        cve_id      TEXT NOT NULL,
        actor_id    TEXT NOT NULL,
        source      TEXT NOT NULL,    -- 'feed' / 'otx' / 'manual' / 'mitre'
        source_ref  TEXT,             -- url or pulse id justifying the link
        confidence  INTEGER,          -- 0-100 (heuristic, low if from feed regex)
        created_at  TEXT NOT NULL,
        PRIMARY KEY (cve_id, actor_id, source)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cve_actors_actor
        ON cve_actors (actor_id)
    """,


    # --- Actor ↔ family mapping (denormalised for fast lookup) --
    """
    CREATE TABLE IF NOT EXISTS actor_families (
        actor_id    TEXT NOT NULL,
        family_id   TEXT NOT NULL,
        source      TEXT NOT NULL DEFAULT 'malpedia',
        PRIMARY KEY (actor_id, family_id)
    )
    """,

    # --- Ransomware victims ------------------------------------
    """
    CREATE TABLE IF NOT EXISTS ransomware_victims (
        id            TEXT PRIMARY KEY,
        victim        TEXT NOT NULL,
        country       TEXT,
        country_code  TEXT,
        sector        TEXT,
        group_name    TEXT,
        attack_date   TEXT,
        discovered    TEXT,
        description   TEXT,
        url           TEXT,
        ingested_at   TEXT NOT NULL
    )
    """,

    # --- Phishing kit signatures cache -------------------------
    """
    CREATE TABLE IF NOT EXISTS phishing_signatures (
        id           TEXT PRIMARY KEY,
        kit_name     TEXT,
        signature    TEXT NOT NULL,
        sig_type     TEXT NOT NULL,
        added_at     TEXT NOT NULL
    )
    """,

    # --- Domain squatting checks history -----------------------
    """
    CREATE TABLE IF NOT EXISTS squat_checks (
        id           TEXT PRIMARY KEY,
        target       TEXT NOT NULL,
        candidate    TEXT NOT NULL,
        resolved     INTEGER NOT NULL DEFAULT 0,
        cert_seen    INTEGER NOT NULL DEFAULT 0,
        risk         TEXT,
        checked_at   TEXT NOT NULL
    )
    """,

    # --- Settings (key/value) ----------------------------------
    """
    CREATE TABLE IF NOT EXISTS settings (
        key          TEXT PRIMARY KEY,
        value        TEXT NOT NULL,
        updated_at   TEXT NOT NULL
    )
    """,

    # --- Recon Hub history ------------------------------------
    """
    CREATE TABLE IF NOT EXISTS recon_jobs (
        id           TEXT PRIMARY KEY,
        target       TEXT NOT NULL,
        target_type  TEXT NOT NULL,
        results      TEXT,
        status       TEXT NOT NULL DEFAULT 'pending',
        created_at   TEXT NOT NULL,
        completed_at TEXT
    )
    """,

    # --- Audit log -------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        ts          TEXT NOT NULL,
        action      TEXT NOT NULL,
        target      TEXT,
        details     TEXT
    )
    """,

    # --- Indexes ---------------------------------------------
    "CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type)",
    "CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value)",
    "CREATE INDEX IF NOT EXISTS idx_iocs_severity ON iocs(severity)",
    "CREATE INDEX IF NOT EXISTS idx_feeds_source ON feeds(source_id)",
    "CREATE INDEX IF NOT EXISTS idx_feeds_severity ON feeds(severity)",
    "CREATE INDEX IF NOT EXISTS idx_feeds_time ON feeds(ingested_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_enrichment_lookup ON enrichment_cache(tool, ioc_type, ioc_value)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts(acknowledged)",
    "CREATE INDEX IF NOT EXISTS idx_ct_cluster ON ct_certificates(cluster_id)",
    "CREATE INDEX IF NOT EXISTS idx_ct_domain ON ct_certificates(domain)",
    "CREATE INDEX IF NOT EXISTS idx_ai_threats_severity ON ai_threats(severity)",
    "CREATE INDEX IF NOT EXISTS idx_ai_items_analyzed ON ai_threat_items(analyzed)",
    "CREATE INDEX IF NOT EXISTS idx_actors_name ON threat_actors(name)",
    "CREATE INDEX IF NOT EXISTS idx_actor_iocs_value ON actor_iocs(ioc_value)",
    "CREATE INDEX IF NOT EXISTS idx_actor_iocs_type ON actor_iocs(ioc_type)",
    "CREATE INDEX IF NOT EXISTS idx_families_common ON malware_families(common_name COLLATE NOCASE)",
    "CREATE INDEX IF NOT EXISTS idx_families_platform ON malware_families(platform)",
    "CREATE INDEX IF NOT EXISTS idx_actor_families_actor ON actor_families(actor_id)",
    "CREATE INDEX IF NOT EXISTS idx_actor_families_family ON actor_families(family_id)",
    "CREATE INDEX IF NOT EXISTS idx_ransom_country ON ransomware_victims(country_code)",
    "CREATE INDEX IF NOT EXISTS idx_ransom_group ON ransomware_victims(group_name)",
    "CREATE INDEX IF NOT EXISTS idx_ransom_date ON ransomware_victims(attack_date DESC)",
]
