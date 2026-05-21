"""
Curated list of infostealer families to seed the encyclopedia.

Each entry maps:
    family_id      : our internal identifier, mirrors Malpedia's slug
    common_name    : display name (used as title)
    aliases        : list of alternative names found in IOC sources
    maltrail_files : list of .txt filenames in maltrail's `trails/static/malware/`
                     (some families have multiple files for variants)
    threatfox_q    : query string to use against ThreatFox `malware` endpoint
                     (matches Malpedia identifiers like "win.lumma")
    platforms      : list of OS platforms targeted
    short_desc     : fallback description if Malpedia doesn't have one yet
                     — most will get overwritten on Malpedia enrichment

This is the *priming* list. The Malpedia import + per-family IOC ingestion
can add many more families on top — anything tagged "stealer" in their
families API will get auto-registered.

References (these descriptions condense public reporting at time of writing):
- Red Canary Threat Detection Report
- ANY.RUN malware-trends pages
- BleepingComputer / The Record coverage
"""
from __future__ import annotations

# Sorted by approximate prominence in 2024-2026 infostealer landscape.
STEALER_FAMILIES = [
    {
        "id": "win.lumma",
        "common_name": "Lumma",
        "aliases": ["LummaC2", "Lumma Stealer", "LummaStealer"],
        "maltrail_files": ["lumma.txt", "lummastealer.txt"],
        "threatfox_q": "win.lumma",
        "platforms": ["windows"],
        "short_desc": (
            "Lumma (also known as LummaC2) is a Malware-as-a-Service infostealer "
            "advertised on Russian-language underground forums since 2022. It "
            "targets browser-stored credentials, session cookies, cryptocurrency "
            "wallets, and 2FA tokens. After RedLine's takedown in 2024, Lumma "
            "became the most prevalent commodity stealer in MaaS marketplaces."
        ),
    },
    {
        "id": "win.redline_stealer",
        "common_name": "RedLine",
        "aliases": ["RedLine Stealer", "RedlineStealer"],
        "maltrail_files": ["redline.txt", "redlinestealer.txt"],
        "threatfox_q": "win.redline_stealer",
        "platforms": ["windows"],
        "short_desc": (
            "RedLine is a commodity infostealer first observed in March 2020, "
            "distributed via phishing, cracked software, and Google Ads "
            "campaigns. It exfiltrates credentials, autofill data, "
            "cryptocurrency wallets, FTP credentials, and Discord/Telegram "
            "tokens. International law enforcement disrupted its infrastructure "
            "in Operation Magnus (October 2024)."
        ),
    },
    {
        "id": "win.vidar",
        "common_name": "Vidar",
        "aliases": ["Vidar Stealer"],
        "maltrail_files": ["vidar.txt"],
        "threatfox_q": "win.vidar",
        "platforms": ["windows"],
        "short_desc": (
            "Vidar is a fork of the Arkei stealer first sold on underground "
            "forums in 2018. It targets browsers, FTP/email clients, crypto "
            "wallets, and 2FA app data. Vidar is highly customizable — "
            "operators choose which categories of data to exfiltrate per "
            "build. Often delivered via malvertising or fake software bundles."
        ),
    },
    {
        "id": "win.raccoon",
        "common_name": "Raccoon",
        "aliases": ["Raccoon Stealer", "RecordBreaker", "Racealer"],
        "maltrail_files": ["raccoon.txt"],
        "threatfox_q": "win.raccoon",
        "platforms": ["windows"],
        "short_desc": (
            "Raccoon (also known as RecordBreaker for its v2) is a MaaS "
            "infostealer active since April 2019. Its primary developer "
            "Mark Sokolovsky was arrested in March 2022 and extradited to "
            "the U.S. in 2023; the service relaunched as Raccoon v2 with "
            "C/C++ rewritten internals. Targets browser data, crypto wallets, "
            "and Outlook profiles."
        ),
    },
    {
        "id": "win.stealc",
        "common_name": "StealC",
        "aliases": ["Stealc"],
        "maltrail_files": ["stealc.txt"],
        "threatfox_q": "win.stealc",
        "platforms": ["windows"],
        "short_desc": (
            "StealC emerged in January 2023 and is a MaaS infostealer "
            "explicitly modeled on Vidar, Raccoon, Mars, and RedLine. "
            "Customizable per-target file grabber, browser data theft, "
            "crypto wallet and 2FA token harvesting. Communicates with C2 "
            "via HTTP POST with base64-encoded payloads."
        ),
    },
    {
        "id": "win.rhadamanthys",
        "common_name": "Rhadamanthys",
        "aliases": ["Rhadamanthys Stealer"],
        "maltrail_files": ["rhadamanthys.txt"],
        "threatfox_q": "win.rhadamanthys",
        "platforms": ["windows"],
        "short_desc": (
            "Rhadamanthys is a high-end MaaS infostealer first advertised in "
            "August 2022, named after the judge of the underworld in Greek "
            "mythology. Features include modular plugin architecture, anti-VM "
            "checks, browser cookie/credential theft, crypto wallet "
            "extraction, and screenshot capture."
        ),
    },
    {
        "id": "win.lokibot",
        "common_name": "LokiBot",
        "aliases": ["Loki", "Loki PWS", "LokiBot PWS"],
        "maltrail_files": ["lokibot.txt", "loki.txt"],
        "threatfox_q": "win.lokibot",
        "platforms": ["windows"],
        "short_desc": (
            "LokiBot is one of the longest-running infostealers, active since "
            "2015. Originally sold by 'lokistov' on Russian forums, it steals "
            "credentials from 80+ applications including browsers, email "
            "clients, FTP, SSH, RDP, and crypto wallets. Often delivered via "
            "malicious Office documents and ISO files."
        ),
    },
    {
        "id": "win.agent_tesla",
        "common_name": "Agent Tesla",
        "aliases": ["AgentTesla"],
        "maltrail_files": ["agenttesla.txt"],
        "threatfox_q": "win.agent_tesla",
        "platforms": ["windows"],
        "short_desc": (
            "Agent Tesla is a .NET-based commercial keylogger and infostealer "
            "first observed in 2014. Steals credentials from 50+ applications, "
            "captures keystrokes, screenshots, and clipboard contents. "
            "Persistently popular in business email compromise (BEC) campaigns "
            "as a credential-harvesting payload."
        ),
    },
    {
        "id": "win.formbook",
        "common_name": "FormBook",
        "aliases": ["XLoader (cross-platform variant)"],
        "maltrail_files": ["formbook.txt"],
        "threatfox_q": "win.formbook",
        "platforms": ["windows"],
        "short_desc": (
            "FormBook is a credential-stealer and form-grabber sold as MaaS "
            "since 2016. Captures clipboard data, keystrokes, screenshots, "
            "and credentials via browser hook injection. XLoader is the "
            "rebranded variant with macOS support."
        ),
    },
    {
        "id": "win.azorult",
        "common_name": "AZORult",
        "aliases": ["Azorult"],
        "maltrail_files": ["azorult.txt"],
        "threatfox_q": "win.azorult",
        "platforms": ["windows"],
        "short_desc": (
            "AZORult is a commodity infostealer and downloader active since "
            "2016. Steals browser data, FTP credentials, cryptocurrency "
            "wallets, and system fingerprint. Often used as a precursor "
            "loader for second-stage payloads like ransomware. Source code "
            "leaked in 2018, leading to many forks."
        ),
    },
    {
        "id": "win.mars_stealer",
        "common_name": "Mars Stealer",
        "aliases": ["MarsStealer", "Mars"],
        "maltrail_files": ["mars.txt", "marsstealer.txt"],
        "threatfox_q": "win.mars_stealer",
        "platforms": ["windows"],
        "short_desc": (
            "Mars Stealer is an evolution of the leaked Oski stealer, first "
            "sold in mid-2021. Targets browser credentials and cookies, "
            "crypto wallets (40+ supported), 2FA app data, and OpenVPN/"
            "FileZilla configs. Gained prominence after Raccoon's 2022 "
            "operational pause."
        ),
    },
    {
        "id": "win.arkei",
        "common_name": "Arkei",
        "aliases": ["Arkei Stealer"],
        "maltrail_files": ["arkei.txt"],
        "threatfox_q": "win.arkei",
        "platforms": ["windows"],
        "short_desc": (
            "Arkei is an infostealer first observed in 2018, primarily a "
            "predecessor codebase for Vidar (which forked from it). Steals "
            "browser data, crypto wallets, and Steam credentials. Largely "
            "supplanted by its successor forks but still appears in "
            "campaigns targeting low-effort attackers."
        ),
    },
    {
        "id": "win.aurora_stealer",
        "common_name": "Aurora",
        "aliases": ["AuroraStealer", "Aurora Stealer"],
        "maltrail_files": ["aurora.txt"],
        "threatfox_q": "win.aurora_stealer",
        "platforms": ["windows"],
        "short_desc": (
            "Aurora is a Go-based infostealer that emerged in April 2022, "
            "actively advertised on Russian-language forums through late "
            "2023. Modular architecture supports browser credential theft, "
            "crypto wallet extraction, file grabbing by extension, and "
            "loader-style follow-on payload delivery."
        ),
    },
    {
        "id": "win.metastealer",
        "common_name": "MetaStealer",
        "aliases": ["META", "Meta Stealer"],
        "maltrail_files": ["metastealer.txt"],
        "threatfox_q": "win.metastealer",
        "platforms": ["windows"],
        "short_desc": (
            "MetaStealer is a Redline-derived commodity infostealer first "
            "observed in March 2022. Operator marketing positioned it as a "
            "'cheaper Redline' on dark-web forums. Targets browser data, "
            "Discord tokens, FTP/Steam credentials, crypto wallets. "
            "Disrupted alongside RedLine in Operation Magnus (October 2024)."
        ),
    },
    {
        "id": "win.risepro_stealer",
        "common_name": "RisePro",
        "aliases": ["RisePro Stealer", "Rise Pro"],
        "maltrail_files": ["risepro.txt"],
        "threatfox_q": "win.risepro_stealer",
        "platforms": ["windows"],
        "short_desc": (
            "RisePro is a C++ infostealer first observed in December 2022, "
            "code-inheriting from PrivateLoader. Targets browser data, "
            "messaging apps (Telegram, Discord), VPN clients, and 50+ "
            "cryptocurrency wallets. Distributed primarily through cracked-"
            "software lures and PrivateLoader-as-a-service."
        ),
    },
    {
        "id": "osx.atomic_stealer",
        "common_name": "Atomic Stealer",
        "aliases": ["AMOS", "Atomic macOS Stealer"],
        "maltrail_files": ["atomic.txt", "amos.txt"],
        "threatfox_q": "osx.atomic_stealer",
        "platforms": ["macos"],
        "short_desc": (
            "Atomic Stealer (AMOS) is the most prevalent macOS infostealer, "
            "first advertised in April 2023 on Telegram for $1,000/month. "
            "Targets Keychain credentials, browser data, crypto wallets "
            "(Ledger, Trezor, Exodus, Atomic), and harvests Apple Notes. "
            "Often distributed via malvertising posing as productivity apps."
        ),
    },
    {
        "id": "osx.banshee_stealer",
        "common_name": "Banshee Stealer",
        "aliases": ["Banshee", "BansheeStealer"],
        "maltrail_files": ["banshee.txt"],
        "threatfox_q": "osx.banshee_stealer",
        "platforms": ["macos"],
        "short_desc": (
            "Banshee is a macOS-only infostealer that emerged in August 2024, "
            "marketed as a 'high-end' competitor to Atomic Stealer at $3,000/"
            "month subscription. Uses Apple's XProtect encryption algorithm "
            "to evade detection. Source code leaked publicly in November 2024, "
            "leading to widespread copycat campaigns."
        ),
    },
    {
        "id": "win.snake_keylogger",
        "common_name": "Snake Keylogger",
        "aliases": ["SnakeKeylogger", "404 Keylogger"],
        "maltrail_files": ["snake.txt", "snakekeylogger.txt"],
        "threatfox_q": "win.snake_keylogger",
        "platforms": ["windows"],
        "short_desc": (
            "Snake Keylogger is a .NET-based keylogger and credential stealer "
            "active since late 2020. Captures keystrokes, screenshots, "
            "clipboard contents, and credentials from 50+ applications. "
            "Frequently distributed via Office document maldocs and exfiltrates "
            "via SMTP, FTP, or Telegram bot APIs."
        ),
    },
    {
        "id": "win.remcos",
        "common_name": "Remcos",
        "aliases": ["RemcosRAT", "Remcos RAT"],
        "maltrail_files": ["remcos.txt"],
        "threatfox_q": "win.remcos",
        "platforms": ["windows"],
        "short_desc": (
            "Remcos is a commercial remote administration tool sold by "
            "Breaking Security since 2016, marketed as legitimate but "
            "predominantly abused for malicious access. Provides keylogging, "
            "screen capture, audio recording, credential theft, and arbitrary "
            "file/command execution. The vendor's website still openly sells "
            "the tool despite years of abuse documentation."
        ),
    },
    {
        "id": "win.asyncrat",
        "common_name": "AsyncRAT",
        "aliases": ["Async RAT"],
        "maltrail_files": ["asyncrat.txt"],
        "threatfox_q": "win.asyncrat",
        "platforms": ["windows"],
        "short_desc": (
            "AsyncRAT is an open-source .NET remote-access tool released on "
            "GitHub in 2019 by NYAN-x-CAT. Used widely as a backdoor and "
            "credential stealer due to its low operational cost (free) and "
            "ease of customization. Features keylogging, screenshot capture, "
            "browser-stored credential theft, and arbitrary command execution."
        ),
    },
    {
        "id": "win.nanocore",
        "common_name": "NanoCore",
        "aliases": ["NanoCore RAT"],
        "maltrail_files": ["nanocore.txt"],
        "threatfox_q": "win.nanocore",
        "platforms": ["windows"],
        "short_desc": (
            "NanoCore is a .NET remote-access trojan originally sold "
            "commercially from 2013-2017 by Taylor Huddleston, who was "
            "convicted in 2018 for aiding cybercrime. Source code leaked "
            "publicly after the takedown. Features keylogging, password "
            "theft, file management, and webcam capture via 80+ optional "
            "plugins."
        ),
    },
    {
        "id": "win.qakbot",
        "common_name": "QakBot",
        "aliases": ["QBot", "Qbot", "Pinkslipbot"],
        "maltrail_files": ["qakbot.txt", "qbot.txt"],
        "threatfox_q": "win.qakbot",
        "platforms": ["windows"],
        "short_desc": (
            "QakBot (also known as QBot) is a banking trojan and infostealer "
            "active since 2007. Specialized in stealing banking credentials, "
            "browser cookies, and corporate Active Directory data. Often a "
            "precursor to ransomware deployment. Major infrastructure "
            "takedown in Operation Duck Hunt (August 2023), but variants "
            "have resurfaced periodically."
        ),
    },
    {
        "id": "win.icedid",
        "common_name": "IcedID",
        "aliases": ["BokBot"],
        "maltrail_files": ["icedid.txt"],
        "threatfox_q": "win.icedid",
        "platforms": ["windows"],
        "short_desc": (
            "IcedID (also known as BokBot) is a banking trojan and modular "
            "infostealer active since 2017. Originally targeted U.S. and U.K. "
            "banking customers; later evolved into a generic loader for "
            "second-stage payloads including ransomware. Heavily used by "
            "TA551, TA577, and other initial access broker groups."
        ),
    },
    {
        "id": "win.erbium_stealer",
        "common_name": "Erbium",
        "aliases": ["ErbiumStealer", "Erbium Stealer"],
        "maltrail_files": ["erbium.txt"],
        "threatfox_q": "win.erbium_stealer",
        "platforms": ["windows"],
        "short_desc": (
            "Erbium is a MaaS infostealer first observed in July 2022. "
            "Aggressively undercut competitors at $9/week subscription. "
            "Steals browser data, crypto wallets (110+ supported), Steam/"
            "Discord/Telegram credentials, and 2FA app contents. Operations "
            "tapered off through 2024 as Lumma and StealC dominated the market."
        ),
    },
]


# Mapping for de-duping when ingesting IOCs across families (some indicators
# appear in multiple stealer trail files because they were shared C2 servers
# at different times). Each set is "treat as same family":
FAMILY_ALIASES = {
    # canonical -> aliases (case-insensitive)
    "win.lumma":            {"lumma", "lummac2", "lummastealer"},
    "win.redline_stealer":  {"redline", "redlinestealer", "redline_stealer"},
    "win.vidar":            {"vidar", "vidar_stealer"},
    "win.raccoon":          {"raccoon", "recordbreaker", "raccoon_stealer"},
    "win.stealc":           {"stealc"},
    "win.rhadamanthys":     {"rhadamanthys"},
    "win.lokibot":          {"loki", "lokibot", "loki_pws"},
    "win.agent_tesla":      {"agenttesla", "agent_tesla"},
    "win.formbook":         {"formbook", "xloader"},
    "win.azorult":          {"azorult"},
    "win.mars_stealer":     {"mars", "marsstealer", "mars_stealer"},
    "win.arkei":            {"arkei", "arkei_stealer"},
    "win.aurora_stealer":   {"aurora", "aurorastealer", "aurora_stealer"},
    "win.metastealer":      {"meta", "metastealer"},
    "win.risepro_stealer":  {"risepro", "risepro_stealer"},
    "osx.atomic_stealer":   {"atomic", "amos", "atomic_stealer"},
    "osx.banshee_stealer":  {"banshee", "bansheestealer", "banshee_stealer"},
    "win.snake_keylogger":  {"snake", "snakekeylogger", "snake_keylogger", "404_keylogger"},
    "win.remcos":           {"remcos", "remcos_rat", "remcosrat"},
    "win.asyncrat":         {"asyncrat", "async_rat"},
    "win.nanocore":         {"nanocore", "nanocore_rat"},
    "win.qakbot":           {"qakbot", "qbot", "pinkslipbot"},
    "win.icedid":           {"icedid", "bokbot"},
    "win.erbium_stealer":   {"erbium", "erbiumstealer", "erbium_stealer"},
}


def find_family_id_by_alias(name: str) -> str | None:
    """Given a name from any source (e.g. 'lumma', 'LummaC2', 'win.lumma'),
    return our canonical family_id, or None if not in our seed list.
    """
    if not name:
        return None
    n = name.lower().strip().replace("-", "_").replace(" ", "_")
    if n in FAMILY_ALIASES:
        return n if n in {f["id"] for f in STEALER_FAMILIES} else None
    for canonical, aliases in FAMILY_ALIASES.items():
        if n in aliases:
            return canonical
        # Also accept 'win.lumma' or 'osx.atomic_stealer'-style strings directly
        if n == canonical:
            return canonical
    return None
