"""
Threat Actor Encyclopedia.

Data sources:
  - MITRE ATT&CK STIX (canonical, free, well-maintained):
      https://github.com/mitre/cti/raw/master/enterprise-attack/enterprise-attack.json
  - ETDA Threat Group Cards (curated, open dataset):
      https://github.com/etda/Threat_Actor_Profile_Guide

We pull on first visit (or manual refresh), parse, and write to threat_actors.
The MITRE dataset alone gives us ~150 named groups with aliases, software,
TTPs, and external references.
"""
