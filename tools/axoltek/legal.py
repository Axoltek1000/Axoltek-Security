# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Single source of the licence, attribution line, website and source-URL constants (LIC-12), and
of the third-party data and framework attribution strings (design-C 6.4 / 6.8).

The GUI (tools/gui_server.py), the report templates (Jinja global ``legal``) and the schedule
generator read these constants. The attribution line is verbatim (NOTICE "Attribution") and is
never translated. test_legal_constants.py fails when another copy of the source URL in
tools/ diverges from SOURCE_CODE_URL, and when THIRD-PARTY-NOTICES.md section 8 diverges from
DATA_ATTRIBUTIONS. Standard library only: the GUI imports this on a bare Python.
"""

LICENSE_ID = "Apache-2.0"
LICENSE_NAME = "Apache License 2.0"
SOURCE_CODE_URL = "https://github.com/axoltek/axoltek"
WEBSITE_URL = "https://www.axoltek.net"
LEGAL_COPYRIGHT = "Copyright (C) 2026 Axoltek (axoltek.net) and contributors"
LEGAL_ATTRIBUTION = f"Based on Axoltek (axoltek.net) - {LICENSE_ID} - {SOURCE_CODE_URL}"

# ------------------------------------------------------------------------------------------------
# D2-legal-attributions: third-party data and framework attribution strings.
#
# DATA_ATTRIBUTIONS is the single source of THIRD-PARTY-NOTICES.md section 8: every ``text`` below
# appears there byte for byte (test_legal_constants.py). The strings are verbatim notices and are
# never translated. ``kind``:
#   "data"      - shown in a report footer when the report used the source (data_sources_used);
#   "framework" - shown by the gap-view footer from the catalogue's own ``attribution`` field,
#                 which must equal ``text`` (data/controls/<catalogue>);
#   "notice"    - shown elsewhere (maps, GUI About / Legal panel) or listed in section 8 only.
# ``status`` "verify" marks terms the maintainers have not yet confirmed (counsel Q15-Q18, Q21).
# ------------------------------------------------------------------------------------------------

DATA_ATTRIBUTIONS = {
    # -- data sources used by the vulnerability and prioritisation pipeline ----------------------
    "nvd": {
        "label": "NVD", "kind": "data", "status": "confirmed",
        "licence": "Public domain (U.S. Government work); NVD API terms of use",
        "terms_url": "https://nvd.nist.gov/developers/terms-of-use",
        "text": "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
    },
    "kev": {
        "label": "CISA KEV", "kind": "data", "status": "confirmed",
        "licence": "Public domain (U.S. Government work)",
        "terms_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "text": "Source: CISA Known Exploited Vulnerabilities Catalog. Use does not imply endorsement by CISA.",
    },
    "epss": {
        "label": "FIRST EPSS", "kind": "data", "status": "confirmed",
        "licence": "LicenseRef-FIRST-EPSS (free use with citation)",
        "terms_url": "https://www.first.org/epss/",
        "text": "See EPSS at https://www.first.org/epss",
    },
    "attack": {
        "label": "MITRE ATT&CK", "kind": "data", "status": "confirmed",
        "licence": "ATT&CK Terms of Use (royalty-free, with notice)",
        "terms_url": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
        "text": ("(c) The MITRE Corporation. This work is reproduced and distributed with the permission of "
                 "The MITRE Corporation. ATT&CK(R) is a registered trademark of The MITRE Corporation."),
    },
    "msrc": {
        "label": "Microsoft MSRC", "kind": "data", "status": "verify",
        "licence": "Microsoft Terms of Use / MSRC API terms (to verify)",
        "terms_url": "https://www.microsoft.com/en-us/legal/terms-of-use",
        "text": "Source: Microsoft Security Response Center Security Update Guide. No endorsement by Microsoft.",
    },
    "osv": {
        "label": "OSV.dev", "kind": "data", "status": "confirmed",
        "licence": "Per contributing source (OSV.dev data sources page)",
        "terms_url": "https://google.github.io/osv.dev/data/",
        "text": ("Vulnerability data from OSV.dev and its contributing databases; see each record's source "
                 "and licence."),
    },
    "osv-sources": {
        "label": "OSV.dev contributing sources", "kind": "data", "status": "verify",
        "licence": "Per source",
        "terms_url": "https://google.github.io/osv.dev/data/",
        "text": ("OSV.dev contributing databases keep their own licences, for example: GitHub Advisory "
                 "Database, PyPI Advisory Database and Go Vulnerability Database (CC BY 4.0), RustSec "
                 "(CC0 1.0), AlmaLinux (MIT), Rocky Linux (BSD), Alpine SecDB and Ubuntu (CC BY-SA 4.0)."),
    },
    "redhat": {
        "label": "Red Hat", "kind": "data", "status": "confirmed",
        "licence": "CC-BY-4.0",
        "terms_url": "https://access.redhat.com/security/data",
        "text": ("Contains Red Hat security data (c) Red Hat, Inc., CC BY 4.0 "
                 "(https://access.redhat.com/security/data); changes: normalised/filtered."),
    },
    "ubuntu": {
        "label": "Ubuntu (Canonical)", "kind": "data", "status": "verify",
        "licence": "CC-BY-SA-4.0 as listed by OSV.dev (to verify)",
        "terms_url": "https://ubuntu.com/security/cves",
        "text": ("Contains Ubuntu security data (c) Canonical Ltd., listed by OSV.dev as CC BY-SA 4.0 "
                 "(terms to be verified). Ubuntu is a registered trademark of Canonical Ltd."),
    },
    "debian": {
        "label": "Debian", "kind": "data", "status": "verify",
        "licence": "Not stated (to verify)",
        "terms_url": "https://security-tracker.debian.org/",
        "text": ("Contains data from the Debian Security Tracker (https://security-tracker.debian.org), "
                 "credited to the Debian Security Team (terms to be verified). Debian is a registered "
                 "trademark of Software in the Public Interest, Inc."),
    },
    "alpine": {
        "label": "Alpine Linux", "kind": "data", "status": "verify",
        "licence": "CC-BY-SA-4.0 as listed by OSV.dev (to verify)",
        "terms_url": "https://secdb.alpinelinux.org/",
        "text": ("Contains Alpine Linux security data (Alpine SecDB, https://secdb.alpinelinux.org), listed by "
                 "OSV.dev as CC BY-SA 4.0 (terms to be verified)."),
    },
    "suse": {
        "label": "SUSE / openSUSE", "kind": "data", "status": "verify",
        "licence": "Not stated (to verify)",
        "terms_url": "https://www.suse.com/support/security/",
        "text": ("Contains SUSE and openSUSE security data published by SUSE via OSV.dev (terms to be "
                 "verified). SUSE and openSUSE are trademarks of SUSE LLC."),
    },
    "endoflife": {
        "label": "endoflife.date", "kind": "data", "status": "confirmed",
        "licence": "MIT",
        "terms_url": "https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE",
        "text": "Lifecycle data from endoflife.date (MIT).",
    },
    # -- notices shown outside the report footer ---------------------------------------------------
    "dbip": {
        "label": "DB-IP", "kind": "notice", "status": "confirmed",
        "licence": "CC-BY-4.0", "terms_url": "https://db-ip.com/db/lite.php",
        "text": "Geographical data courtesy of DB-IP (https://db-ip.com) under CC-BY 4.0 license.",
    },
    "atlas": {
        "label": "MITRE ATLAS", "kind": "notice", "status": "confirmed",
        "licence": "ATLAS terms of use", "terms_url": "https://atlas.mitre.org/",
        "text": "MITRE ATLAS(TM), (c) The MITRE Corporation.",
    },
    "cis": {
        "label": "CIS Controls", "kind": "notice", "status": "confirmed",
        "licence": "Nominative reference (IDs only; titles paraphrased)", "terms_url": "https://www.cisecurity.org/controls",
        "text": ("CIS Controls(R) v8, (c) Center for Internet Security, Inc. "
                 "Control numbers are referenced for interoperability only; titles are Axoltek's own short "
                 "paraphrases and no CIS text or safeguard wording is reproduced. CIS Controls is a registered "
                 "trademark of CIS."),
    },
    "owasp": {
        "label": "OWASP", "kind": "notice", "status": "confirmed",
        "licence": "CC-BY-SA-4.0", "terms_url": "https://genai.owasp.org/llm-top-10/",
        "text": ("OWASP Top 10 for LLM Applications 2025, OWASP Foundation, CC BY-SA 4.0 "
                 "(https://genai.owasp.org/llm-top-10/). IDs referenced; titles paraphrased."),
    },
    "nz-govt": {
        "label": "NZ Government", "kind": "notice", "status": "confirmed",
        "licence": "CC-BY-4.0 (Crown copyright)", "terms_url": "https://www.nzism.gcsb.govt.nz/",
        "text": ("Contains information from the NZ Information Security Manual and the Protective Security "
                 "Requirements, Crown copyright, licensed under CC BY 4.0."),
    },
    "asd": {
        "label": "ASD", "kind": "notice", "status": "confirmed",
        "licence": "CC-BY-4.0", "terms_url": "https://www.cyber.gov.au/",
        "text": "Essential Eight (c) Commonwealth of Australia (Australian Signals Directorate), CC BY 4.0.",
    },
    "natural-earth": {
        "label": "Natural Earth (courtesy)", "kind": "notice", "status": "confirmed",
        "licence": "Public domain", "terms_url": "https://www.naturalearthdata.com/",
        "text": "Made with Natural Earth.",
    },
    # -- framework catalogues (text == data/controls/<catalogue> "attribution") --------------------
    "fw-pci-dss": {
        "label": "PCI DSS (PCI SSC)", "kind": "framework", "status": "verify",
        "catalogue": "pci-dss-4.0.1.json",
        "licence": "PCI SSC copyright; requirement numbers and own-words titles only",
        "terms_url": "https://www.pcisecuritystandards.org/",
        "text": ("PCI DSS is a standard of PCI Security Standards Council, LLC. Requirement numbers are "
                 "referenced for interoperability; titles are Axoltek's own paraphrases. No endorsement by "
                 "PCI Security Standards Council is implied."),
    },
    "fw-aicpa-tsc": {
        "label": "AICPA Trust Services Criteria (SOC 2)", "kind": "framework", "status": "verify",
        "catalogue": "soc2-tsc.json",
        "licence": "AICPA copyright; criterion IDs and own-words titles only",
        "terms_url": "https://www.aicpa-cima.com/",
        "text": ("2017 Trust Services Criteria (revised points of focus 2022) (c) AICPA. Criterion IDs are "
                 "referenced for interoperability; titles are Axoltek's own paraphrases. SOC 2 is an AICPA "
                 "attestation framework; no endorsement is implied."),
    },
    "fw-iso-27001": {
        "label": "ISO/IEC 27001", "kind": "framework", "status": "verify",
        "catalogue": "iso-27001-2022.json",
        "licence": "ISO/IEC copyright, all rights reserved; IDs and own-words titles only",
        "terms_url": "https://www.iso.org/",
        "text": ("ISO/IEC 27001:2022 and ISO/IEC 27001:2022/Amd 1:2024 (c) ISO and IEC, all rights reserved. "
                 "Annex A control and clause numbers are referenced for interoperability only; titles are "
                 "Axoltek's own paraphrases and no ISO text is reproduced. No ISO or IEC endorsement is "
                 "implied. Obtain the standards from ISO or your national standards body."),
    },
    "fw-nz-privacy-act": {
        "label": "NZ Privacy Act 2020", "kind": "framework", "status": "confirmed",
        "catalogue": "nz-privacy-act-2020.json",
        "licence": "Crown copyright, reusable New Zealand legislation",
        "terms_url": "https://www.legislation.govt.nz/",
        "text": ("Privacy Act 2020 (New Zealand), Crown copyright, reusable New Zealand legislation "
                 "(legislation.govt.nz). Principle and section numbers referenced; titles are Axoltek's own "
                 "paraphrases. No endorsement by the New Zealand Government or the Privacy Commissioner is "
                 "implied. Not a legal interpretation."),
    },
    "fw-mx-lfpdppp": {
        "label": "Mexico LFPDPPP 2025", "kind": "framework", "status": "verify",
        "catalogue": "mx-lfpdppp-2025.json",
        "licence": "Mexican federal legislation (reuse of the legal text to verify, counsel Q21)",
        "terms_url": "https://www.diputados.gob.mx/LeyesBiblio/",
        "text": ("Ley Federal de Protección de Datos Personales en Posesión de los Particulares, cited as "
                 "LFPDPPP (DOF 2025-03-20); official text published by the Cámara de Diputados. "
                 "Principle-based ids and titles are Axoltek's own English paraphrases. No endorsement by any "
                 "Mexican authority is implied. Not a legal interpretation."),
    },
}

# Sources every report uses: CVE / CVSS facts (NVD), EPSS prioritisation and the ATT&CK-based attack
# graph and detections. They are always shown (over-attribution is harmless; under-attribution is not).
CORE_DATA_SOURCES = ("nvd", "epss", "attack")
# Footer order of the data sources.
DATA_SOURCE_ORDER = ("nvd", "kev", "epss", "attack", "msrc", "osv", "osv-sources", "redhat", "ubuntu",
                     "debian", "alpine", "suse", "endoflife")
# Finding ``match_source`` (docs/CREDENTIALED-DEPTH-DESIGN.md 4.4) -> data source keys. Values not
# listed (hardening-rules, winrm-patch) use no third-party data.
MATCH_SOURCE_KEYS = {
    "nvd-banner": ("nvd",),
    "nvd-credentialed": ("nvd",),
    "msrc": ("msrc",),
    "endoflife.date": ("endoflife",),
}
# OSV ecosystem (``match_source: osv:<Ecosystem>``, lower-cased) -> sources with their own attribution.
OSV_ECOSYSTEM_KEYS = {
    "red hat": ("redhat",),
    "ubuntu": ("ubuntu",),
    "debian": ("debian",),
    "alpine": ("alpine",),
    "suse": ("suse",),
    "opensuse": ("suse",),
}
# DATA_ATTRIBUTIONS key -> data/intel-cache/manifest.json ``sources`` key (only to copy fetched_at).
MANIFEST_FEEDS = {"nvd": "nvd", "kev": "cisa_kev", "epss": "epss", "msrc": "msrc", "osv": "osv",
                  "endoflife": "endoflife"}


def source_keys_for_match(match_source):
    """DATA_ATTRIBUTIONS keys for one finding ``match_source`` value (empty tuple when none)."""
    ms = str(match_source or "").strip().lower()
    if not ms:
        return ()
    if ms == "osv" or ms.startswith("osv:"):
        eco = ms.split(":", 1)[1].strip() if ":" in ms else ""
        # Real ecosystems are versioned ("Debian:12", "Ubuntu:22.04:LTS", "Ubuntu:Pro:...",
        # "Red Hat:enterprise_linux:9"); the attribution belongs to the base ecosystem.
        base = eco.split(":", 1)[0].strip()
        return ("osv", "osv-sources") + OSV_ECOSYSTEM_KEYS.get(base, ())
    return MATCH_SOURCE_KEYS.get(ms, ())


def data_sources_used(findings=None, feeds=None, feed_manifest=None):
    """Return the third-party data sources a report used, in footer order.

    ``findings``: finding dicts; their ``match_source`` and ``in_cisa_kev`` / ``kev`` are read.
    ``feeds``: extra DATA_ATTRIBUTIONS keys of kind "data" the report used directly (for example
    ``"kev"`` when the advisories section lists KEV rows). Unknown keys are ignored.
    ``feed_manifest``: the parsed data/intel-cache/manifest.json, read only for ``fetched_at``.

    Each entry is ``{"id", "label", "attribution", "licence", "fetched_at"}``. CORE_DATA_SOURCES
    are always included.
    """
    used = set(CORE_DATA_SOURCES)
    for f in findings or ():
        if not isinstance(f, dict):
            continue
        used.update(source_keys_for_match(f.get("match_source")))
        if f.get("in_cisa_kev") is True or str(f.get("kev", "")).strip().lower() in ("true", "yes"):
            used.add("kev")
    for k in feeds or ():
        a = DATA_ATTRIBUTIONS.get(k) if isinstance(k, str) else None
        if a and a["kind"] == "data":
            used.add(k)
    manifest_sources = {}
    if isinstance(feed_manifest, dict) and isinstance(feed_manifest.get("sources"), dict):
        manifest_sources = feed_manifest["sources"]
    out = []
    for key in DATA_SOURCE_ORDER:
        if key not in used:
            continue
        a = DATA_ATTRIBUTIONS[key]
        rec = manifest_sources.get(MANIFEST_FEEDS.get(key, ""))
        fetched = rec.get("fetched_at") if isinstance(rec, dict) else None
        if key == "osv" and not isinstance(fetched, str) and isinstance(rec, dict):
            # OSV freshness is kept per ecosystem (sources.osv.ecosystems[eco].fetched_at); the
            # top-level value may stay null. Use the newest per-ecosystem ISO-8601 timestamp.
            ecos = rec.get("ecosystems")
            stamps = [e.get("fetched_at") for e in (ecos.values() if isinstance(ecos, dict) else ())
                      if isinstance(e, dict) and isinstance(e.get("fetched_at"), str)
                      and e.get("fetched_at").strip()]
            fetched = max(stamps) if stamps else None
        out.append({"id": key, "label": a["label"], "attribution": a["text"], "licence": a["licence"],
                    "fetched_at": fetched if isinstance(fetched, str) else None})
    return out


TEMPLATE_GLOBALS = {
    "license_id": LICENSE_ID,
    "license_name": LICENSE_NAME,
    "source_url": SOURCE_CODE_URL,
    "website_url": WEBSITE_URL,
    "copyright": LEGAL_COPYRIGHT,
    "attribution": LEGAL_ATTRIBUTION,
    # What a report footer shows when no model supplies ``data_sources_used``: the core sources.
    "default_data_sources": data_sources_used(),
    # id -> verbatim text of every "data" source (the Markdown footer prints these trusted constants).
    "data_attribution_texts": {k: v["text"] for k, v in DATA_ATTRIBUTIONS.items() if v["kind"] == "data"},
}
