"""
Idempotent seeder — safe to run on every startup.
Inserts only entries whose slug does not already exist.
"""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))

from vulndb.config import Config
from vulndb.database import Base
from vulndb.models import Category, Vulnerability, SeverityEnum

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from .data.web import VULNERABILITIES as WEB_VULNS
from .data.api import VULNERABILITIES as API_VULNS
from .data.mobile import VULNERABILITIES as MOBILE_VULNS
from .data.network import VULNERABILITIES as NETWORK_VULNS
from .data.llm import VULNERABILITIES as LLM_VULNS
from .data.web_extended import VULNERABILITIES as WEB_EXTENDED_VULNS
from .data.web_extended2 import WEB_EXTENDED2_VULNS
from .data.web_extended3 import WEB_EXTENDED3_VULNS
from .data.web_extended4 import WEB_EXTENDED4_VULNS
from .data.extended_vulns_new import WEB_EXTENDED4_VULNS as WEB_EXTENDED5_VULNS, API_EXTENDED4_VULNS as API_EXTENDED5_VULNS
from .data.api_extended import API_EXTENDED_VULNS
from .data.api_extended2 import API_EXTENDED2_VULNS
from .data.api_extended3 import API_EXTENDED3_VULNS
from .data.api_extended4 import API_EXTENDED4_VULNS
from .data.mobile_extended import MOBILE_EXTENDED_VULNS
from .data.mobile_extended2 import MOBILE_EXTENDED2_VULNS
from .data.mobile_extended3 import MOBILE_EXTENDED3_VULNS
from .data.cloud import CLOUD_VULNS
from .data.cloud_extended import CLOUD_EXTENDED_VULNS
from .data.active_directory import AD_VULNS
from .data.active_directory_extended import AD_EXTENDED_VULNS
from .data.network_extended import NETWORK_EXTENDED_VULNS
from .data.network_extended2 import NETWORK_EXTENDED2_VULNS
from .data.llm_extended import LLM_EXTENDED_VULNS
from .data.llm_extended2 import LLM_EXTENDED2_VULNS

CATEGORIES = [
    {"slug": "web",              "name": "Web",                "description": "Web application vulnerabilities"},
    {"slug": "api",              "name": "API",                "description": "API-specific vulnerabilities (REST, GraphQL, gRPC)"},
    {"slug": "mobile",           "name": "Mobile",             "description": "iOS and Android application vulnerabilities"},
    {"slug": "network",          "name": "Network/Infra",      "description": "Network, infrastructure, and cloud vulnerabilities"},
    {"slug": "llm",              "name": "LLM / AI",           "description": "Large Language Model and AI system vulnerabilities"},
    {"slug": "cloud",            "name": "Cloud & Containers", "description": "Cloud platform, container, and IaC security vulnerabilities"},
    {"slug": "active-directory", "name": "Active Directory",   "description": "Windows Active Directory and Kerberos attack techniques"},
]

ALL_VULNS = (
    WEB_VULNS + WEB_EXTENDED_VULNS + WEB_EXTENDED2_VULNS + WEB_EXTENDED3_VULNS + WEB_EXTENDED4_VULNS + WEB_EXTENDED5_VULNS
    + API_VULNS + API_EXTENDED_VULNS + API_EXTENDED2_VULNS + API_EXTENDED3_VULNS + API_EXTENDED4_VULNS + API_EXTENDED5_VULNS
    + MOBILE_VULNS + MOBILE_EXTENDED_VULNS + MOBILE_EXTENDED2_VULNS + MOBILE_EXTENDED3_VULNS
    + NETWORK_VULNS + NETWORK_EXTENDED_VULNS + NETWORK_EXTENDED2_VULNS
    + LLM_VULNS + LLM_EXTENDED_VULNS + LLM_EXTENDED2_VULNS
    + CLOUD_VULNS + CLOUD_EXTENDED_VULNS + AD_VULNS + AD_EXTENDED_VULNS
)


def seed():
    engine = create_engine(Config.DATABASE_URL, pool_pre_ping=True)
    Session = sessionmaker(bind=engine)
    session = Session()

    try:
        # ── categories ────────────────────────────────────────────────────────
        cat_map = {}
        for cat_data in CATEGORIES:
            existing = session.query(Category).filter_by(slug=cat_data["slug"]).first()
            if not existing:
                cat = Category(**cat_data)
                session.add(cat)
                session.flush()
                cat_map[cat_data["slug"]] = cat
                print(f"  [+] category: {cat_data['name']}")
            else:
                cat_map[cat_data["slug"]] = existing

        session.commit()

        # ── pass 1: insert parent vulns (parent_slug is None) ─────────────────
        slug_to_id = {}
        existing_slugs = {v.slug for v in session.query(Vulnerability.slug).all()}

        parents = [v for v in ALL_VULNS if v.get("parent_slug") is None]
        children = [v for v in ALL_VULNS if v.get("parent_slug") is not None]

        inserted = 0
        skipped = 0

        for entry in parents:
            if entry["slug"] in existing_slugs:
                v = session.query(Vulnerability).filter_by(slug=entry["slug"]).first()
                slug_to_id[entry["slug"]] = v.id
                skipped += 1
                continue

            cat = cat_map.get(entry["category_slug"])
            if not cat:
                print(f"  [!] unknown category '{entry['category_slug']}' for {entry['slug']} — skipping")
                continue

            vuln = Vulnerability(
                slug=entry["slug"],
                title=entry["title"],
                category_id=cat.id,
                parent_id=None,
                severity=SeverityEnum(entry["severity"]),
                platform_tags=entry.get("platform_tags", []),
                description=entry["description"],
                impact=entry["impact"],
                mitigations=entry.get("mitigations", []),
                cwe_ids=entry.get("cwe_ids", []),
                owasp_refs=entry.get("owasp_refs", []),
                cve_ids=entry.get("cve_ids", []),
                scenario=entry.get("scenario"),
                references=entry.get("references", []),
                tags=entry.get("tags", []),
            )
            session.add(vuln)
            session.flush()
            slug_to_id[entry["slug"]] = vuln.id
            inserted += 1

        session.commit()

        # ── pass 2: insert children ────────────────────────────────────────────
        for entry in children:
            if entry["slug"] in existing_slugs:
                skipped += 1
                continue

            parent_id = slug_to_id.get(entry.get("parent_slug"))
            if parent_id is None:
                print(f"  [!] parent '{entry['parent_slug']}' not found for {entry['slug']} — skipping")
                continue

            cat = cat_map.get(entry["category_slug"])
            if not cat:
                print(f"  [!] unknown category '{entry['category_slug']}' for {entry['slug']} — skipping")
                continue

            vuln = Vulnerability(
                slug=entry["slug"],
                title=entry["title"],
                category_id=cat.id,
                parent_id=parent_id,
                severity=SeverityEnum(entry["severity"]),
                platform_tags=entry.get("platform_tags", []),
                description=entry["description"],
                impact=entry["impact"],
                mitigations=entry.get("mitigations", []),
                cwe_ids=entry.get("cwe_ids", []),
                owasp_refs=entry.get("owasp_refs", []),
                cve_ids=entry.get("cve_ids", []),
                scenario=entry.get("scenario"),
                references=entry.get("references", []),
                tags=entry.get("tags", []),
            )
            session.add(vuln)
            inserted += 1

        session.commit()
        print(f"\n  Seeding complete — {inserted} inserted, {skipped} already existed.")

    except Exception as e:
        session.rollback()
        print(f"  [ERROR] Seeding failed: {e}")
        raise
    finally:
        session.close()


if __name__ == "__main__":
    print("Running VulnDB seeder...")
    seed()
    print("Done.")
