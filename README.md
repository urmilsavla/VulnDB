# VulnDB

A self-contained vulnerability reference microservice. Exposes **545+** curated security vulnerability records over a JSON HTTP API and a single-page UI on port **8000**.

Built to be consumed by sibling services (vulnerability scanners, report generators, ticketing integrations) for enriching findings with structured descriptions, impact analysis, mitigations, CWE/OWASP mappings, and concrete attacker scenarios.

---

## What's inside

- **545+ vulnerability entries** across 7 categories (Web, API, Mobile, Cloud & Containers, Active Directory, LLM/AI, Network/Infra)
- **Full OWASP Top 10 coverage** — Web (2021), API (2023), Mobile (2024), LLM (2025)
- **Foundational classics** (XSS variants, SQLi family, CSRF, SSRF, XXE, IDOR, deserialization) **and** advanced topics (Kerberoasting, Golden Ticket, ADCS ESC1/ESC8, prompt injection, container escape, JWT algorithm confusion)
- **Subtype hierarchy** — parent vulns (e.g. `sqli`, `xss`) with child variants (`sqli-stacked-queries`, `xss-reflected`, etc.)
- **Read-only REST API** — no auth, no admin UI, no write endpoints
- **Single-page dark-themed UI** — search, category/severity/platform filters, expandable detail view

---

## Tech stack

| Layer | Choice |
|---|---|
| Language | Python 3.11 |
| Web framework | Flask 3 |
| ORM | SQLAlchemy 2 |
| Database | PostgreSQL 16 |
| Migrations | Alembic |
| Container | Docker Compose |

---

## Quick start

```bash
# 1. Clone and configure
git clone <repo-url> vulndb
cd vulndb
cp .env.example .env             # edit values if you want non-default credentials

# 2. Build and start
docker-compose up --build -d

# 3. Wait ~15s for the seeder to populate the database, then verify
curl http://localhost:8000/api/stats

# 4. Open the UI
# → http://localhost:8000
```

The container automatically runs `alembic upgrade head` and the seeder on every start, so the database is always in sync with the seed files.

---

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/stats` | Total counts grouped by category and severity |
| `GET` | `/api/categories` | All categories with vuln counts |
| `GET` | `/api/vulns` | Paginated, filterable list |
| `GET` | `/api/vulns/{slug}` | Full detail for one vuln (includes child variants) |
| `GET` | `/api/search?q=...` | Full-text search (title, description, impact, CWE, OWASP, tags, CVE) |

Filters supported on `/api/vulns` and `/api/search`: `category`, `severity`, `platform`, `tag`, `cwe`, `parent_only`, `page`, `page_size`.

Full integration guide with Spring Boot examples, response schemas, and networking topology is in **[INTEGRATION.md](INTEGRATION.md)**.

---

## Adding new vulnerabilities

1. Open the appropriate file under `app/vulndb/seed/data/` (`web_extended3.py`, `api_extended2.py`, etc.) or create a new one.
2. Append a new dict using the template documented in **[HANDOVER.md](HANDOVER.md#7-adding-a-new-vulnerability--full-template)**.
3. If you created a new file, import it in `app/vulndb/seed/seeder.py` and add the variable to `ALL_VULNS`.
4. Check for duplicate slugs:
   ```bash
   grep -rh '"slug":' app/vulndb/seed/data/ | sort | uniq -d
   ```
5. Restart the app container — the seeder is idempotent and runs automatically:
   ```bash
   docker-compose restart app
   docker logs vulndb_app --tail 20
   ```

The `slug` field is the stable public identifier — never rename an existing slug, as external consumers reference it.

---

## Project structure

```
.
├── docker-compose.yml          # postgres + app services
├── .env.example                # template; copy to .env (which is gitignored)
├── README.md                   # this file
├── INTEGRATION.md              # consumer-side integration guide (Spring Boot example)
├── HANDOVER.md                 # full maintainer reference (data model, slug rules, gotchas)
└── app/
    ├── Dockerfile
    ├── requirements.txt
    ├── run.py
    ├── alembic/                # database migrations
    └── vulndb/
        ├── models.py           # SQLAlchemy models
        ├── database.py
        ├── blueprints/
        │   ├── ui.py
        │   └── api/            # /api/vulns, /api/search, /api/categories, /api/stats
        ├── templates/
        │   └── index.html      # single-page UI
        └── seed/
            ├── seeder.py       # idempotent loader
            └── data/           # 14 vulnerability data files (545+ entries)
```

---

## Documentation

- **[INTEGRATION.md](INTEGRATION.md)** — How external services consume the VulnDB API. Includes Spring Boot `RestClient` examples, full endpoint reference with sample responses, Docker networking options, and caching recommendations.
- **[HANDOVER.md](HANDOVER.md)** — Complete maintainer reference. Data model, seeder mechanics, slug rules, parent/child pattern, common errors and their fixes, style guide for new entries, current coverage gaps.

---

## Common Issues / Troubleshooting

### Java: `package org.springframework.security.crypto.bcrypt does not exist`
If you hit this compiler error in your consumer application, you are missing the `spring-security-crypto` dependency. 
- **Maven:** Add `<dependency><groupId>org.springframework.security</groupId><artifactId>spring-security-crypto</artifactId></dependency>` to your `pom.xml`.
- **Gradle:** Add `implementation 'org.springframework.security:spring-security-crypto'` to your `build.gradle`.

Refer to **[INTEGRATION.md](INTEGRATION.md#51-dependencies)** for more details.

---

## Operational notes

- **PostgreSQL has no host port mapping** — it is reachable only inside the `vulndb_default` Docker network. This is intentional to avoid conflicts with other PostgreSQL instances on the host.
- **The seeder is idempotent** — restart the container as often as you like; existing slugs are skipped, only new ones are inserted.
- **The model uses `SeverityEnum.values_callable`** — do not remove this from `models.py`, it is required for PostgreSQL enum compatibility.
- **No authentication** — VulnDB is designed as a trusted internal reference service. Do not expose it to the public internet without adding an authentication proxy.

---

## License

MIT — see [LICENSE](LICENSE).
