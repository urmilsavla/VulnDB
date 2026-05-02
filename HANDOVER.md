# VulnDB — Project Handover

> Read this once end-to-end before touching any file. Every section answers a question the previous maintainer wished they had documented.

---

## 1. What this project is

A self-contained vulnerability reference microservice. It exposes **545+** curated security vulnerability records over a JSON HTTP API and a single-page dark-themed UI, all on **port 8000**. It is consumed by sibling services (VulnPrint, RepGen) for things like enriching scanner findings and generating report content.

It is **read-only** for consumers. There is **no auth, no admin UI, no write API**. New vulnerabilities are added by editing Python seed files and restarting the container — that is the entire authoring workflow.

---

## 2. Stack

| Layer | Choice | Why |
|---|---|---|
| Language | Python 3.11 | Fast iteration on seed data |
| Web framework | Flask 3.0 | Single port for both API + UI |
| ORM | SQLAlchemy 2.0 | Mature, ARRAY column support |
| DB | PostgreSQL 16 | `ARRAY(TEXT)` for multi-value fields |
| Migrations | Alembic | One initial schema; rarely changes |
| Container | Docker Compose | Two services: `postgres` + `app` |

---

## 3. Repository layout

```
VulnDB/
├── docker-compose.yml          # Two services. Postgres has NO host port (conflict with VulnPrint).
├── .env                        # POSTGRES_USER/PASSWORD/DB, DATABASE_URL, SECRET_KEY
├── INTEGRATION.md              # How VulnPrint / external services consume the API
├── HANDOVER.md                 # ← this file
└── app/
    ├── Dockerfile              # python:3.11-slim, runs alembic + seeder + run.py
    ├── requirements.txt        # flask, sqlalchemy, psycopg2-binary, alembic, python-dotenv
    ├── run.py                  # Flask entrypoint, port 8000, debug=True
    ├── alembic.ini
    ├── alembic/
    │   └── versions/
    │       └── 001_initial_schema.py    # categories + vulnerabilities tables
    └── vulndb/
        ├── __init__.py         # create_app() — Flask factory, registers blueprints
        ├── config.py           # reads DATABASE_URL from env
        ├── database.py         # engine, scoped_session (db_session), init_db()
        ├── models.py           # Category, Vulnerability, SeverityEnum  ← READ THIS
        ├── templates/
        │   └── index.html      # Single-page dark UI
        ├── blueprints/
        │   ├── ui.py           # Renders index.html at /
        │   └── api/
        │       ├── __init__.py # api_bp blueprint, url_prefix=/api
        │       ├── vulns.py    # /api/vulns, /api/vulns/<slug>, /api/stats
        │       ├── search.py   # /api/search
        │       └── categories.py # /api/categories
        └── seed/
            ├── seeder.py       # ← Idempotent loader. Imports every data file.
            └── data/
                ├── web.py            (47)   # base web — has parent slugs sqli, xss, etc.
                ├── web_extended.py   (31)   # extra web vulns
                ├── web_extended2.py  (31)   # extra web vulns batch 2
                ├── web_extended3.py  (31)   # foundational classics (stacked SQLi, etc.)
                ├── api.py            (13)   # OWASP API Top 10
                ├── api_extended.py   (20)
                ├── api_extended2.py  (20)
                ├── mobile.py         (16)   # OWASP Mobile Top 10
                ├── mobile_extended.py (22)
                ├── mobile_extended2.py (20)
                ├── network.py        (10)
                ├── llm.py            (11)   # OWASP LLM Top 10
                ├── cloud.py          (22)
                └── active_directory.py (21)
```

---

## 4. Data model — `app/vulndb/models.py`

There are **only two tables**.

### `categories`
| column | type | notes |
|---|---|---|
| `id` | int PK | |
| `name` | varchar(100) | "Web", "API", … |
| `slug` | varchar(100) UNIQUE | "web", "api", "active-directory" — kebab-case |
| `description` | text | |

### `vulnerabilities`
| column | type | notes |
|---|---|---|
| `id` | int PK | Internal only — **don't expose externally** |
| `slug` | varchar(200) UNIQUE INDEX | **Stable public identifier**. Kebab-case. |
| `title` | varchar(300) | Display title |
| `category_id` | int FK → categories | |
| `parent_id` | int FK → vulnerabilities (nullable) | Self-ref for subtypes (xss → xss-reflected) |
| `severity` | ENUM | `Critical \| High \| Medium \| Low \| Informational` |
| `platform_tags` | TEXT[] | `["web"]`, `["Android", "iOS"]`, `["AWS"]` |
| `description` | text | 4–5 sentence paragraph |
| `impact` | text | 3–4 sentence paragraph |
| `mitigations` | TEXT[] | 4–5 bullet strings |
| `cwe_ids` | TEXT[] | `["CWE-79", "CWE-352"]` |
| `owasp_refs` | TEXT[] | `["A03:2021"]`, `["API1:2023"]` |
| `cve_ids` | TEXT[] | Optional |
| `scenario` | text (nullable) | Concrete attacker scenario |
| `references` | TEXT[] | URLs |
| `tags` | TEXT[] | Free-form tags for filtering |
| `created_at` / `updated_at` | timestamp | Auto-managed |

### Critical model gotcha — `SeverityEnum.values_callable`

```python
severity = Column(SAEnum(SeverityEnum, values_callable=lambda obj: [e.value for e in obj]), ...)
```

**Do not remove `values_callable`.** Without it, SQLAlchemy uses Python enum *names* (`HIGH`) and PostgreSQL rejects them because the migration created the enum with title-case *values* (`High`). This already broke the project once.

---

## 5. The seeder — `app/vulndb/seed/seeder.py`

Runs automatically inside the container on every start (`alembic upgrade head && python -m vulndb.seed.seeder && python run.py`).

### What it does

1. **Pass 0:** Upsert all `CATEGORIES` (the seven hardcoded categories).
2. **Pass 1:** Insert every vuln where `parent_slug is None`. Build a `slug → id` map.
3. **Pass 2:** Insert every vuln where `parent_slug is not None`, looking up the parent ID via the map.

It is **idempotent**: existing slugs are skipped. You can restart the container freely.

### How a new data file gets picked up

You **must** import it explicitly in `seeder.py`. Pattern:

```python
from .data.your_new_file import YOUR_NEW_VULNS

ALL_VULNS = (
    WEB_VULNS + WEB_EXTENDED_VULNS + WEB_EXTENDED2_VULNS + WEB_EXTENDED3_VULNS
    + API_VULNS + API_EXTENDED_VULNS + API_EXTENDED2_VULNS
    + MOBILE_VULNS + MOBILE_EXTENDED_VULNS + MOBILE_EXTENDED2_VULNS
    + NETWORK_VULNS + LLM_VULNS
    + CLOUD_VULNS + AD_VULNS
    + YOUR_NEW_VULNS         # ← add here
)
```

### Variable naming gotcha

The original `web.py`, `api.py`, `mobile.py`, `network.py`, `llm.py` files use the variable name `VULNERABILITIES`. All later extension files use a unique name (`WEB_EXTENDED2_VULNS`, `CLOUD_VULNS`, etc.) so the imports don't collide. **Use a unique variable name in every new file.**

---

## 6. Categories — there are seven

| slug | name | description |
|---|---|---|
| `web` | Web | Web application vulnerabilities |
| `api` | API | REST, GraphQL, gRPC |
| `mobile` | Mobile | iOS and Android |
| `network` | Network/Infra | Network and infrastructure |
| `llm` | LLM / AI | LLM and AI system vulnerabilities |
| `cloud` | Cloud & Containers | Cloud platform, container, IaC |
| `active-directory` | Active Directory | Windows AD and Kerberos |

To add a new category: append to the `CATEGORIES` list in `seeder.py`. Slug must be kebab-case and unique. Then any vuln with `category_slug: "your-new-cat"` will be linked correctly.

---

## 7. Adding a new vulnerability — full template

Drop this dict into the appropriate file's list and restart Docker. Every field shown is required unless marked optional.

```python
{
    "slug": "lowercase-kebab-case-unique",          # REQUIRED — stable public ID
    "title": "Display Title — No Prefixes Like 'A03:'",  # REQUIRED
    "category_slug": "web",                          # REQUIRED — must match a category
    "parent_slug": None,                             # or "sqli" / "xss" / etc. for a subtype
    "severity": "High",                              # REQUIRED — exactly one of:
                                                     #   Critical | High | Medium | Low | Informational
    "platform_tags": ["web"],                        # REQUIRED — array of strings
    "description": (                                 # REQUIRED — 4–5 sentence paragraph
        "What the vulnerability is, how it works, and the relevant variants. "
        "Mention the conditions under which it manifests. Stay technical. "
        "Avoid marketing language and avoid the words 'simply' or 'just'."
    ),
    "impact": (                                      # REQUIRED — 3–4 sentences
        "What an attacker achieves. Concrete consequences (data exfiltration, "
        "RCE, account takeover). Mention real-world examples or breaches if relevant."
    ),
    "mitigations": [                                 # REQUIRED — 4–5 bullets
        "Most important defence first",
        "Each bullet is a single actionable sentence",
        "Use imperative mood: 'Do X', 'Configure Y', 'Disable Z'",
        "Reference specific config flags / library names where possible",
        "Last bullet often: testing/monitoring guidance",
    ],
    "cwe_ids": ["CWE-89"],                           # REQUIRED — array; can be empty []
    "owasp_refs": ["A03:2021"],                      # REQUIRED — array; can be empty []
                                                     # Format: "A03:2021", "API1:2023", "M4:2024"
    "cve_ids": [],                                   # REQUIRED array; can be empty
    "scenario": (                                    # OPTIONAL but strongly recommended
        "A 2–4 sentence concrete attacker scenario showing the exact request, "
        "payload, or steps. Makes the entry useful to consumers like VulnPrint."
    ),
    "references": [                                  # REQUIRED array; usually 1–3 URLs
        "https://owasp.org/www-community/...",
        "https://portswigger.net/web-security/...",
    ],
    "tags": ["sqli", "injection", "web"],           # REQUIRED — free-form lowercase tags
},
```

### Style rules (enforced by convention, not code)

- **No prefixes in titles.** Don't write `"M1 — Improper Credential Usage"` or `"LLM01 — Prompt Injection"`. Just `"Improper Credential Usage"`. The user explicitly rejected those prefixes.
- **Description = paragraph prose.** Not bullets. 4–5 sentences. Real technical depth.
- **Impact = consequences only.** Don't repeat the description. What does the attacker get?
- **Mitigations = imperative bullets.** Each bullet is a single concrete action.
- **Scenario = a story.** Use specific tools (Frida, Burp, sqlmap, etc.), specific HTTP requests, specific values.
- **Use real CWE / OWASP IDs.** `CWE-89` not `89`. `A03:2021` not `A03`.
- **Lowercase, kebab-case slug.** `jwt-algorithm-confusion`, not `JWT_Algorithm_Confusion`.

---

## 8. Subtype (parent / child) pattern

Vulnerabilities form a one-level hierarchy. SQL Injection is a parent; UNION-based, blind boolean, blind time, error-based, second-order are children.

```python
# Parent
{"slug": "sqli", "title": "SQL Injection", "parent_slug": None, ...}

# Children
{"slug": "sqli-union",          "parent_slug": "sqli", ...}
{"slug": "sqli-blind-boolean",  "parent_slug": "sqli", ...}
{"slug": "sqli-stacked-queries","parent_slug": "sqli", ...}
```

The seeder inserts parents first (pass 1), then children (pass 2). If you reference a `parent_slug` that doesn't exist, you'll see a `[!] parent 'xxx' not found ... — skipping` warning in the container logs and the vuln won't be inserted.

### Existing parent slugs you can reuse

These already exist in `web.py` / `web_extended.py`. Use them as `parent_slug` for new variants:

```
sqli, xss, ssrf, xxe, csrf, idor, path-traversal,
command-injection, ssti, insecure-deserialization,
http-request-smuggling, jwt-vulnerabilities, race-condition
```

---

## 9. Slug rules — the #1 source of bugs

Slugs are **globally unique across the entire database**. Two seed files cannot define the same slug.

The project has hit duplicate-slug crashes twice during development:
- `s3-bucket-misconfiguration` was in both `network.py` and `cloud.py` → renamed to `s3-bucket-misconfiguration-network` in network.
- `subdomain-takeover-web` was in both `web_extended.py` and `web_extended2.py` → renamed to `subdomain-takeover-cookie-hijack` in the second file.

### Pre-commit check

Run this before rebuilding to catch dupes early:

```bash
grep -rh '"slug":' app/vulndb/seed/data/ | sort | uniq -d
```

Empty output = clean. Any output = a duplicate to rename.

---

## 10. Operational workflow

### Adding new vulns (the 99% case)

```bash
# 1. Edit the relevant data file, or create a new one and import it in seeder.py
# 2. Check for duplicate slugs
grep -rh '"slug":' app/vulndb/seed/data/ | sort | uniq -d
# 3. Hot-restart the app container — seeder runs automatically and is idempotent
docker-compose restart app
# 4. Watch logs for parent_slug warnings or errors
docker logs vulndb_app --tail 30
# 5. Verify the count went up
curl -s http://localhost:8000/api/stats | grep total
```

### Schema or model changes (rare)

```bash
# 1. Edit models.py, generate Alembic migration
docker-compose exec app alembic revision --autogenerate -m "add foo column"
# 2. Apply
docker-compose exec app alembic upgrade head
```

### Full clean rebuild (when DB state is wedged)

```bash
docker-compose down -v               # -v wipes the volume
docker-compose up --build -d
sleep 15
docker logs vulndb_app | tail -20    # confirm "Seeding complete — N inserted"
```

`-v` is destructive but safe — all data is in seed files.

### Debugging a failed seed

The seeder rolls back on the first error. Look for:
- `UniqueViolation: duplicate key value` → run the dedup grep.
- `parent 'xxx' not found` → fix the `parent_slug` value to match an existing parent.
- `invalid input value for enum severityenum: "HIGH"` → the `values_callable` was removed from `models.py`. Restore it.
- `cannot import name 'XXX_VULNS'` → variable name in the data file doesn't match the import in `seeder.py`.

---

## 11. API endpoints (consumer view)

Full reference is in [INTEGRATION.md](INTEGRATION.md). Quick summary:

| Endpoint | Purpose |
|---|---|
| `GET /api/stats` | Counts by category and severity |
| `GET /api/categories` | Categories with vuln counts |
| `GET /api/vulns?category=&severity=&platform=&tag=&page=&page_size=&parent_only=` | Filterable list |
| `GET /api/vulns/{slug}` | Full detail + variants |
| `GET /api/search?q=&category=&severity=&platform=&cwe=` | Full-text search |
| `GET /` | Single-page UI |

The UI calls these same endpoints — there is no separate API for the UI.

---

## 12. Current state (snapshot)

- **545 entries** total (verify with `curl -s http://localhost:8000/api/stats`)
- **7 categories**
- Severity mix: ~61 Critical, ~159 High, ~85 Medium, ~10 Low, 0 Informational
- Per-category counts: Web 180, API 103, Mobile 88, Network 50, Cloud 42, LLM 41, AD 41

### Current coverage gaps (good places to expand)

- **Network/Infra is small (10).** Could grow to 30+ with VPN issues, BGP attacks, DNS attacks, ICMP variants, MITM techniques.
- **LLM (11)** covers OWASP LLM Top 10 only. Could add: agent prompt-injection chains, tool poisoning, data exfiltration via embeddings, model inversion attacks.
- **Mobile gaps:** iOS-specific is light vs Android. Could add more iOS Keychain edge cases, App Group sharing leaks, Universal Link hijacking variants.
- **API:** GraphQL gets some coverage; gRPC, SOAP, AsyncAPI/event-driven could grow.
- **Cloud:** AWS-heavy. GCP and Azure-specific entries are underrepresented.
- **No dedicated category for:** IoT/embedded, hardware, ICS/SCADA, blockchain/Web3, supply-chain (covered scattered across other categories).

---

## 13. User preferences observed during the project

These came from explicit user feedback. Honor them on every new vuln:

1. **No `M1 — `, `LLM04 — ` prefixes in titles.** Plain titles only.
2. **Quality matters but quantity also matters.** "If u are a CISO of best cybersecurity company, will u be happy with N entries?" is the standard.
3. **Foundational issues count.** The user pointed out that "stacked SQLi" was missing despite advanced entries existing. Don't skip the basics in pursuit of exotic vulns.
4. **Description / Impact / Mitigations are paragraphs and bullets, not slogans.** Real technical content per the original spec (4–5 sentence description, 3–4 sentence impact, 4–5 mitigations).
5. **Scenarios should be concrete.** Real tools, real payloads, real numbers — not "an attacker could exploit this."

---

## 14. Network / deployment context

VulnDB shares a host with two other services that already use specific ports:

- **VulnPrint** (Spring Boot) — has its own PostgreSQL on host port 5432.
- **RepGen** (Node.js) — runs on its own port.

**Therefore:**
- VulnDB's PostgreSQL has **no `ports:` mapping** in `docker-compose.yml`. It is reachable only inside the `vulndb_default` Docker network. Don't add a `5432:5432` mapping — it will conflict.
- VulnDB's app container publishes `8000:8000`. That's the only public port.
- Other services consume VulnDB by either (a) joining the `vulndb_default` Docker network and calling `http://vulndb_app:8000`, or (b) calling `http://localhost:8000` if running on the host.

See [INTEGRATION.md](INTEGRATION.md) for the consumer-side integration code (Spring Boot RestClient example).

---

## 15. Files Gemini will edit most often

In rough order of frequency:

1. **`app/vulndb/seed/data/<category>.py` or `<category>_extendedN.py`** — adding new vulnerabilities
2. **`app/vulndb/seed/seeder.py`** — only when adding a brand-new data file or category
3. **`app/vulndb/templates/index.html`** — only for UI tweaks
4. **`app/vulndb/blueprints/api/*.py`** — only for new endpoints or filters
5. **`app/vulndb/models.py`** — almost never (would require Alembic migration)

---

## 16. Quick-start for Gemini's first session

```bash
# 1. Verify the project is up
curl -s http://localhost:8000/api/stats | head

# 2. Read the model and the seeder once
cat app/vulndb/models.py
cat app/vulndb/seed/seeder.py

# 3. Read one existing data file to learn the entry format
head -80 app/vulndb/seed/data/web_extended3.py

# 4. Pick a coverage gap from section 12, add 5–10 entries to a new file
#    (e.g. app/vulndb/seed/data/network_extended.py)

# 5. Import the new file in seeder.py and add the variable to ALL_VULNS

# 6. Sanity check for duplicate slugs
grep -rh '"slug":' app/vulndb/seed/data/ | sort | uniq -d   # must be empty

# 7. Restart and verify
docker-compose restart app
sleep 8
docker logs vulndb_app --tail 20      # look for "Seeding complete — N inserted"
curl -s http://localhost:8000/api/stats   # total should be higher
```

---

## 17. Things NOT to do

- **Don't change existing slugs.** External consumers (VulnPrint, RepGen) store slugs as foreign keys.
- **Don't remove `values_callable` from `SeverityEnum` in models.py.** Breaks PostgreSQL enum insertion.
- **Don't add a `ports:` mapping for postgres in docker-compose.yml.** Port 5432 conflicts with VulnPrint's database.
- **Don't add an admin UI, write API, or auth layer.** Out of scope. This is a pure read-only reference service.
- **Don't use generic CWE/OWASP placeholders.** If you don't know the right CWE, leave the array empty — don't guess.
- **Don't skip `description`, `impact`, or `mitigations`.** Empty or one-line content makes the entry useless.
- **Don't write titles with prefixes like "M1 — " or "API1: ".** Plain titles only.
- **Don't trust your own slug — run the dedup grep before every restart.**

---

That's the whole project. Hand the file to Gemini, let it read this top-to-bottom, and it can be productive within one session.
