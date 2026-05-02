# VulnDB Integration Guide

How to call the VulnDB microservice from another application (e.g. **VulnPrint**, **RepGen**, or any other consumer).

---

## 1. Overview

VulnDB is a read-only HTTP microservice exposing **545+** vulnerability records over a JSON REST API. Any consumer (Spring Boot, Node, Python, etc.) calls it over plain HTTP — no authentication, no SDK, no schema sharing required.

- **Base URL (host network):** `http://localhost:8000`
- **Base URL (Docker network):** `http://vulndb_app:8000`
- **Content type:** `application/json` on every response
- **Auth:** none — VulnDB is an internal reference service

---

## 2. Network Topology

VulnDB runs in its own `docker-compose` stack. There are two ways VulnPrint can reach it:

### Option A — Same Docker network (recommended)

Attach VulnPrint's container to the `vulndb_default` network. Use the service hostname `vulndb_app`:

```yaml
# in VulnPrint's docker-compose.yml
services:
  vulnprint:
    # ...
    networks:
      - default          # VulnPrint's own network
      - vulndb_default   # join VulnDB's network

networks:
  vulndb_default:
    external: true       # network is created by VulnDB compose
```

Then point VulnPrint at `http://vulndb_app:8000`. No port needs to be published on the host.

### Option B — Host port (simpler, less isolated)

VulnDB already publishes `8000:8000`. Any process on the host (including VulnPrint running natively or in a different compose project) can call `http://localhost:8000` (or `http://host.docker.internal:8000` from inside another container).

---

## 3. Endpoint Reference

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/stats` | Total counts grouped by category and severity |
| `GET` | `/api/categories` | List all categories with vuln counts |
| `GET` | `/api/vulns` | Paginated, filterable list of vulnerabilities |
| `GET` | `/api/vulns/{slug}` | Full detail for one vulnerability (includes child variants) |
| `GET` | `/api/search?q=...` | Full-text search across title, description, impact, CWE, OWASP, tags, CVE |

### Common query parameters

Apply to `/api/vulns` and `/api/search`:

| Parameter | Example | Notes |
|---|---|---|
| `category` | `web`, `api`, `mobile`, `network`, `llm`, `cloud`, `active-directory` | Filter by category slug |
| `severity` | `Critical`, `High`, `Medium`, `Low`, `Informational` | Title-case, exact match |
| `platform` | `Android`, `iOS`, `AWS`, `Kubernetes`, `Windows`, `web`, `api` | Matches any value in `platform_tags` |
| `tag` | `xss`, `sqli`, `kerberos` | Matches any value in `tags` (vulns endpoint only) |
| `cwe` | `CWE-89` | Matches any value in `cwe_ids` (search endpoint only) |
| `parent_only` | `true` | Returns only top-level vulns, no subtype variants (vulns endpoint only) |
| `page` | `1` | 1-indexed; default 1 |
| `page_size` | `20` | 1–100; default 20 |

---

## 4. Sample Responses

### `GET /api/stats`

```json
{
  "total": 545,
  "by_category": [
    {"slug": "web",              "name": "Web",                "count": 180},
    {"slug": "api",              "name": "API",                "count": 103},
    {"slug": "mobile",           "name": "Mobile",             "count": 88},
    {"slug": "network",          "name": "Network/Infra",      "count": 50},
    {"slug": "cloud",            "name": "Cloud & Containers", "count": 42},
    {"slug": "llm",              "name": "LLM / AI",           "count": 41},
    {"slug": "active-directory", "name": "Active Directory",   "count": 41}
  ],
  "by_severity": [
    {"severity": "Critical",      "count": 61},
    {"severity": "High",          "count": 159},
    {"severity": "Medium",        "count": 85},
    {"severity": "Low",           "count": 10}
  ]
}
```

### `GET /api/vulns?category=web&severity=Critical&page=1&page_size=2`

```json
{
  "total": 38,
  "page": 1,
  "page_size": 2,
  "data": [
    {
      "id": 11,
      "slug": "sqli",
      "title": "SQL Injection",
      "category": "web",
      "category_name": "Web",
      "severity": "Critical",
      "platform_tags": ["web"],
      "description": "...",
      "impact": "...",
      "mitigations": ["...", "..."],
      "cwe_ids": ["CWE-89"],
      "owasp_refs": ["A03:2021"],
      "cve_ids": [],
      "scenario": "...",
      "references": ["https://owasp.org/..."],
      "tags": ["sqli", "injection", "web"],
      "parent_slug": null,
      "parent_title": null,
      "created_at": "2026-05-02T15:02:00",
      "updated_at": "2026-05-02T15:02:00"
    }
  ]
}
```

### `GET /api/vulns/sqli-stacked-queries`

```json
{
  "id": 301,
  "slug": "sqli-stacked-queries",
  "title": "SQL Injection — Stacked Queries",
  "category": "web",
  "severity": "Critical",
  "description": "...",
  "impact": "...",
  "mitigations": ["..."],
  "cwe_ids": ["CWE-89"],
  "owasp_refs": ["A03:2021"],
  "parent_slug": "sqli",
  "parent_title": "SQL Injection",
  "variants": []
}
```

`/api/vulns/{slug}` is the only endpoint that includes a populated `variants` array (the child subtypes for a parent vuln).

### `GET /api/search?q=jwt`

```json
{
  "query": "jwt",
  "total": 7,
  "page": 1,
  "page_size": 20,
  "data": [ /* same shape as /api/vulns */ ]
}
```

### Errors

| Status | Body | Meaning |
|---|---|---|
| `404` | `{"error": "Not found"}` | Slug doesn't exist (only on `/api/vulns/{slug}`) |
| `500` | Flask default HTML | Server error — check VulnDB logs |

Filter values that don't match any record return an empty `data: []` with `total: 0` (not a 4xx).

---

## 5. Spring Boot Integration (VulnPrint)

### 5.1 Dependencies

If you encounter `java: package org.springframework.security.crypto.bcrypt does not exist`, you are missing the Spring Security Crypto dependency. Ensure your `pom.xml` (Maven) or `build.gradle` (Gradle) includes the following:

**Maven:**
```xml
<dependencies>
    <!-- Core Web Support -->
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    
    <!-- Required for BCrypt and other crypto utilities -->
    <dependency>
        <groupId>org.springframework.security</groupId>
        <artifactId>spring-security-crypto</artifactId>
    </dependency>
</dependencies>
```

**Gradle:**
```gradle
dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation 'org.springframework.security:spring-security-crypto'
}
```

### 5.2 Configuration

```yaml
# application.yml
vulndb:
  base-url: http://vulndb_app:8000     # use http://localhost:8000 if not on the same Docker network
  timeout-ms: 3000
```

### 5.3 DTO

Map only the fields you actually use. Jackson will ignore the rest by default.

```java
package com.vulnprint.vulndb;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;

@JsonIgnoreProperties(ignoreUnknown = true)
public record Vulnerability(
    Long id,
    String slug,
    String title,
    String category,
    String categoryName,
    String severity,
    List<String> platformTags,
    String description,
    String impact,
    List<String> mitigations,
    List<String> cweIds,
    List<String> owaspRefs,
    List<String> cveIds,
    String scenario,
    List<String> references,
    List<String> tags,
    String parentSlug,
    String parentTitle
) {}
```

If you prefer snake_case to match VulnDB's payload exactly, configure Jackson:

```java
@Bean
public Jackson2ObjectMapperBuilderCustomizer snakeCase() {
    return b -> b.propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE);
}
```

Otherwise, annotate each field with `@JsonProperty("snake_name")`.

### 5.4 Client (RestClient — Spring Boot 3.2+)

```java
package com.vulnprint.vulndb;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.List;
import java.util.Map;

@Component
public class VulnDbClient {

    private final RestClient http;

    public VulnDbClient(@Value("${vulndb.base-url}") String baseUrl) {
        this.http = RestClient.builder().baseUrl(baseUrl).build();
    }

    /** Look up one vulnerability by its stable slug (e.g. "sqli-stacked-queries"). */
    public Vulnerability getBySlug(String slug) {
        return http.get()
                .uri("/api/vulns/{slug}", slug)
                .retrieve()
                .body(Vulnerability.class);
    }

    /** Free-text search with optional filters. */
    public SearchResponse search(String q, Map<String, String> filters) {
        UriComponentsBuilder b = UriComponentsBuilder.fromPath("/api/search").queryParam("q", q);
        filters.forEach(b::queryParam);
        return http.get()
                .uri(b.build().toUriString())
                .retrieve()
                .body(SearchResponse.class);
    }

    /** Find vulns matching a CWE id (useful when correlating scanner output). */
    public List<Vulnerability> findByCwe(String cweId) {
        return http.get()
                .uri("/api/search?cwe={c}&page_size=100", cweId)
                .retrieve()
                .body(SearchResponse.class)
                .data();
    }

    public record SearchResponse(String query, long total, int page, int pageSize, List<Vulnerability> data) {}
}
```

### 5.5 Use cases inside VulnPrint

```java
// Enrich a scanner finding by CWE
List<Vulnerability> matches = vulnDb.findByCwe("CWE-89");
report.appendMitigations(matches.get(0).mitigations());

// Direct lookup by slug stored in your finding template
Vulnerability v = vulnDb.getBySlug("xss-reflected");

// Build the "References" section of a generated PDF
v.references().forEach(pdf::addLink);
```

### 5.6 Caching

Vulnerability content rarely changes. Cache aggressively:

```java
@Cacheable(value = "vulndb", key = "#slug")
public Vulnerability getBySlug(String slug) { ... }
```

Spring Boot's `CaffeineCacheManager` with a 1-hour TTL is plenty. A full warm-cache against all 545 entries is one `/api/vulns?page_size=100` request paginated six times.

---

## 6. Curl / cli quickstart

```bash
# Stats
curl -s http://localhost:8000/api/stats | jq

# All Critical web vulns
curl -s "http://localhost:8000/api/vulns?category=web&severity=Critical&page_size=100" | jq '.data[].slug'

# Look up a single vuln
curl -s http://localhost:8000/api/vulns/jwt-algorithm-confusion | jq

# Search by CWE
curl -s "http://localhost:8000/api/search?cwe=CWE-89" | jq '.total'

# Search by free text
curl -s "http://localhost:8000/api/search?q=kerberos" | jq '.data[].title'
```

---

## 7. Operational Notes

- **Stable identifier:** the `slug` field is stable across rebuilds — store slugs (not IDs) in VulnPrint's database when referencing a vuln.
- **Re-seeding is idempotent:** every container start re-runs the seeder; existing slugs are untouched, only new ones are inserted.
- **Adding new vulns:** drop a new entry into any file under `app/vulndb/seed/data/`, restart VulnDB. No migration needed.
- **Schema changes:** managed by Alembic — `alembic upgrade head` runs on every container start.
- **Health check:** `GET /api/stats` returns 200 when DB and app are both up; use this for liveness probes from VulnPrint or a service mesh.
