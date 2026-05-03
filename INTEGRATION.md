# Integration Guide

VulnDB is designed to be integrated into security workflows, reporting tools, and custom scanners. It provides a simple REST API to retrieve vulnerability definitions.

## API Endpoints

### 1. List Vulnerabilities
`GET /api/vulns`

Retrieve a paginated list of vulnerability definitions.

**Query Parameters:**
- `category` (string): Filter by category slug (e.g., `web`, `api`, `mobile`).
- `severity` (string): Filter by severity (`Critical`, `High`, `Medium`, `Low`, `Informational`).
- `platform` (string): Filter by platform tags (e.g., `aws`, `android`, `ios`).
- `tag` (string): Filter by custom tags.
- `parent_only` (boolean): If `true`, only returns parent vulnerabilities (excluding variants).
- `page` (int): Page number (default: 1).
- `page_size` (int): Items per page (default: 20, max: 100).

### 2. Get Vulnerability Details
`GET /api/vulns/<slug>`

Retrieve full details for a specific vulnerability by its slug.

**Response includes:**
- Title, Description, and Impact
- Detailed Mitigations
- CWE IDs and OWASP References
- CVE IDs (if applicable)
- Related variants (if it's a parent vulnerability)

### 3. Statistics
`GET /api/stats`

Get a summary of the database contents, including counts by category and severity.

## Example Usage

### Fetching a Web Vulnerability Definition

```bash
curl http://localhost:8000/api/vulns/sql-injection
```

### Filtering for Critical API Issues

```bash
curl "http://localhost:8000/api/vulns?category=api&severity=Critical"
```

## Integration Patterns

1.  **Reporting Tools:** When a pentester identifies an issue, the reporting tool can fetch the standard description, impact, and mitigation from VulnDB using the vulnerability slug.
2.  **Scanner Enrichment:** Custom security scanners can map their findings to VulnDB slugs to provide users with high-quality, standardized remediation advice.
3.  **Knowledge Portals:** Build a custom internal security wiki by pulling data directly from the VulnDB API.
