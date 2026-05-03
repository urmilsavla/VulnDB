# VulnDB - Vulnerability Encyclopedia

VulnDB is a comprehensive, standalone vulnerability database designed to serve as a central repository for vulnerability definitions, impacts, and mitigations. It provides a rich set of predefined security issues across various domains, including Web, API, Mobile, Cloud, and LLMs.

This project is a **passive service**. It does not perform scans or make outbound calls. It is designed to be queried by third-party applications (like reporting tools, scanners, or GRC platforms) to retrieve standardized vulnerability information.

## Core Logic

The core of VulnDB lies in its extensive seed data and its simple, efficient API:

1.  **Standardized Knowledge Base:** VulnDB contains hundreds of manually curated vulnerability definitions, categorized by domain (e.g., OWASP Top 10, API security, Mobile security).
2.  **Idempotent Seeding:** On startup or on-demand, the system seeds its database from static data files, ensuring a consistent and versionable set of vulnerability data.
3.  **Standardized Schema:** Every vulnerability entry includes detailed descriptions, impact analysis, specific mitigations, CWE IDs, and references to external standards (OWASP, CVE).
4.  **Relationship Mapping:** Supports parent-child relationships between vulnerabilities, allowing for "variant" tracking (e.g., a generic "SQL Injection" parent with specific variants for different databases).

## Documentation Links

- [**Setup Guide**](setup.md) - How to install, configure, and run VulnDB.
- [**Integration Guide**](INTEGRATION.md) - How to connect your application to VulnDB and consume the API.

## Project Structure

- `app/vulndb/models.py`: Database schema for vulnerabilities and categories.
- `app/vulndb/blueprints/api/`: REST API implementation.
- `app/vulndb/seed/data/`: The actual vulnerability data files.
- `app/vulndb/seed/seeder.py`: The logic for populating the database.

## Passive Nature

VulnDB is strictly a **source of truth**. It waits for incoming API requests and does not initiate any network activity or background scanning. This ensures it can be safely deployed as a shared internal resource without security concerns related to outbound traffic.
