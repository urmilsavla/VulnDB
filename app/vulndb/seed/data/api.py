VULNERABILITIES = [

    # -------------------------------------------------------------------------
    # OWASP API Top 10 2023
    # -------------------------------------------------------------------------
    {
        "slug": "api-bola",
        "title": "Broken Object Level Authorization (BOLA / IDOR)",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "Critical",
        "platform_tags": ["api", "web"],
        "tags": ["owasp-api", "pentest", "bugbounty", "access-control"],
        "description": (
            "Broken Object Level Authorization (BOLA), also known as IDOR at the API level, is the most common and "
            "impactful API vulnerability. APIs expose endpoints that handle object identifiers and must verify that "
            "the authenticated user is authorised to perform the requested operation on the specific object. When "
            "this per-object authorisation check is missing, any authenticated user can manipulate object IDs to "
            "access or modify other users' resources. REST APIs are particularly susceptible due to their predictable, "
            "ID-based resource addressing."
        ),
        "impact": (
            "An attacker can read, modify, or delete any other user's data by iterating or guessing object IDs. "
            "This can expose PII, financial records, private communications, health data, and business-sensitive "
            "information at scale. Mass data exfiltration through automated ID enumeration is straightforward."
        ),
        "mitigations": [
            "Implement object-level authorization checks on every API endpoint that accepts an object identifier.",
            "Use UUIDs or other unpredictable identifiers instead of sequential integers to raise the bar for enumeration.",
            "Apply a centralised authorization middleware rather than relying on per-endpoint checks.",
            "Test with multiple user accounts — verify user B cannot access user A's objects.",
            "Log and alert on access denied patterns that may indicate enumeration attempts.",
        ],
        "cwe_ids": ["CWE-639", "CWE-284"],
        "owasp_refs": ["OWASP API1:2023 - Broken Object Level Authorization"],
        "cve_ids": [],
        "scenario": (
            "GET /api/v1/orders/1042 returns the current user's order. "
            "Changing to /api/v1/orders/1041 returns another user's complete order with name, address, and card last four digits. "
            "The API validates authentication but not ownership of the requested order."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
    },
    {
        "slug": "api-broken-auth",
        "title": "Broken Authentication",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "Critical",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "bugbounty", "authentication"],
        "description": (
            "API authentication mechanisms are often implemented incorrectly, allowing attackers to compromise "
            "authentication tokens or exploit implementation flaws to assume other users' identities. Common issues "
            "include weak API key generation, credential stuffing without rate limiting, missing token expiry, "
            "insecure token transmission (HTTP instead of HTTPS), accepting tokens in query parameters (logged in "
            "server logs), and improper token invalidation on logout."
        ),
        "impact": (
            "Broken authentication leads to account takeover, impersonation of other users, and in the case of "
            "service-to-service API keys, full backend system compromise. Automated credential stuffing can "
            "compromise large numbers of accounts at scale."
        ),
        "mitigations": [
            "Use industry-standard authentication (OAuth 2.0, OpenID Connect) — avoid custom authentication schemes.",
            "Implement rate limiting and lockout on authentication endpoints to prevent brute force and credential stuffing.",
            "Enforce short-lived access tokens (15 minutes) with refresh token rotation.",
            "Never transmit tokens in URL query parameters — use Authorization headers or HttpOnly cookies.",
            "Invalidate all tokens server-side on logout and implement token revocation.",
        ],
        "cwe_ids": ["CWE-287", "CWE-307"],
        "owasp_refs": ["OWASP API2:2023 - Broken Authentication"],
        "cve_ids": [],
        "scenario": (
            "An API issues JWTs with no expiry (no exp claim). An attacker who captures a token via network sniffing "
            "or XSS can use it indefinitely — even after the user changes their password — because the server never "
            "validates token expiry or maintains a revocation list."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"],
    },
    {
        "slug": "api-broken-object-property-auth",
        "title": "Broken Object Property Level Authorization",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "High",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "bugbounty", "mass-assignment", "excessive-data-exposure"],
        "description": (
            "This category combines two previously separate OWASP API issues: Excessive Data Exposure and Mass Assignment. "
            "APIs may expose more object properties in responses than the client needs (exposing internal fields, "
            "sensitive attributes), or may accept and persist more properties than should be modifiable by the caller. "
            "The root cause is insufficient property-level access control — the API does not distinguish between "
            "readable/writable properties based on the caller's role or ownership."
        ),
        "impact": (
            "Excessive data exposure leaks sensitive properties (password hashes, internal flags, PII of other users) "
            "in API responses. Mass assignment allows privilege escalation by setting internal-only properties like "
            "role, verified, balance through request bodies."
        ),
        "mitigations": [
            "Define explicit response schemas — return only the properties each caller is permitted to see.",
            "Implement property-level write allowlists per endpoint and per role.",
            "Use dedicated DTOs (Data Transfer Objects) for API input and output rather than exposing ORM models directly.",
            "Audit all API responses for unintended field exposure using automated schema comparison.",
            "Apply the principle of least privilege to both readable and writable object properties.",
        ],
        "cwe_ids": ["CWE-915", "CWE-213"],
        "owasp_refs": ["OWASP API3:2023 - Broken Object Property Level Authorization"],
        "cve_ids": [],
        "scenario": (
            "GET /api/user/profile returns: {id, name, email, role, password_hash, internal_notes, is_verified}. "
            "The client app only uses name and email — but the full object including role and password_hash is exposed. "
            "A PATCH to the same endpoint with {role: 'admin'} is accepted and persisted — mass assignment."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"],
    },
    {
        "slug": "api-unrestricted-resource-consumption",
        "title": "Unrestricted Resource Consumption",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "High",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "dos", "rate-limiting"],
        "description": (
            "APIs that do not limit resource consumption can be exploited to exhaust system resources — CPU, memory, "
            "database connections, storage, external API credits, and financial costs. Common vectors include "
            "missing rate limiting on expensive operations (file conversion, report generation, AI inference), "
            "no pagination limits on large dataset queries, and missing request body size restrictions. "
            "Cloud-based APIs may also incur significant financial costs when consumed without limits."
        ),
        "impact": (
            "Resource exhaustion leads to denial of service for legitimate users, unexpected infrastructure costs "
            "in cloud environments, degradation of dependent services, and exhaustion of third-party API quotas "
            "(SMS, email, payment processors) resulting in both service disruption and financial damage."
        ),
        "mitigations": [
            "Implement rate limiting per user, IP, and API key on all endpoints — especially resource-intensive ones.",
            "Enforce maximum page sizes and result limits on all list/query endpoints.",
            "Set request body and file upload size limits at the gateway level.",
            "Use asynchronous processing with queues for expensive operations to prevent synchronous resource exhaustion.",
            "Monitor and alert on per-user API consumption anomalies and set hard spending limits for third-party API usage.",
        ],
        "cwe_ids": ["CWE-770", "CWE-400"],
        "owasp_refs": ["OWASP API4:2023 - Unrestricted Resource Consumption"],
        "cve_ids": [],
        "scenario": (
            "A document conversion API has no rate limit. An attacker sends 10,000 concurrent requests to "
            "/api/convert with 50MB files. The server spawns 10,000 conversion processes, exhausting CPU and memory, "
            "causing 100% resource utilisation and denying service to all legitimate users."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"],
    },
    {
        "slug": "api-bfla",
        "title": "Broken Function Level Authorization (BFLA)",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "Critical",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "bugbounty", "access-control", "privilege-escalation"],
        "description": (
            "Broken Function Level Authorization occurs when an API does not properly enforce access controls on "
            "administrative or privileged endpoints, allowing regular users to call functions reserved for higher "
            "roles. Unlike BOLA (which is about accessing other users' objects), BFLA is about accessing functionality "
            "that requires elevated privileges — admin endpoints, management functions, internal operations. These "
            "endpoints are often undocumented but discoverable through API exploration, path enumeration, or "
            "inspecting front-end application code."
        ),
        "impact": (
            "BFLA enables complete privilege escalation — regular users can perform administrative actions including "
            "user management, configuration changes, mass data export, account deletion, and system administration. "
            "This can lead to full application compromise."
        ),
        "mitigations": [
            "Apply role-based access control checks at the function/endpoint level — not just on data objects.",
            "Use API gateway-level authorization policies to enforce role requirements per route.",
            "Keep administrative APIs under a separate routing prefix (/admin/) with middleware-level RBAC.",
            "Conduct a full API endpoint inventory and map each to its required role/permission.",
            "Perform privilege escalation testing as part of every API security review.",
        ],
        "cwe_ids": ["CWE-285", "CWE-269"],
        "owasp_refs": ["OWASP API5:2023 - Broken Function Level Authorization"],
        "cve_ids": [],
        "scenario": (
            "A regular user discovers /api/admin/users/list by examining minified JavaScript. "
            "Sending a GET request with their standard bearer token returns the full user list — "
            "the endpoint only checks authentication, not admin role assignment."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"],
    },
    {
        "slug": "api-unrestricted-business-flow",
        "title": "Unrestricted Access to Sensitive Business Flows",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "High",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "bugbounty", "business-logic", "abuse"],
        "description": (
            "Some API endpoints expose sensitive business flows that, while individually legitimate, can be abused "
            "at scale to cause business damage. Examples include: mass purchasing of limited inventory to deny "
            "competitors or resell (scalping), automated bulk account creation for spam, bulk voucher generation, "
            "and automated content scraping. The API may function correctly for individual requests but lacks "
            "protections against programmatic abuse at scale."
        ),
        "impact": (
            "Business damage through inventory exhaustion, scalping, spam account generation, market manipulation, "
            "competitive intelligence gathering, and bypass of promotional fairness controls. Financial and "
            "reputational damage can be significant."
        ),
        "mitigations": [
            "Implement device fingerprinting and bot detection (CAPTCHA, behavioural analysis) on sensitive business flows.",
            "Apply per-user purchase limits, request rate limiting, and velocity checks on high-value transactions.",
            "Use CAPTCHA or proof-of-work challenges at critical business flow entry points.",
            "Monitor for automated patterns — uniform request timing, sequential IDs, missing browser fingerprints.",
            "Implement business-level rate limits (max N purchases per hour per user, IP, payment method).",
        ],
        "cwe_ids": ["CWE-799", "CWE-770"],
        "owasp_refs": ["OWASP API6:2023 - Unrestricted Access to Sensitive Business Flows"],
        "cve_ids": [],
        "scenario": (
            "A limited-edition sneaker release API has no per-user limits. A bot operator sends 500 concurrent "
            "purchase requests within seconds of release, purchasing the entire stock before human users can respond. "
            "No CAPTCHA or purchase limit is enforced at the API level."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/"],
    },
    {
        "slug": "api-ssrf",
        "title": "API Server-Side Request Forgery",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "High",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "bugbounty", "ssrf"],
        "description": (
            "Modern APIs frequently fetch remote resources on behalf of users — webhook URLs, remote image sources, "
            "URL previews, integration callbacks. When these URLs are accepted from user input without validation, "
            "attackers can direct the server to fetch internal resources, cloud metadata, or other sensitive internal "
            "services. API-level SSRF is particularly common in integration platforms, CI/CD webhooks, and "
            "microservice architectures where services trust each other on internal networks."
        ),
        "impact": (
            "Internal network reconnaissance, cloud credential theft via metadata services, access to unauthenticated "
            "internal services (Redis, Elasticsearch, internal APIs), and potential SSRF-to-RCE through interaction "
            "with vulnerable internal services."
        ),
        "mitigations": [
            "Validate all user-supplied URLs against an allowlist of permitted schemes, domains, and IP ranges.",
            "Block requests to RFC 1918 addresses and cloud metadata IPs at the network and application layer.",
            "Use a dedicated, egress-restricted service for outbound HTTP requests with explicit allowlisting.",
            "Enable IMDSv2 on cloud instances to require session tokens for metadata access.",
            "Log all outbound requests made by the API for anomaly detection.",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["OWASP API7:2023 - Server Side Request Forgery"],
        "cve_ids": [],
        "scenario": (
            "A Slack-like app accepts a webhook URL: POST /api/webhooks {url: 'https://your-server.com/hook'}. "
            "An attacker sets: {url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'}. "
            "The server fetches the metadata URL and the response body (containing AWS credentials) "
            "is returned in the API response or logged where the attacker can retrieve it."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/"],
    },
    {
        "slug": "api-security-misconfiguration",
        "title": "API Security Misconfiguration",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "High",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "misconfiguration"],
        "description": (
            "API security misconfiguration encompasses a broad range of configuration failures: missing TLS, verbose "
            "error messages exposing stack traces and internal paths, open CORS policies, missing authentication on "
            "sensitive endpoints, default credentials on API management platforms, exposed API documentation "
            "(Swagger, OpenAPI) on production, missing security headers, and debug endpoints left enabled in production. "
            "Misconfiguration is often the easiest vulnerability class to exploit as it requires no technical skill once identified."
        ),
        "impact": (
            "Impact varies by misconfiguration — verbose errors expose system internals for reconnaissance, open CORS "
            "enables cross-origin data theft, missing auth on endpoints enables unauthorised access, and exposed "
            "Swagger docs provide a complete attack surface map to adversaries."
        ),
        "mitigations": [
            "Disable debug endpoints, verbose error messages, and stack traces in all production environments.",
            "Restrict Swagger/OpenAPI documentation to internal networks or require authentication.",
            "Define and enforce a secure API gateway configuration baseline reviewed before each deployment.",
            "Perform automated configuration scanning (OWASP ZAP, API security scanners) as part of CI/CD.",
            "Disable unused HTTP methods on all API endpoints — reject OPTIONS, TRACE, PUT if not required.",
        ],
        "cwe_ids": ["CWE-16", "CWE-209"],
        "owasp_refs": ["OWASP API8:2023 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"],
    },
    {
        "slug": "api-improper-inventory",
        "title": "Improper Inventory Management",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "Medium",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "misconfiguration", "shadow-api"],
        "description": (
            "Organisations often run multiple API versions simultaneously, leaving older (v1) endpoints active while "
            "developing v2/v3. Legacy API versions lack the security controls and patches applied to current versions, "
            "providing attackers with a path to bypass mitigations. This also includes undocumented internal APIs "
            "exposed to external networks, third-party integration endpoints with weaker authentication, and "
            "shadow APIs created by development teams without security review."
        ),
        "impact": (
            "Exploitation of deprecated API versions with known vulnerabilities, bypass of rate limiting or "
            "security controls applied only to current versions, and access to functionality that was intentionally "
            "removed from current API versions for security reasons."
        ),
        "mitigations": [
            "Maintain a complete, authoritative API inventory and decommission unused versions on a defined schedule.",
            "Apply the same security controls and patches to all active API versions simultaneously.",
            "Implement API versioning governance — require security review before deploying any new API version.",
            "Use API gateway routing to enforce that deprecated versions return 410 Gone after sunset dates.",
            "Scan for undocumented API endpoints using passive crawling and active enumeration as part of security testing.",
        ],
        "cwe_ids": ["CWE-1059"],
        "owasp_refs": ["OWASP API9:2023 - Improper Inventory Management"],
        "cve_ids": [],
        "scenario": (
            "An application enforces rate limiting and authentication on /api/v3/users. "
            "However, /api/v1/users — from two years ago — remains active with no rate limiting and "
            "a weaker authentication mechanism. An attacker enumerates the old endpoint and bypasses "
            "all current security controls."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"],
    },
    {
        "slug": "api-unsafe-consumption",
        "title": "Unsafe Consumption of APIs",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "High",
        "platform_tags": ["api"],
        "tags": ["owasp-api", "pentest", "supply-chain", "third-party"],
        "description": (
            "Developers tend to trust data received from third-party APIs without adequate validation, assuming the "
            "external service is trustworthy and its responses are safe. When an attacker can influence a third-party "
            "API's response — through a compromised third-party service, man-in-the-middle attack, or injection into "
            "the third party's data — they can deliver malicious content that the consuming API processes without "
            "validation. This is a supply-chain vector specific to API-to-API communication."
        ),
        "impact": (
            "SQL injection, XSS, or SSRF through data returned by a compromised or attacker-influenced third-party API. "
            "The consuming application processes the malicious data with implicit trust, bypassing its own input "
            "validation that only inspects direct user input."
        ),
        "mitigations": [
            "Validate and sanitise all data received from third-party APIs before processing or storing it.",
            "Use TLS with certificate pinning for critical third-party API integrations.",
            "Treat third-party API responses as untrusted input — apply the same validation as for user input.",
            "Implement circuit breakers to handle compromised third-party API responses gracefully.",
            "Monitor third-party API response schemas for unexpected changes that may indicate compromise.",
        ],
        "cwe_ids": ["CWE-346", "CWE-20"],
        "owasp_refs": ["OWASP API10:2023 - Unsafe Consumption of APIs"],
        "cve_ids": [],
        "scenario": (
            "An app integrates with a third-party address validation API. The API is compromised and begins "
            "returning addresses containing SQL injection payloads. The consuming app inserts the response directly "
            "into its database query without sanitisation, leading to database compromise via the trusted third-party data."
        ),
        "references": ["https://owasp.org/API-Security/editions/2023/en/0xaa-unsafe-consumption-of-apis/"],
    },

    # -------------------------------------------------------------------------
    # GraphQL-specific
    # -------------------------------------------------------------------------
    {
        "slug": "graphql-introspection-abuse",
        "title": "GraphQL Introspection Abuse",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "Medium",
        "platform_tags": ["api"],
        "tags": ["pentest", "bugbounty", "graphql", "reconnaissance"],
        "description": (
            "GraphQL's introspection feature allows clients to query the API schema — all types, fields, mutations, "
            "and queries — programmatically. When introspection is enabled in production, attackers can retrieve a "
            "complete map of the API surface in a single request. This reveals hidden fields, internal types, "
            "undocumented mutations, admin-only operations, and sensitive field names that would otherwise require "
            "extensive manual enumeration. Introspection is a significant reconnaissance accelerator in GraphQL API attacks."
        ),
        "impact": (
            "Complete API schema disclosure enables targeted attacks against all discovered endpoints including "
            "undocumented and internal mutations. Combined with BOLA/BFLA, schema discovery makes exploitation "
            "significantly faster and more thorough."
        ),
        "mitigations": [
            "Disable introspection in production environments — enable only in development/staging.",
            "If introspection must remain enabled, restrict it to authenticated administrative users only.",
            "Implement query depth limiting and complexity analysis to prevent deeply nested introspection queries.",
            "Use GraphQL-specific security tools (GraphQL Armour, Escape) to enforce schema access policies.",
            "Monitor for introspection queries in production logs as an indicator of reconnaissance.",
        ],
        "cwe_ids": ["CWE-200"],
        "owasp_refs": ["OWASP API8:2023 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "POST /graphql with body: {query: '{__schema{types{name fields{name}}}}'} "
            "returns the complete API schema including internal types, hidden admin mutations, "
            "and field names containing sensitive data — all in one unauthenticated request."
        ),
        "references": ["https://graphql.org/learn/introspection/"],
    },
    {
        "slug": "graphql-batching-attack",
        "title": "GraphQL Batching Attack (Brute Force via Aliases)",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "High",
        "platform_tags": ["api"],
        "tags": ["pentest", "bugbounty", "graphql", "brute-force", "rate-limit-bypass"],
        "description": (
            "GraphQL supports batching — sending multiple queries in a single HTTP request — and aliasing — "
            "sending the same query multiple times with different parameters under different names. Attackers exploit "
            "this to bypass rate limiting that counts HTTP requests rather than individual query executions. "
            "A single POST request containing 1,000 aliased login mutations effectively brute-forces 1,000 passwords "
            "while consuming only one request counter, completely bypassing per-request rate limits."
        ),
        "impact": (
            "Bypass of rate limiting and account lockout controls, enabling automated credential brute forcing, "
            "OTP enumeration, and voucher/coupon code brute forcing at high speed within rate limit constraints."
        ),
        "mitigations": [
            "Count individual query/mutation invocations for rate limiting — not HTTP request count.",
            "Disable query batching if not required by the application.",
            "Implement query complexity analysis that limits the total operations per request.",
            "Apply per-operation rate limiting at the GraphQL resolver level.",
            "Use GraphQL-specific security middleware that counts alias expansions as individual operations.",
        ],
        "cwe_ids": ["CWE-307", "CWE-770"],
        "owasp_refs": ["OWASP API4:2023 - Unrestricted Resource Consumption"],
        "cve_ids": [],
        "scenario": (
            "An attacker sends one HTTP POST with a GraphQL body containing 500 aliased login mutations: "
            "a1: login(user:'admin', pass:'password1'), a2: login(user:'admin', pass:'password2'), ... "
            "The rate limiter sees 1 request and allows it — 500 passwords are tested in a single round trip."
        ),
        "references": ["https://escape.tech/blog/graphql-batching-attacks/"],
    },
    {
        "slug": "api-verb-tampering",
        "title": "HTTP Method (Verb) Tampering",
        "parent_slug": None,
        "category_slug": "api",
        "severity": "Medium",
        "platform_tags": ["api", "web"],
        "tags": ["pentest", "bugbounty", "access-control"],
        "description": (
            "HTTP method tampering occurs when an application applies security controls only to specific HTTP methods "
            "(e.g., POST, PUT) but not others (GET, HEAD, OPTIONS). An attacker changes the HTTP method to an "
            "unexpected one to bypass authentication or authorisation checks. Some frameworks and web servers also "
            "accept method overrides via X-HTTP-Method-Override or _method parameters, allowing POST requests to "
            "masquerade as DELETE or PUT, bypassing method-based access controls."
        ),
        "impact": (
            "Bypassing access controls to perform unauthorised state-changing operations — accessing admin functionality, "
            "deleting records, or reading sensitive data using an HTTP method the security middleware does not protect."
        ),
        "mitigations": [
            "Apply security controls based on the resource and action, not the HTTP method alone.",
            "Disable X-HTTP-Method-Override and _method parameter processing unless explicitly required.",
            "Reject HTTP methods not required by each specific endpoint (allowlist permitted methods per route).",
            "Test all endpoints with alternative HTTP methods during security reviews.",
            "Return 405 Method Not Allowed for methods not supported by an endpoint.",
        ],
        "cwe_ids": ["CWE-650", "CWE-284"],
        "owasp_refs": ["OWASP API5:2023 - Broken Function Level Authorization"],
        "cve_ids": [],
        "scenario": (
            "DELETE /api/admin/users/5 requires admin role and returns 403 for regular users. "
            "However, the admin check is only applied to DELETE. A regular user sends: "
            "POST /api/admin/users/5 with header X-HTTP-Method-Override: DELETE — "
            "the framework interprets it as DELETE but skips the admin check."
        ),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },
]
