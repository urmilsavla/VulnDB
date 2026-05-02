API_EXTENDED_VULNS = [

    # ── Rate Limiting ─────────────────────────────────────────────────────────
    {
        "slug": "api-lack-of-rate-limiting",
        "title": "Lack of API Rate Limiting",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "API endpoints without rate limiting allow attackers to perform unlimited requests within "
            "any time window. This affects authentication endpoints (enabling password spraying and "
            "brute force), OTP/token endpoints (enabling OTP brute force), search and export endpoints "
            "(enabling data harvesting), and resource-intensive operations (enabling denial of service). "
            "Rate limiting must be applied per IP, per user, per API key, and per endpoint independently "
            "to be effective — a single global rate limit is often insufficient."
        ),
        "impact": (
            "Missing rate limits on authentication endpoints enable credential stuffing and password "
            "spraying against all accounts. Missing limits on OTP endpoints enable 2FA bypass by "
            "brute force. Missing limits on data endpoints enable full database enumeration. "
            "Missing limits on compute-intensive endpoints enable application-layer DoS attacks "
            "that saturate backend resources without volumetric network flooding."
        ),
        "mitigations": [
            "Implement rate limiting per IP, per user account, and per API key at the gateway level",
            "Apply aggressive limits on authentication endpoints (e.g., 5 attempts per 15 minutes per IP)",
            "Use exponential backoff and account lockout after repeated failures",
            "Implement CAPTCHA on sensitive operations after a threshold of failures",
            "Return 429 Too Many Requests with Retry-After header on rate limit breach",
        ],
        "cwe_ids": ["CWE-770", "CWE-307"],
        "owasp_refs": ["API4:2023"],
        "cve_ids": [],
        "scenario": (
            "A fintech app's /api/v1/auth/login endpoint has no rate limiting. An attacker runs "
            "credential stuffing with a list of 100,000 email/password pairs from a dark web dump. "
            "The server processes all requests without throttling, successfully authenticating 1,200 "
            "accounts within 3 hours."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
        ],
        "tags": ["rate-limiting", "brute-force", "api", "dos", "authentication"],
    },

    # ── API Key in URL ────────────────────────────────────────────────────────
    {
        "slug": "api-key-in-url",
        "title": "API Key Exposed in URL Parameters",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "Transmitting API keys as URL query parameters (e.g., /api/data?api_key=SECRET) exposes "
            "them to multiple logging and interception vectors: web server access logs, CDN logs, "
            "browser history, Referer headers in outbound requests to third-party resources, shared "
            "proxy caches, and analytics tools. API keys in URLs persist in infrastructure logs long "
            "after the key should have been rotated, creating a wide exposure window."
        ),
        "impact": (
            "API keys in URLs are routinely harvested from web server logs in post-breach forensics, "
            "leaked through Referer headers to advertising and analytics trackers, and discovered in "
            "browser histories on shared developer machines. Exposed keys grant direct API access "
            "at whatever permission level the key holds."
        ),
        "mitigations": [
            "Transmit API keys exclusively in HTTP headers (Authorization: Bearer or X-API-Key)",
            "Audit all API integrations and SDKs for URL-based key transmission",
            "Rotate any API keys discovered in URLs or logs immediately",
            "Configure log scrubbing to redact known secret patterns from access logs",
            "Implement API key usage monitoring and alert on keys used from unexpected locations",
        ],
        "cwe_ids": ["CWE-598", "CWE-312"],
        "owasp_refs": ["API2:2023"],
        "cve_ids": [],
        "scenario": (
            "A developer integrates a weather API using /weather?lat=51.5&lon=-0.1&apikey=LIVE_KEY_abc123. "
            "The production page loads a third-party analytics script which receives the full URL "
            "including apikey in the Referer header, exposing the key to the analytics vendor. "
            "The vendor's environment is later breached and the key extracted."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/",
        ],
        "tags": ["api-key", "url", "credential-exposure", "referer", "logging"],
    },

    # ── GraphQL Field Suggestions ─────────────────────────────────────────────
    {
        "slug": "graphql-field-suggestions",
        "title": "GraphQL Schema Enumeration via Field Suggestions",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["web", "api"],
        "description": (
            "Many GraphQL implementations return helpful 'Did you mean?' suggestions when a queried "
            "field is misspelled. These suggestions are generated by comparing the query against the "
            "full schema, effectively leaking schema information even when introspection is disabled. "
            "Tools like Clairvoyance exploit this by systematically fuzzing field names and using "
            "the suggestions to reconstruct the complete schema without introspection access."
        ),
        "impact": (
            "Schema information leakage allows attackers to enumerate all available types, fields, "
            "mutations, and queries without needing introspection permissions. This enables targeted "
            "injection testing, privilege escalation attempts against discovered mutations, and "
            "enumeration of internal data models that should not be publicly documented."
        ),
        "mitigations": [
            "Disable field suggestion responses in production GraphQL configurations",
            "For Apollo Server: set debug: false and use a custom error formatter to suppress suggestions",
            "For GraphQL.js: override defaultFieldResolver or use a masking plugin",
            "Disable introspection and suggestions together as they provide complementary information",
            "Implement query allowlisting (persisted queries) to only permit known, pre-approved queries",
        ],
        "cwe_ids": ["CWE-200"],
        "owasp_refs": ["API8:2023"],
        "cve_ids": [],
        "scenario": (
            "An API's introspection is disabled in production. An attacker runs Clairvoyance, sending "
            "queries with slightly misspelled field names like `usr`, `usser`, `uzer` and collecting "
            "`Did you mean user?` suggestions. After 500 queries, they reconstruct the full schema "
            "including private mutations like `deleteAllUsers` and `setAdminRole`."
        ),
        "references": [
            "https://github.com/nikitastupin/clairvoyance",
        ],
        "tags": ["graphql", "schema-enumeration", "information-disclosure", "api", "recon"],
    },

    # ── Insecure Webhook ──────────────────────────────────────────────────────
    {
        "slug": "insecure-webhook",
        "title": "Insecure Webhook Implementation",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "Webhooks that do not validate the source of incoming requests are vulnerable to spoofed "
            "webhook payloads. Without HMAC signature verification, an attacker can send arbitrary "
            "HTTP POST requests to a webhook endpoint and trigger automated business logic — such as "
            "payment confirmations, order fulfillment, user provisioning, or CI/CD pipeline execution. "
            "Additionally, webhook registration endpoints that accept attacker-controlled URLs and don't "
            "restrict them enable SSRF via webhook delivery."
        ),
        "impact": (
            "Spoofed webhooks can trigger fraudulent payment confirmations (marking unpaid orders as paid), "
            "unauthorized CI/CD deployments, account privilege escalation, or automated data processing "
            "with attacker-controlled payloads. Webhook-based SSRF enables probing internal services "
            "through the webhook delivery mechanism."
        ),
        "mitigations": [
            "Verify HMAC-SHA256 signatures on all incoming webhook payloads using a shared secret",
            "Use a constant-time comparison function to prevent timing attacks on signature validation",
            "Validate webhook source IP ranges published by the sending service (Stripe, GitHub, etc.)",
            "For outbound webhooks, validate the destination URL is not an internal/RFC1918 address",
            "Implement idempotency keys to prevent replay attacks on webhook delivery",
        ],
        "cwe_ids": ["CWE-345", "CWE-918"],
        "owasp_refs": ["API8:2023"],
        "cve_ids": [],
        "scenario": (
            "A payment platform's webhook at /webhook/payment-success processes order fulfillment "
            "without verifying Stripe's HMAC signature. An attacker reverse-engineers the expected "
            "JSON format from documentation and sends fake payment_intent.succeeded events for "
            "any order_id, triggering fulfillment of hundreds of unpaid orders."
        ),
        "references": [
            "https://stripe.com/docs/webhooks/signatures",
        ],
        "tags": ["webhook", "hmac", "spoofing", "ssrf", "api"],
    },

    # ── API Versioning Exposure ────────────────────────────────────────────────
    {
        "slug": "api-deprecated-version-active",
        "title": "Deprecated API Versions Still Active",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "APIs commonly maintain multiple versions (/api/v1, /api/v2, /v3) to support backward "
            "compatibility. Older API versions are frequently less hardened: they may lack security "
            "controls added in newer versions (rate limiting, input validation, authentication "
            "requirements, BOLA checks), expose removed functionality, or contain unpatched vulnerabilities. "
            "Organizations often apply security patches only to the latest API version while legacy "
            "versions remain accessible and exploitable."
        ),
        "impact": (
            "Attackers enumerate API versions systematically using common version patterns (/v0, /v1, "
            "/v2, /beta, /dev, /internal). Old versions may expose admin functions removed from v2+, "
            "lack rate limiting added in v3, or have unrestricted data returns that newer versions "
            "paginate. A single deprecated endpoint can undermine the security posture of the entire API."
        ),
        "mitigations": [
            "Maintain an inventory of all active API versions and decommission unused ones",
            "Apply all security controls consistently across all active API versions",
            "Implement a sunset policy: announce deprecation 6-12 months in advance and enforce shutoff",
            "Return 410 Gone for fully deprecated API versions rather than 404",
            "Include API version enumeration in quarterly security assessments",
        ],
        "cwe_ids": ["CWE-1059", "CWE-284"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "A mobile banking API v3 enforces strong authentication and rate limiting. The legacy v1 "
            "endpoint (/api/v1/accounts/{id}/transactions) was never decommissioned. An attacker "
            "discovers v1 via Wayback Machine JS files, finds it has no rate limiting and no "
            "ownership check, and extracts all transaction histories from every account ID."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
        ],
        "tags": ["api-versioning", "deprecated", "inventory", "access-control", "api"],
    },

    # ── BOLA in GraphQL ────────────────────────────────────────────────────────
    {
        "slug": "graphql-bola",
        "title": "GraphQL Broken Object Level Authorization (BOLA)",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "GraphQL APIs are particularly susceptible to Broken Object Level Authorization because "
            "GraphQL resolvers often fetch objects by ID without automatically inheriting the "
            "authorization context of the parent query. Each resolver independently fetches data, "
            "and missing authorization checks at the field-resolver level allow attackers to query "
            "any object by ID. The flexible query language also allows nesting normally-restricted "
            "objects within permitted queries to leak data through authorized but poorly-checked paths."
        ),
        "impact": (
            "GraphQL BOLA allows an attacker to enumerate and read any object in the system by "
            "ID, including other users' private data, financial records, internal configuration "
            "objects, and administrative structures. The query flexibility means that a single "
            "missing resolver authorization check can expose the entire data graph."
        ),
        "mitigations": [
            "Implement authorization checks in every resolver, not just at the query entry point",
            "Use a consistent authorization middleware or decorator pattern applied to all resolvers",
            "Adopt the DataLoader pattern combined with ownership validation for all ID-based lookups",
            "Test GraphQL endpoints for BOLA using multiple user accounts in CI security tests",
            "Consider GraphQL authorization libraries like graphql-shield for declarative access control",
        ],
        "cwe_ids": ["CWE-639", "CWE-284"],
        "owasp_refs": ["API1:2023"],
        "cve_ids": [],
        "scenario": (
            "A GraphQL API allows authenticated users to query `{ user(id: 1) { email privateNotes orders { total } } }`. "
            "The resolver for user checks authentication but not ownership. An attacker iterates user IDs "
            "from 1 to 50000, exfiltrating private notes and order data for all users in the system."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
        ],
        "tags": ["graphql", "bola", "idor", "authorization", "api"],
    },

    # ── Mass Assignment in API ────────────────────────────────────────────────
    {
        "slug": "api-mass-assignment",
        "title": "API Mass Assignment Vulnerability",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "API mass assignment vulnerabilities occur when an API endpoint binds request body "
            "parameters directly to internal data model attributes without filtering. An attacker "
            "who reviews the API schema (or guesses field names from documentation) can include "
            "privileged fields in the request payload — such as role, isAdmin, accountBalance, "
            "verified, or subscriptionTier — and have the server update those fields as part of "
            "a normal user operation like profile update or registration."
        ),
        "impact": (
            "Mass assignment allows unauthorized modification of privileged attributes, enabling "
            "self-promotion to admin roles, setting account balances, bypassing email verification, "
            "enabling premium features without payment, or modifying other users' data if combined "
            "with BOLA. This vulnerability is common in frameworks with automatic model binding "
            "(Rails, Django, Spring, Laravel)."
        ),
        "mitigations": [
            "Use explicit allowlists (strong parameters in Rails, @JsonIgnoreProperties in Spring) to filter accepted fields",
            "Never use ORM mass-assign methods directly with user-supplied dictionaries/maps",
            "Define separate DTOs (Data Transfer Objects) with only the fields valid for each endpoint",
            "Return 400 Bad Request for unexpected fields or strip them silently with logging",
            "Review ORM model definitions for overly broad attr_accessible or similar permissive configurations",
        ],
        "cwe_ids": ["CWE-915"],
        "owasp_refs": ["API6:2023"],
        "cve_ids": ["CVE-2012-3464"],
        "scenario": (
            "A user registration API accepts: `{email, password, name}`. An attacker adds `\"isAdmin\": true` "
            "to the JSON body. The Node.js controller uses `User.create(req.body)` without field filtering, "
            "creating an admin account for the attacker."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
        ],
        "tags": ["mass-assignment", "api", "authorization", "privilege-escalation", "object-binding"],
    },

    # ── API JWT None ──────────────────────────────────────────────────────────
    {
        "slug": "api-jwt-none-algorithm",
        "title": "JWT 'none' Algorithm Authentication Bypass",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "description": (
            "The JWT specification includes 'none' as a valid algorithm value, indicating an unsigned "
            "token. Vulnerable JWT libraries that accept the algorithm from the token header will "
            "accept any token with alg:none as valid without verifying the signature. An attacker "
            "can take any valid JWT, strip the signature, change the payload (including user ID, "
            "roles, and expiration), set alg to 'none', and submit the token — bypassing all "
            "cryptographic authentication."
        ),
        "impact": (
            "The none algorithm bypass provides complete authentication bypass and privilege escalation. "
            "An attacker with any valid token (even expired) can forge tokens for any user account "
            "in the system, including administrators and service accounts. All API endpoints protected "
            "by JWT authentication are immediately compromised."
        ),
        "mitigations": [
            "Explicitly reject tokens with alg:none or alg:None (case variations) at parsing time",
            "Use JWT libraries with secure defaults that disable none by default",
            "Specify the expected algorithm explicitly when verifying tokens (never auto-detect from header)",
            "Upgrade JWT libraries to versions that remove none support entirely",
            "Use short token lifetimes and implement token revocation for sensitive operations",
        ],
        "cwe_ids": ["CWE-347", "CWE-287"],
        "owasp_refs": ["API2:2023"],
        "cve_ids": ["CVE-2015-9235"],
        "scenario": (
            "A node.js API uses jsonwebtoken 4.x (vulnerable). An attacker takes their JWT, "
            "decodes the header and payload (base64), modifies `sub` to `admin` and `role` to `superuser`, "
            "sets `alg` to `none`, removes the signature segment, and submits the token. "
            "The API accepts it as valid and grants admin access."
        ),
        "references": [
            "https://portswigger.net/web-security/jwt#accepting-tokens-with-no-signature",
        ],
        "tags": ["jwt", "none-algorithm", "authentication-bypass", "api", "token"],
    },

    # ── Server-Sent Events Exposure ────────────────────────────────────────────
    {
        "slug": "sse-information-disclosure",
        "title": "Server-Sent Events (SSE) Without Authentication",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "Server-Sent Events (SSE) endpoints establish long-lived HTTP connections to push real-time "
            "data to clients. When SSE endpoints are not protected by authentication or when they are "
            "accessible cross-origin via the EventSource API without CORS restrictions, unauthorized "
            "clients can subscribe to live data feeds. SSE endpoints that broadcast sensitive events "
            "(trade executions, messages, alerts, internal system events) without per-subscriber "
            "authorization create persistent data exfiltration channels."
        ),
        "impact": (
            "Unauthorized SSE access allows real-time interception of sensitive data streams, including "
            "financial transactions, private messages, internal monitoring alerts, and live user "
            "activity. Unlike polling APIs, SSE delivers data continuously without the attacker "
            "needing to maintain an active request loop, making it a stealthy persistent access channel."
        ),
        "mitigations": [
            "Require authentication tokens on SSE endpoint connections (via header or initial query param)",
            "Implement per-user SSE channels with strict event-level authorization filtering",
            "Restrict SSE endpoint CORS to only permitted origins",
            "Implement connection timeouts and re-authentication requirements for long-lived SSE sessions",
            "Log SSE connection events and alert on unusual connection patterns",
        ],
        "cwe_ids": ["CWE-306", "CWE-200"],
        "owasp_refs": ["API2:2023"],
        "cve_ids": [],
        "scenario": (
            "A stock trading platform's /api/stream/trades SSE endpoint pushes all executed trades "
            "without authentication. A cross-origin page on a competitor's site uses EventSource to "
            "subscribe and receives a real-time feed of all customer trade orders including size, "
            "price, and ticker — enabling front-running."
        ),
        "references": [
            "https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events/Using_server-sent_events",
        ],
        "tags": ["sse", "real-time", "authentication", "information-disclosure", "api"],
    },

    # ── API Gateway Bypass ────────────────────────────────────────────────────
    {
        "slug": "api-gateway-bypass",
        "title": "API Gateway Security Control Bypass",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "API gateways enforce authentication, rate limiting, WAF rules, and request validation in "
            "front of backend microservices. When the backend services are also directly reachable — "
            "via exposed internal network interfaces, cloud security group misconfigurations, or direct "
            "IP access — attackers can bypass the gateway entirely. Other bypass techniques include "
            "manipulating the X-Forwarded-For or X-Original-URL headers to fool gateway routing "
            "logic, exploiting path normalization differences between the gateway and backend, or "
            "using HTTP/2 splitting attacks."
        ),
        "impact": (
            "Bypassing an API gateway eliminates all centralized security controls including "
            "authentication, rate limiting, WAF rules, logging, and schema validation. An attacker "
            "with direct backend access can exploit vulnerabilities that the gateway would normally "
            "block, perform unlimited request volumes, and evade security monitoring entirely."
        ),
        "mitigations": [
            "Ensure backend services are only accessible from the API gateway's IP range, not publicly",
            "Implement mutual TLS between the gateway and backend services to validate the request source",
            "Require a gateway-issued secret header on all backend requests; backend rejects requests without it",
            "Configure security groups/firewall rules to block direct access to backend service ports",
            "Normalize paths and headers at the gateway layer before forwarding to prevent bypass via path tricks",
        ],
        "cwe_ids": ["CWE-284", "CWE-923"],
        "owasp_refs": ["API8:2023"],
        "cve_ids": [],
        "scenario": (
            "An API gateway enforces JWT authentication on all /api/* routes. The backend Express "
            "server is deployed on an EC2 instance with a public IP and port 3000 open in the security "
            "group. An attacker discovers the backend IP via certificate transparency logs and sends "
            "requests directly to port 3000, bypassing all gateway authentication and rate limiting."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/",
        ],
        "tags": ["api-gateway", "bypass", "misconfiguration", "authentication", "api"],
    },

    # ── Excessive Data Exposure ───────────────────────────────────────────────
    {
        "slug": "api-excessive-data-exposure",
        "title": "Excessive API Data Exposure",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "APIs often return more data than the client actually displays, relying on the frontend to "
            "filter sensitive fields from the response. This anti-pattern exposes raw database objects "
            "including internal fields like password hashes, admin flags, internal IDs, account balances, "
            "PII, and cryptographic secrets. An attacker who intercepts or directly calls the API "
            "receives the full response regardless of what the frontend renders."
        ),
        "impact": (
            "Excessive data exposure may reveal password hashes enabling offline cracking, internal "
            "field names useful for mass assignment attacks, admin boolean flags useful for privilege "
            "checks, or PII fields not visible in the UI but present in the JSON. This widens the "
            "blast radius of any compromise and often violates data minimization requirements under "
            "GDPR and CCPA."
        ),
        "mitigations": [
            "Define explicit response schemas using serializers/DTOs that include only required fields",
            "Never return ORM model objects directly — always project to a purpose-specific response type",
            "Implement API schema validation and test that response fields match the documented schema",
            "Conduct regular API response audits to identify fields that should be excluded",
            "Use GraphQL to let clients specify exactly which fields they need — but enforce server-side field permissions",
        ],
        "cwe_ids": ["CWE-213", "CWE-200"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "A user profile API returns: `{id, email, name, passwordHash, isAdmin, stripeCustomerId, "
            "internalAccountTier, lastLoginIp, createdAt}`. The mobile app only displays name and email, "
            "but an attacker calling the API directly receives passwordHash (bcrypt, crackable), isAdmin, "
            "and Stripe customer IDs for all users they can enumerate."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
        ],
        "tags": ["data-exposure", "api", "information-disclosure", "serialization", "privacy"],
    },

    # ── API Callback SSRF ──────────────────────────────────────────────────────
    {
        "slug": "api-callback-ssrf",
        "title": "API Callback URL SSRF",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "Many APIs accept callback URLs for asynchronous operations (payment notifications, "
            "webhook delivery, status callbacks, import/export notifications). When the API server "
            "fetches these caller-specified URLs without validating that they point to legitimate "
            "external destinations, an attacker can specify internal service URLs, cloud metadata "
            "endpoints, or localhost addresses to perform SSRF through the API callback mechanism."
        ),
        "impact": (
            "API callback SSRF allows probing internal services (databases, admin panels, internal APIs), "
            "accessing cloud metadata credentials, and reading internal file content if the callback "
            "mechanism follows redirects to file:// URLs. The API server's privileged network position "
            "is fully exploitable, and responses may be included in the API response or log output."
        ),
        "mitigations": [
            "Validate callback URLs against an allowlist of permitted schemes (https only) and IP ranges",
            "Resolve callback URLs at registration time and reject RFC1918 addresses, loopback, and metadata IPs",
            "Implement a callback delivery service with strict egress controls and no internal network access",
            "Use DNS-rebinding-resistant URL validation that resolves at delivery time and re-checks the IP",
            "Log all callback delivery attempts and alert on requests to unusual IP ranges",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["API7:2023"],
        "cve_ids": [],
        "scenario": (
            "A payment processing API accepts a callback_url parameter: POST /payments {amount, callback_url}. "
            "An attacker sets callback_url=http://169.254.169.254/latest/meta-data/iam/security-credentials/PaymentRole. "
            "The API server fetches the URL and the AWS credential JSON is included in the webhook payload "
            "delivered back to the attacker's endpoint."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/",
        ],
        "tags": ["ssrf", "api", "callback", "webhook", "cloud"],
    },

    # ── GraphQL Mutation Rate Limiting ────────────────────────────────────────
    {
        "slug": "graphql-alias-batching",
        "title": "GraphQL Alias-Based Brute Force",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "GraphQL allows field aliasing, where multiple instances of the same field can be queried "
            "in a single request under different alias names. This feature can be abused to bypass "
            "per-request rate limiting: instead of sending 1000 login attempts as 1000 requests, "
            "an attacker sends a single request with 1000 aliased mutations (login1: login(email:'a@b.com',pass:'pass1'), "
            "login2: login(email:'a@b.com',pass:'pass2'), ...) — all processed in a single API call, "
            "bypassing any per-request or per-IP rate limits."
        ),
        "impact": (
            "Alias-based batching can completely defeat rate limiting on authentication endpoints, "
            "OTP validation, token endpoints, and any mutation that should be rate-limited. An attacker "
            "can test thousands of passwords per request, effectively performing unlimited brute force "
            "while appearing as a single API call in rate limit counters."
        ),
        "mitigations": [
            "Implement query complexity analysis that counts alias instances toward the rate limit",
            "Limit the number of operations allowed per request at the GraphQL layer",
            "Apply per-operation rate limiting at the resolver level, not just per HTTP request",
            "Use persisted queries / query allowlisting to prevent arbitrary alias batching",
            "Implement account lockout at the business logic level independent of API rate limits",
        ],
        "cwe_ids": ["CWE-770", "CWE-307"],
        "owasp_refs": ["API4:2023"],
        "cve_ids": [],
        "scenario": (
            "A GraphQL API rate-limits /graphql to 100 requests per minute. An attacker sends: "
            "`mutation { a1: login(email:'u@ex.com',pass:'pass1') { token } a2: login(email:'u@ex.com',pass:'pass2') "
            "{ token } ... a1000: login(...) { token } }` — 1000 password attempts in 1 HTTP request, "
            "bypassing the rate limit entirely and cracking the password within 5 requests."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/",
        ],
        "tags": ["graphql", "batching", "alias", "brute-force", "rate-limiting"],
    },

    # ── JWT Key Confusion with JWK Injection ──────────────────────────────────
    {
        "slug": "api-jwt-jwk-injection",
        "title": "JWT Embedded JWK Header Injection",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "description": (
            "The JWK Set Header (kid, jku, jwk parameters in JWT headers) can be abused by attackers "
            "against vulnerable JWT libraries. The `jwk` header parameter allows embedding a public "
            "key directly in the token header. Vulnerable implementations that use the embedded JWK "
            "to verify the token's signature (instead of a trusted server-side key) will accept any "
            "token signed with the attacker's own key pair, as the attacker controls both the key "
            "used for signing and the key used for verification."
        ),
        "impact": (
            "JWK injection allows complete authentication bypass: an attacker generates their own "
            "RSA key pair, crafts a JWT with arbitrary claims (admin role, any user ID, any permissions), "
            "embeds their public key in the jwk header, signs it with their private key, and the "
            "vulnerable server verifies it as valid. All API security is bypassed."
        ),
        "mitigations": [
            "Never use JWK, jku, or kid header values to dynamically select the verification key",
            "Verify JWTs using a hardcoded, server-side key or key set (JWKS endpoint) only",
            "If supporting multiple keys (key rotation), maintain an explicit allowlist of trusted key IDs",
            "Use a vetted JWT library with secure defaults (python-jose, auth0/java-jwt, nimbus-jose-jwt)",
            "Regularly audit JWT verification logic with security-focused code review",
        ],
        "cwe_ids": ["CWE-347", "CWE-287"],
        "owasp_refs": ["API2:2023"],
        "cve_ids": ["CVE-2018-0114"],
        "scenario": (
            "An API uses a JWT library that processes the `jwk` header parameter. An attacker generates "
            "an RSA key pair locally, crafts `{alg:'RS256', jwk:{kty:'RSA',n:'...attacker_pubkey...'}}` "
            "as the header, sets `{sub:'admin', role:'superadmin'}` as the payload, signs with their "
            "private key, and sends the token. The API uses the embedded jwk to verify — accepting it as valid."
        ),
        "references": [
            "https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-injecting-self-signed-jwts-via-jwk-header-parameter",
        ],
        "tags": ["jwt", "jwk", "authentication-bypass", "rsa", "api"],
    },

    # ── API Schema Validation Bypass ──────────────────────────────────────────
    {
        "slug": "api-schema-validation-bypass",
        "title": "API Schema Validation Bypass via Type Coercion",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "API input validation schemas often enforce type constraints (string length, integer ranges, "
            "enum values) but can be bypassed through type coercion or unexpected data types. Sending "
            "an array where a string is expected, a JSON object where an integer is expected, or "
            "a floating point where an integer is validated may cause the schema validator to "
            "accept the input while downstream code handles the unexpected type differently — "
            "potentially causing injection, crashes, or logic bypasses."
        ),
        "impact": (
            "Schema validation bypasses can allow injection of unexpected data types that trigger "
            "crashes in downstream services, bypass string-length restrictions by using arrays, "
            "circumvent integer validation in pricing or quantity fields, or cause logic errors "
            "in code that assumes a validated type. This is especially dangerous in microservice "
            "architectures where the gateway validates but services assume pre-validated input."
        ),
        "mitigations": [
            "Use strict type enforcement in JSON schema validation (additionalProperties: false, type arrays)",
            "Implement server-side type coercion rejection: reject requests where actual type doesn't match expected",
            "Validate input at every layer in a microservice chain, not just at the gateway",
            "Test API endpoints with fuzz inputs including type variations (array vs string, null, boolean)",
            "Use OpenAPI spec validation middleware that enforces strict type constraints",
        ],
        "cwe_ids": ["CWE-704", "CWE-20"],
        "owasp_refs": ["API6:2023"],
        "cve_ids": [],
        "scenario": (
            "An API validates that price must be an integer > 0. An attacker sends `price: [1]` (JSON array). "
            "The schema validator accepts it (non-null value), but the backend's `if price > 0` comparison "
            "against an array evaluates unexpectedly in the language, causing the purchase to process "
            "with a corrupted price calculation."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/",
        ],
        "tags": ["api", "schema-validation", "type-coercion", "input-validation", "bypass"],
    },

    # ── gRPC Reflection ───────────────────────────────────────────────────────
    {
        "slug": "grpc-reflection-exposure",
        "title": "gRPC Server Reflection Enabled in Production",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "gRPC Server Reflection is a protocol that allows clients to query a gRPC server for its "
            "service definitions at runtime, enabling tools like grpcurl and gRPC UI to discover and "
            "call services without access to the .proto files. When reflection is enabled in production, "
            "it provides attackers with a complete service catalog including all method names, request/response "
            "schemas, and the ability to call any discovered method — equivalent to enabling GraphQL "
            "introspection in production."
        ),
        "impact": (
            "gRPC reflection exposes the full API surface to unauthenticated enumeration, reveals "
            "internal service names, method signatures, and data structures not intended for public "
            "consumption. Combined with BOLA or BFLA vulnerabilities, it enables targeted exploitation "
            "of privileged internal methods. Internal microservices intended to be accessed only by "
            "other services may expose administrative functions."
        ),
        "mitigations": [
            "Disable gRPC Server Reflection in all production deployments",
            "Restrict reflection to internal IP ranges only if needed for operational tooling",
            "Implement mTLS between gRPC services to prevent unauthenticated service enumeration",
            "Use network policies to restrict gRPC port access to authorized service meshes only",
            "Treat gRPC reflection findings in production as a high-severity misconfiguration in security audits",
        ],
        "cwe_ids": ["CWE-200", "CWE-1059"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "An internal gRPC microservice for account management has reflection enabled and its "
            "port 50051 exposed via an overly permissive security group. An attacker discovers it "
            "via port scanning, uses grpcurl --plaintext target:50051 list to enumerate services, "
            "discovers AccountService.PromoteToAdmin RPC, and calls it to escalate their account."
        ),
        "references": [
            "https://grpc.github.io/grpc/core/md_doc_server-reflection.html",
        ],
        "tags": ["grpc", "reflection", "api", "enumeration", "information-disclosure"],
    },

    # ── API Key in Response ───────────────────────────────────────────────────
    {
        "slug": "api-key-in-response",
        "title": "API Key / Secret Returned in API Response",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "API responses that include sensitive credentials — API keys, secret tokens, private keys, "
            "or internal connection strings — create inadvertent disclosure through legitimate API usage. "
            "This occurs when server-side models that contain secret fields are serialized directly into "
            "responses (excessive data exposure), when admin APIs return credentials to provision services, "
            "or when audit logs and error messages include credential values. Mobile and JavaScript clients "
            "that log API responses further amplify the risk."
        ),
        "impact": (
            "Credentials returned in API responses are captured in browser DevTools, mobile proxy "
            "intercepts, CDN logs, and client-side logging frameworks. Any user who inspects API "
            "traffic can harvest credentials they should never receive. Admin API credentials expose "
            "full platform control; third-party integration credentials enable impersonation of the "
            "application in external services."
        ),
        "mitigations": [
            "Exclude all credential fields from API serializers using explicit allowlists",
            "Return secrets only once (at creation time) and never in subsequent reads",
            "Use opaque credential references: return a key ID instead of the key value",
            "Mask partial credential values in any UI or API display (show only last 4 characters)",
            "Audit all API response schemas for inadvertent credential field inclusion",
        ],
        "cwe_ids": ["CWE-200", "CWE-312"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "An admin API to retrieve integration settings returns: `{id, name, apiKey: 'LIVE_KEY_full_value', "
            "webhookSecret: 'whsec_full_value'}`. A compromised admin account's session is used by an "
            "attacker to call GET /api/integrations and harvest all production API keys and webhook "
            "secrets for all third-party service integrations."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
        ],
        "tags": ["api-key", "credential-exposure", "response", "data-exposure", "api"],
    },

    # ── mTLS Bypass ───────────────────────────────────────────────────────────
    {
        "slug": "mtls-misconfiguration",
        "title": "mTLS Misconfiguration — Certificate Validation Bypass",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Mutual TLS (mTLS) requires both client and server to present valid certificates, "
            "providing strong authentication for machine-to-machine API communication. mTLS "
            "misconfigurations include accepting certificates from any CA (not just the internal CA), "
            "not verifying certificate fields (CN, SAN, OU) beyond the CA chain, trusting expired "
            "certificates, or bypassing mTLS for specific paths or health check endpoints that "
            "can be abused. Forwarded certificate headers (X-Forwarded-Client-Cert) that are "
            "accepted without TLS termination validation are another common bypass."
        ),
        "impact": (
            "mTLS misconfiguration allows unauthorized service-to-service communication, bypassing "
            "the primary authentication mechanism for internal APIs. In zero-trust architectures "
            "where mTLS is the only authentication layer, a bypass grants full access to all "
            "internal service APIs. Header injection bypasses (forging X-Forwarded-Client-Cert) "
            "are particularly severe as they require no certificate at all."
        ),
        "mitigations": [
            "Pin the internal CA certificate and reject certificates from any other CA",
            "Validate all certificate fields: CN/SAN against a service allowlist, expiry, revocation status",
            "Never trust X-Forwarded-Client-Cert headers from non-TLS-terminating proxy hops",
            "Apply mTLS consistently — do not exempt health check or metrics endpoints",
            "Implement certificate rotation and automated revocation checking (OCSP stapling)",
        ],
        "cwe_ids": ["CWE-295", "CWE-297"],
        "owasp_refs": ["API8:2023"],
        "cve_ids": [],
        "scenario": (
            "An internal API trusts X-SSL-CLIENT-CERT headers without verifying they arrive via "
            "mTLS termination. An attacker with access to the internal network forges the header: "
            "`X-SSL-CLIENT-CERT: TRUSTED_SERVICE_CERT` in a plain HTTP request, bypassing mTLS "
            "authentication entirely and accessing all internal API endpoints."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
        "tags": ["mtls", "certificate", "authentication", "api", "service-to-service"],
    },

    # ── Injection via API Path Segment ────────────────────────────────────────
    {
        "slug": "api-path-injection",
        "title": "API Path Parameter Injection",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "REST APIs that embed user-supplied values in URL path segments without proper validation "
            "can be vulnerable to path traversal and injection attacks. Path parameters like "
            "`/api/v1/files/{filename}` or `/api/users/{id}/profile` can be manipulated with URL-encoded "
            "traversal sequences (%2F, %2E%2E), special characters, or values that alter the request "
            "routing. Frameworks that perform URL normalization differently from routing logic create "
            "discrepancies exploitable for access control bypass."
        ),
        "impact": (
            "API path injection can achieve path traversal to read arbitrary files, access unintended "
            "API endpoints by injecting extra path segments, bypass access controls through path "
            "normalization differences, or cause unexpected behavior in downstream microservices "
            "that reconstruct file paths or API calls using the path parameter."
        ),
        "mitigations": [
            "Validate and allowlist path parameter values before use in file operations or downstream requests",
            "Use strict routing patterns that reject unexpected characters in path segments",
            "Normalize URL paths consistently between the API gateway and backend service",
            "Apply path traversal detection (../, %2e%2e, %252e) to all path parameters",
            "Use IDs instead of filenames or resource names in REST path parameters",
        ],
        "cwe_ids": ["CWE-22", "CWE-20"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "A file management API serves files at GET /api/files/{filename}. The backend constructs: "
            "`path = BASE_DIR + '/' + filename` and returns the file. An attacker requests "
            "/api/files/..%2F..%2F..%2Fetc%2Fpasswd which the server decodes and uses to read "
            "/etc/passwd, returning it in the API response."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/",
        ],
        "tags": ["path-traversal", "api", "path-parameter", "injection", "rest"],
    },

    # ── Swagger/OpenAPI Exposure ──────────────────────────────────────────────
    {
        "slug": "api-docs-public-exposure",
        "title": "Sensitive API Documentation Publicly Exposed",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "Swagger UI, OpenAPI JSON/YAML, and other API documentation interfaces are frequently "
            "deployed in production without authentication. These documents provide a complete map "
            "of the API — all endpoints, methods, parameters, authentication schemes, and response "
            "schemas. In some cases, Swagger UI allows live API calls from the documentation page "
            "using the viewer's session, enabling CSRF-style attacks. Internal API documentation "
            "at /api-docs, /swagger, /openapi.json exposes the full attack surface."
        ),
        "impact": (
            "Public API documentation removes the reconnaissance burden from attackers, providing "
            "a ready-made attack plan. Internal and admin endpoints documented but intended for "
            "server-side use only become immediate targets. Example request payloads in documentation "
            "may reveal internal field names useful for mass assignment attacks."
        ),
        "mitigations": [
            "Restrict API documentation to authenticated users or internal IP ranges in production",
            "Disable Swagger UI entirely in production; serve documentation only in development environments",
            "Exclude internal, admin, and debug endpoints from public OpenAPI specifications",
            "Use separate OpenAPI specs for public vs. internal APIs",
            "Disable Swagger UI's 'Try it out' feature in any production-facing instance",
        ],
        "cwe_ids": ["CWE-200", "CWE-1059"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "A production banking API exposes /swagger-ui.html without authentication. The Swagger "
            "spec lists a POST /internal/admin/users/promote endpoint not accessible from the web "
            "UI. An attacker uses the 'Try it out' feature with their session cookie to call the "
            "endpoint and promote their account to administrator."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
        ],
        "tags": ["swagger", "openapi", "documentation", "api", "information-disclosure"],
    },

]
