API_EXTENDED4_VULNS = [
    {
        "slug": "api-broken-object-property-level-authorization-mass-update",
        "title": "API Broken Object Property Level Authorization (Mass Update)",
        "category_slug": "api",
        "parent_slug": "api-broken-object-property-auth",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "This vulnerability occurs when an API allows users to update an object but fails "
            "to restrict which properties of that object can be modified. While a user "
            "might be authorized to update their own profile (e.g., name, bio), they "
            "should not be able to modify internal properties like 'role', 'is_admin', "
            "or 'credit_balance'. If the API endpoint accepts a JSON object and "
            "blindly applies all provided fields to the database record, an attacker "
            "can perform a 'mass assignment' attack to elevate their privileges "
            "or manipulate sensitive state within the application."
        ),
        "impact": (
            "The impact of broken object property level authorization can range from "
            "privilege escalation (becoming an admin) to financial fraud (increasing "
            "account balance). It allows an attacker to bypass business logic and "
            "security controls by directly modifying the underlying data structure. "
            "This is particularly dangerous in modern frameworks that use Object-Relational "
            "Mapping (ORM) and automatically map request bodies to database models."
        ),
        "mitigations": [
            "Implement a strict allowlist of properties that are permitted to be updated for each user role",
            "Use Data Transfer Objects (DTOs) or ViewModels to decouple the API request body from the internal database model",
            "Explicitly map each field from the request to the model rather than using bulk update functions",
            "Perform server-side validation on every property in the request to ensure it is appropriate for the user's context",
            "Apply the principle of least privilege to the database user used by the API",
        ],
        "cwe_ids": ["CWE-915"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "A user updates their profile via 'PATCH /api/users/me' with '{ \"bio\": \"New bio\" }'. "
            "An attacker observes this and sends '{ \"bio\": \"New bio\", \"is_admin\": true }'. "
            "The API processes the request and updates the 'is_admin' field in the database, "
            "granting the attacker full administrative access to the system."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x13-broken-object-property-level-authorization",
        ],
        "tags": ["api", "mass-assignment", "privilege-escalation", "authorization", "logic-flaw"],
    },
    {
        "slug": "api-unrestricted-resource-consumption-via-large-payloads",
        "title": "API Unrestricted Resource Consumption via Large Payloads",
        "category_slug": "api",
        "parent_slug": "api-unrestricted-resource-consumption",
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Unrestricted resource consumption occurs when an API does not impose limits on "
            "the size or complexity of incoming requests, leading to the exhaustion of "
            "server resources like CPU, memory, or disk space. An attacker can send "
            "extremely large JSON payloads, deeply nested objects, or requests that "
            "trigger intensive processing (like image resizing or complex calculations). "
            "Without proper limits, a small number of such requests can overwhelm the "
            "server, causing it to slow down or crash, effectively resulting in a "
            "Denial of Service (DoS) for all users."
        ),
        "impact": (
            "The primary impact is service unavailability (DoS). This can lead to financial "
            "losses, damage to reputation, and disruption of critical business processes. "
            "In cloud environments, unrestricted resource consumption can also lead to "
            "significant unexpected costs as the infrastructure attempts to scale "
            "automatically to handle the malicious load. Furthermore, memory exhaustion "
            "can lead to process crashes that might be exploitable in other ways."
        ),
        "mitigations": [
            "Implement strict limits on the maximum size of the request body (e.g., in bytes)",
            "Enforce limits on the maximum depth of nested JSON/XML objects to prevent stack overflow",
            "Use rate limiting and quotas to restrict the number of resource-intensive requests per user or IP",
            "Offload heavy processing tasks to background workers with their own resource limits",
            "Monitor server resource usage (CPU, RAM, network) and alert on unusual spikes",
        ],
        "cwe_ids": ["CWE-770"],
        "owasp_refs": ["API4:2023"],
        "cve_ids": [],
        "scenario": (
            "An API endpoint accepts JSON for batch processing. An attacker sends a 500MB JSON "
            "file containing millions of small objects. The server attempts to parse the "
            "entire payload into memory, causing an Out-Of-Memory (OOM) error and "
            "restarting the API service, repeatedly interrupting legitimate traffic."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x14-unrestricted-resource-consumption",
        ],
        "tags": ["api", "dos", "resource-exhaustion", "json", "rate-limiting"],
    },
    {
        "slug": "api-broken-functional-level-authorization-hidden-methods",
        "title": "API Broken Functional Level Authorization (Hidden Methods)",
        "category_slug": "api",
        "parent_slug": "api-bfla",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Broken Functional Level Authorization (BFLA) occurs when an API exposes "
            "administrative or sensitive functions to unauthorized users, often by relying "
            "on 'security through obscurity'. An attacker might discover 'hidden' "
            "HTTP methods (like DELETE or PUT on a resource normally only accessed "
            "via GET) or 'internal' endpoints (like /api/admin/users) that do not "
            "have the same level of authorization checking as the public ones. This is "
            "common when a single API serves both a user-facing frontend and an "
            "admin dashboard, but the authorization logic is inconsistently applied."
        ),
        "impact": (
            "Successful exploitation of BFLA allows an attacker to perform sensitive "
            "actions they should not have access to, such as deleting user accounts, "
            "exporting the entire database, or changing system configurations. This "
            "can result in massive data loss, unauthorized access to sensitive "
            "information, and complete compromise of the application's integrity "
            "and availability."
        ),
        "mitigations": [
            "Implement a centralized authorization service or middleware that checks permissions for every endpoint and method",
            "Use a 'deny-by-default' approach where all new endpoints and methods require explicit authorization",
            "Regularly audit the API for undocumented or hidden endpoints and methods",
            "Ensure that administrative functions are completely separated from user-facing APIs, potentially on a different domain or port",
            "Maintain a clear mapping of roles to permitted functions and enforce it strictly at the API gateway or application level",
        ],
        "cwe_ids": ["CWE-285"],
        "owasp_refs": ["API5:2023"],
        "cve_ids": [],
        "scenario": (
            "A user can view their order at 'GET /api/orders/123'. An attacker tries 'DELETE "
            "/api/orders/123' and finds that the API deletes the order without checking "
            "if the user has administrative privileges, as the developers assumed only "
            "the admin UI would ever send a DELETE request."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x15-broken-function-level-authorization",
        ],
        "tags": ["api", "authorization", "privilege-escalation", "bfla", "hidden-methods"],
    },
    {
        "slug": "api-ssrf-via-file-import-from-url",
        "title": "API SSRF via File Import from URL",
        "category_slug": "api",
        "parent_slug": "api-ssrf",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Many APIs allow users to import data or media by providing a URL. If the API "
            "server fetches the content from the provided URL without sufficient "
            "validation, it is vulnerable to Server-Side Request Forgery (SSRF). An "
            "attacker can provide URLs pointing to internal services (e.g., http://localhost:8080/admin) "
            "or cloud metadata endpoints (e.g., http://169.254.169.254). The API server "
            "will make the request on behalf of the attacker, potentially revealing "
            "sensitive information about the internal network or infrastructure "
            "that is not accessible from the outside."
        ),
        "impact": (
            "SSRF can lead to unauthorized access to internal systems, data exfiltration, "
            "and in some cases, Remote Code Execution if the attacker can interact "
            "with a vulnerable internal service (like a legacy database or an "
            "unprotected management interface). In cloud environments, SSRF is "
            "frequently used to steal IAM credentials from metadata services, "
            "allowing the attacker to escalate their privileges to the entire "
            "cloud account."
        ),
        "mitigations": [
            "Strictly validate and whitelist allowed domains and protocols (e.g., only https://trusted.com)",
            "Prohibit the use of IP addresses and reserved hostnames (localhost, internal) in URLs",
            "Use a dedicated, network-isolated service or proxy for fetching external content",
            "Implement a strict timeout and limit the size of the data being fetched",
            "Verify that the resolved IP of the provided hostname does not belong to a private or internal network range",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["API6:2023"],
        "cve_ids": [],
        "scenario": (
            "An API endpoint 'POST /api/profile/avatar' accepts a 'url' parameter. An "
            "attacker provides 'http://169.254.169.254/latest/meta-data/'. The API "
            "server fetches the URL and returns the AWS metadata in the response, "
            "giving the attacker details about the server's instance ID and IAM roles."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x16-unrestricted-access-to-sensitive-business-flows",
        ],
        "tags": ["api", "ssrf", "internal-network", "cloud-metadata", "data-leak"],
    },
    {
        "slug": "api-security-misconfiguration-detailed-stack-traces",
        "title": "API Security Misconfiguration (Detailed Stack Traces)",
        "category_slug": "api",
        "parent_slug": "api-security-misconfiguration",
        "severity": "Low",
        "platform_tags": ["api"],
        "description": (
            "Security misconfigurations occur when API servers or frameworks are not "
            "properly hardened for production. A common example is leaving detailed "
            "error messages and stack traces enabled. When an error occurs, the API "
            "returns a verbose response containing internal file paths, library "
            "versions, database query snippets, and other environment details. This "
            "information might seem harmless individually, but it provides attackers "
            "with a detailed map of the application's internal structure and "
            "vulnerabilities."
        ),
        "impact": (
            "Detailed stack traces facilitate further attacks by revealing exactly "
            "which technologies and versions are being used, making it easier to "
            "find and exploit known CVEs. They can also leak sensitive business "
            "logic, database schemas, and occasionally even hardcoded secrets "
            "or API keys that appear in the execution context at the time of the "
            "error. This significantly reduces the effort required for reconnaissance."
        ),
        "mitigations": [
            "Disable detailed error messages and stack traces in production environments",
            "Implement a global exception handler that returns generic error messages to the client (e.g., 'Internal Server Error')",
            "Log the full stack trace and error details to a secure, centralized logging system for internal debugging",
            "Regularly review and harden the configuration of the API server, framework, and database",
            "Use a security scanner to identify common misconfigurations and exposed debug endpoints",
        ],
        "cwe_ids": ["CWE-209"],
        "owasp_refs": ["API7:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker sends an invalid JSON payload to an endpoint. The API crashes "
            "and returns a 500 error with a full stack trace. The trace reveals that "
            "the app is using an outdated version of a library with a known RCE "
            "vulnerability and also leaks the absolute path to the .env file."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x17-security-misconfiguration",
        ],
        "tags": ["api", "misconfiguration", "stack-trace", "information-disclosure", "reconnaissance"],
    },
    {
        "slug": "api-improper-inventory-of-legacy-unprotected-endpoints",
        "title": "API Improper Inventory of Legacy Unprotected Endpoints",
        "category_slug": "api",
        "parent_slug": "api-improper-inventory",
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Improper inventory management happens when organizations lose track of old "
            "versions of their API that are still active and connected to the same "
            "production data. These legacy endpoints (e.g., /v1/users) often lack the "
            "security enhancements, authorization checks, and rate limiting implemented "
            "in the current version (/v3/users). Attackers can discover these "
            "deprecated versions through brute-force, documentation leaks, or "
            "historical data and use them to bypass modern security controls."
        ),
        "impact": (
            "The impact is often the re-introduction of vulnerabilities that were "
            "previously patched in newer versions. An attacker might use an old "
            "v1 endpoint that is vulnerable to SQL injection or BOLA to extract "
            "data that is protected in v3. This creates a large, unmanaged attack "
            "surface that undermines the organization's overall security posture."
        ),
        "mitigations": [
            "Maintain an accurate and up-to-date inventory of all API versions and endpoints",
            "Implement a formal sunsetting process for old API versions, including clear communication and deadlines",
            "Apply the same level of security controls (auth, rate limiting, logging) to all active API versions",
            "Use an API Gateway to monitor and restrict traffic to deprecated or unapproved endpoints",
            "Regularly perform automated discovery of shadow APIs and undocumented endpoints",
        ],
        "cwe_ids": ["CWE-1059"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "The current API version is v3 and requires MFA. An attacker discovers that "
            "the v1 API is still active at '/v1/login' and does not require MFA. "
            "They use a list of leaked credentials to perform a credential stuffing "
            "attack against the v1 endpoint and successfully hijack several accounts."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x19-improper-inventory-management",
        ],
        "tags": ["api", "inventory-management", "legacy-api", "shadow-api", "bypass"],
    },
    {
        "slug": "api-unsafe-consumption-of-external-data-entities",
        "title": "API Unsafe Consumption of External Data Entities",
        "category_slug": "api",
        "parent_slug": "api-unsafe-consumption",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Unsafe consumption occurs when an API trusts and processes data from "
            "external sources (like third-party APIs or webhooks) without proper "
            "validation or sanitization. This is particularly dangerous when the "
            "external data is used in security-critical operations, such as "
            "authorization decisions, or when it is passed to dangerous functions "
            "like XML parsers or system commands. An attacker can compromise the "
            "third-party service or spoof its responses to inject malicious "
            "payloads into the consuming API."
        ),
        "impact": (
            "The impact depends on how the unsafe data is used. It can lead to "
            "SQL Injection, XXE, Command Injection, or Cross-Site Scripting (XSS) "
            "within the internal application. It can also cause business logic "
            "bypasses if the API relies on external data to determine a user's "
            "permissions or subscription status. This vulnerability effectively "
            "extends the attack surface to all of the API's upstream dependencies."
        ),
        "mitigations": [
            "Treat all data from external APIs and webhooks as untrusted and perform rigorous validation",
            "Implement signature verification (e.g., HMAC) for all incoming webhooks to ensure authenticity",
            "Use a well-defined schema to validate external data before processing it",
            "Avoid passing external data directly into sensitive functions or database queries",
            "Regularly audit the security of third-party integrations and upstream data sources",
        ],
        "cwe_ids": ["CWE-20"],
        "owasp_refs": ["API10:2023"],
        "cve_ids": [],
        "scenario": (
            "An API integrates with a third-party shipping provider. When receiving a "
            "webhook with status updates, it uses the 'tracking_id' directly in a "
            "SQL query. An attacker spoofs a webhook from the provider with a "
            "malicious 'tracking_id' containing a SQL injection payload, allowing "
            "them to dump the API's internal database."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x1a-unsafe-consumption-of-apis",
        ],
        "tags": ["api", "unsafe-consumption", "third-party", "webhooks", "injection"],
    },
    {
        "slug": "api-lack-of-rate-limiting-on-password-reset-tokens",
        "title": "API Lack of Rate Limiting on Password Reset Tokens",
        "category_slug": "api",
        "parent_slug": "api-lack-of-rate-limiting",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "When an API endpoint for generating or validating password reset tokens "
            "lacks proper rate limiting, it is vulnerable to brute-force and "
            "enumeration attacks. If the reset tokens are relatively short or "
            "predictable (e.g., 6-digit codes), an attacker can systematically "
            "test thousands of combinations to guess a valid token for a target "
            "account. Without a limit on the number of attempts, the security "
            "of the account depends entirely on the token's complexity, which "
            "might be insufficient against an automated attack."
        ),
        "impact": (
            "The primary impact is unauthorized account takeover. An attacker who "
            "successfully guesses a password reset token can change the target "
            "user's password and gain full access to their account. This is "
            "extremely critical for applications containing sensitive PII or "
            "financial data. It also enables large-scale attacks where an "
            "attacker can attempt to take over many accounts simultaneously."
        ),
        "mitigations": [
            "Implement strict rate limiting on all authentication-related endpoints, especially password reset",
            "Use cryptographically strong, long, and non-predictable tokens (e.g., UUIDs) for password resets",
            "Ensure that reset tokens have a short expiration time (e.g., 15-30 minutes)",
            "Invalidate the token immediately after it has been used or if a new token is requested",
            "Implement account lockout or additional verification steps (like CAPTCHA) after multiple failed attempts",
        ],
        "cwe_ids": ["CWE-307"],
        "owasp_refs": ["API4:2023"],
        "cve_ids": [],
        "scenario": (
            "A mobile app uses a 4-digit code for password resets. An attacker initiates "
            "a reset for 'admin@example.com' and then uses a script to try all 10,000 "
            "combinations against the validation API. Because there is no rate "
            "limit, the script finds the correct code in minutes and changes the "
            "admin's password."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",
        ],
        "tags": ["api", "rate-limiting", "brute-force", "password-reset", "account-takeover"],
    },
    {
        "slug": "api-jwt-none-algorithm-signature-bypass",
        "title": "API JWT 'none' Algorithm Signature Bypass",
        "category_slug": "api",
        "parent_slug": "api-jwt-none-algorithm",
        "severity": "Critical",
        "platform_tags": ["api"],
        "description": (
            "JSON Web Tokens (JWT) include an 'alg' header that specifies the algorithm "
            "used to sign the token. The JWT specification includes a 'none' algorithm, "
            "intended for use in situations where the integrity of the token has already "
            "been verified. However, many vulnerable JWT libraries and implementations "
            "will accept a token with 'alg: none' and skip the signature verification "
            "entirely. An attacker can modify a legitimate token, change the header "
            "to 'none', remove the signature, and change the payload to assume any "
            "identity or role they desire."
        ),
        "impact": (
            "This is a critical authentication bypass. It allows an attacker to "
            "completely circumvent the security of the API and act as any user, "
            "including administrators. Since JWTs are often used for stateless "
            "authentication, the backend trusts the data in the token blindly if the "
            "signature check is bypassed. This leads to full system compromise and "
            "unauthorized access to all data and functions protected by the JWT."
        ),
        "mitigations": [
            "Use a secure and up-to-date JWT library that explicitly disables or ignores the 'none' algorithm",
            "Configure the JWT validation logic to require a specific, strong algorithm (e.g., HS256 or RS256)",
            "Explicitly reject any token where the 'alg' header is set to 'none'",
            "Ensure that the signature verification step cannot be skipped regardless of the header value",
            "Always validate the 'iss' (issuer) and 'aud' (audience) claims to ensure the token was intended for the API",
        ],
        "cwe_ids": ["CWE-345"],
        "owasp_refs": ["API2:2023"],
        "cve_ids": ["CVE-2015-2951"],
        "scenario": (
            "An API uses JWT for auth. An attacker takes their own token: 'eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiam9lIn0.sig'. "
            "They decode the header, change it to '{ \"alg\": \"none\" }', and the payload "
            "to '{ \"user\": \"admin\" }'. They send 'eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.' "
            "(no signature). The API accepts it and grants the attacker admin access."
        ),
        "references": [
            "https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/",
            "https://portswigger.net/web-security/jwt/bypassing-jwt-signature-verification",
        ],
        "tags": ["api", "jwt", "authentication-bypass", "signature-bypass", "critical"],
    },
    {
        "slug": "api-broken-object-level-authorization-via-numeric-id-enumeration",
        "title": "API Broken Object Level Authorization (BOLA) via Numeric ID Enumeration",
        "category_slug": "api",
        "parent_slug": "api-bola",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Broken Object Level Authorization (BOLA) occurs when an API provides access to "
            "a specific object using an ID from the user, but fails to verify that the "
            "authenticated user has permission to access that specific object. When "
            "numeric, sequential IDs are used (e.g., /api/orders/1001), an attacker "
            "can easily guess the IDs of other users' objects by incrementing or "
            "decrementing the value. This 'enumeration' allows them to systematically "
            "crawl the API and extract data for every record in the database."
        ),
        "impact": (
            "BOLA is one of the most common and impactful API vulnerabilities. It leads to "
            "massive unauthorized data disclosure, leaking PII, financial records, "
            "private messages, and other sensitive information. In some cases, it can "
            "also allow an attacker to modify or delete objects belonging to other "
            "users, leading to data loss and business disruption. It is often a "
            "fundamental flaw in the application's authorization architecture."
        ),
        "mitigations": [
            "Implement a robust authorization check for every single request that accesses a specific object ID",
            "Check that the authenticated user owns the object or has been explicitly granted access to it",
            "Use non-enumerable, random identifiers like UUIDs/GUIDs instead of sequential numeric IDs",
            "Implement rate limiting to detect and block attempts to enumerate large numbers of IDs",
            "Avoid exposing internal database keys directly in the API; use a separate 'public' ID for external reference",
        ],
        "cwe_ids": ["CWE-285"],
        "owasp_refs": ["API1:2023"],
        "cve_ids": [],
        "scenario": (
            "A user views their profile at '/api/v1/user/550'. They change the ID to '/api/v1/user/551' "
            "and receive the full profile of another user, including their private email "
            "and address. The attacker then writes a script to iterate through all IDs "
            "from 1 to 10000, dumping the entire user database."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x11-broken-object-level-authorization",
        ],
        "tags": ["api", "bola", "idor", "data-leak", "enumeration"],
    },
    {
        "slug": "api-excessive-data-exposure-via-internal-debug-headers",
        "title": "API Excessive Data Exposure via Internal Debug Headers",
        "category_slug": "api",
        "parent_slug": "api-excessive-data-exposure",
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Excessive data exposure in APIs often happens when the server returns "
            "more information than the client actually needs, relying on the frontend "
            "to filter it out. A specific variant involves internal 'debug' or "
            "'diagnostic' headers that are accidentally left enabled in production. "
            "These headers might contain information about the internal server name, "
            "database query times, cached status, or even snippets of the "
            "untransformed internal data model. Attackers can analyze these headers "
            "to gain insights into the backend architecture and identify potential "
            "bottlenecks or vulnerabilities."
        ),
        "impact": (
            "While seemingly minor, the cumulative effect of excessive data exposure "
            "is significant. It leaks internal infrastructure details that aid in "
            "reconnaissance and targeted attacks. In more serious cases, these "
            "headers can reveal PII or session identifiers that were intended for "
            "internal logging but were leaked in the HTTP response. It also "
            "increases the bandwidth usage and potentially complicates the "
            "client-side logic, making the API less efficient and more prone to errors."
        ),
        "mitigations": [
            "Configure the API to only return the specific fields required by the client for each endpoint",
            "Strip all internal, debug, and diagnostic headers from HTTP responses in production environments",
            "Review the data models used by the API and ensure that sensitive internal fields are not serialized into JSON",
            "Use an API Gateway or reverse proxy to centrally manage and clean up outgoing response headers",
            "Implement automated tests to verify that sensitive headers and fields are not present in production responses",
        ],
        "cwe_ids": ["CWE-201"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "An API response includes a custom header 'X-Internal-Debug-Path: "
            "/var/www/api/v2/utils/auth.php'. This reveals the server is running "
            "PHP, its version (v2), and the exact file path to the authentication "
            "logic, which an attacker can then target with a local file inclusion "
            "attack."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x13-broken-object-property-level-authorization",
        ],
        "tags": ["api", "data-exposure", "headers", "reconnaissance", "misconfiguration"],
    },
    {
        "slug": "api-gateway-security-bypass-via-header-spoofing",
        "title": "API Gateway Security Bypass via Header Spoofing",
        "category_slug": "api",
        "parent_slug": "api-gateway-bypass",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Many organizations use an API Gateway to handle authentication, rate limiting, "
            "and logging. The gateway then forwards the request to the internal backend "
            "service, often adding custom headers (e.g., X-Authenticated-User: 123) to "
            "communicate the user's identity. If the backend service trusts these "
            "headers without verifying that they actually came from the gateway, an "
            "attacker who can bypass the gateway (e.g., if the backend is exposed "
            "directly to the internet) can spoof these headers and assume any identity. "
            "Even if the gateway cannot be bypassed, an attacker might be able to "
            "inject these headers in their initial request, and the gateway might "
            "fail to overwrite them."
        ),
        "impact": (
            "Successful header spoofing leads to complete authentication and authorization "
            "bypass. The attacker can act as any user or administrator simply by "
            "changing a header value. This is especially dangerous in microservices "
            "architectures where trust is often implicitly placed in 'internal' "
            "traffic. It can lead to massive data breaches and unauthorized "
            "control over the entire application ecosystem."
        ),
        "mitigations": [
            "Ensure that backend services are not directly accessible from the internet; they should only accept traffic from the gateway",
            "Implement mutual TLS (mTLS) between the API Gateway and backend services to ensure authentic communication",
            "Use signed tokens (like JWT) to pass user identity from the gateway to the backend, and verify the signature on the backend",
            "Configure the API Gateway to strictly strip or overwrite all 'internal' headers from incoming client requests",
            "Use a unique secret or key in a header that the backend verifies for every request to confirm it originated from the gateway",
        ],
        "cwe_ids": ["CWE-290"],
        "owasp_refs": ["API2:2023"],
        "cve_ids": [],
        "scenario": (
            "A backend service relies on 'X-User-ID' for auth, assuming the Gateway "
            "verified the user. An attacker finds the backend's direct IP address "
            "and sends a request with 'X-User-ID: 1' (the admin). The backend "
            "processes the request without any further checks, giving the attacker "
            "full admin control."
        ),
        "references": [
            "https://blog.cloudflare.com/api-gateway-security-best-practices/",
        ],
        "tags": ["api", "gateway", "bypass", "spoofing", "authentication"],
    },
    {
        "slug": "api-callback-ssrf-via-user-controlled-webhooks",
        "title": "API Callback SSRF via User-Controlled Webhooks",
        "category_slug": "api",
        "parent_slug": "api-callback-ssrf",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Many APIs allow users to register callback URLs or webhooks that the API will "
            "notify when a certain event (like a payment or a file upload) is completed. "
            "This is a specific form of SSRF where the vulnerability is in the 'callback' "
            "mechanism itself. If the API does not validate the callback URL, an attacker "
            "can provide an internal IP or a URL to a sensitive service. When the "
            "event is triggered, the API server will send a POST request (often containing "
            "sensitive data about the event) to the attacker's chosen internal target."
        ),
        "impact": (
            "This vulnerability allows an attacker to interact with internal services "
            "using POST requests, which is more powerful than simple GET-based SSRF. "
            "They can trigger actions in internal management consoles, submit data "
            "to internal forms, or exploit vulnerabilities in internal APIs that are "
            "not protected by authentication because they are 'internal'. It can "
            "also lead to the leakage of the sensitive data that the API was "
            "intending to send to the legitimate callback."
        ),
        "mitigations": [
            "Implement a strict whitelist of allowed domains and protocols for all callback URLs",
            "Do not allow IP addresses or internal hostnames in callback registrations",
            "Use an isolated, low-privilege 'callback worker' in a separate network segment to make outbound requests",
            "Require users to prove ownership of a callback URL (e.g., via a 'challenge' request) before it can be activated",
            "Log all callback attempts and monitor for high volumes of requests to unusual or internal destinations",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["API6:2023"],
        "cve_ids": [],
        "scenario": (
            "An e-commerce API allows setting a 'success_url' for payments. An attacker "
            "sets it to 'http://jenkins.internal:8080/job/deploy/build'. When the "
            "attacker makes a small payment, the API server sends a POST request to "
            "Jenkins, triggering an unauthorized production deployment."
        ),
        "references": [
            "https://portswigger.net/web-security/ssrf",
            "https://www.hackerone.com/blog/vulnerability-spotlight-ssrf-via-webhooks",
        ],
        "tags": ["api", "ssrf", "webhooks", "callback", "internal-network"],
    },
    {
        "slug": "api-jwt-jwk-injection-for-token-forgery",
        "title": "API JWT JWK Injection for Token Forgery",
        "category_slug": "api",
        "parent_slug": "api-jwt-jwk-injection",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Some API implementations allow the use of the 'jwk' (JSON Web Key) header "
            "parameter in a JWT to specify the public key that should be used to "
            "verify the token's signature. This is extremely dangerous because it "
            "allows an attacker to provide their own public key directly within "
            "the token's header. If the API doesn't verify that the provided JWK "
            "is from a trusted source, it will use the attacker's key to verify the "
            "attacker's signature, which will always succeed. This allows the "
            "attacker to forge valid-looking tokens for any user."
        ),
        "impact": (
            "Successful JWK injection results in a complete authentication bypass and "
            "allows for arbitrary user impersonation. The attacker can create a "
            "token with their own private key, include the corresponding public key "
            "in the 'jwk' header, and the API will accept it as a legitimate "
            "token issued by the server. This leads to full system compromise and "
            "unauthorized access to all protected data."
        ),
        "mitigations": [
            "Explicitly disable support for the 'jwk' and 'jku' header parameters in the JWT validation logic",
            "Configure the API to only use a pre-defined, trusted set of public keys (e.g., from a local file or a hardcoded whitelist)",
            "If using an external JWKS endpoint, ensure it is served over HTTPS and that the domain is strictly whitelisted",
            "Use a secure JWT library that is known to be resistant to header-based key injection attacks",
            "Regularly rotate your signing keys and monitor for any unusual JWT header values in the logs",
        ],
        "cwe_ids": ["CWE-345"],
        "owasp_refs": ["API2:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker generates a new RSA key pair. They create a JWT with the payload "
            "'{ \"sub\": \"admin\" }' and sign it with their private key. They then "
            "embed their public key in the 'jwk' header of the JWT. The vulnerable API "
            "uses the embedded key to 'verify' the signature, finds it matches, "
            "and logs the attacker in as 'admin'."
        ),
        "references": [
            "https://portswigger.net/web-security/jwt/jwks-injection",
            "https://blog.pentesteracademy.com/hacking-jwt-tokens-jwks-injection-part-1-98777174621c",
        ],
        "tags": ["api", "jwt", "authentication-bypass", "jwk", "signature-bypass"],
    },
    {
        "slug": "api-schema-validation-bypass-via-parameter-pollution",
        "title": "API Schema Validation Bypass via Parameter Pollution",
        "category_slug": "api",
        "parent_slug": "api-schema-validation-bypass",
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Schema validation is often used in APIs to ensure that incoming data matches "
            "the expected format and types. However, an attacker can sometimes bypass "
            "this validation using HTTP Parameter Pollution (HPP). By sending "
            "multiple parameters with the same name, they can confuse the validation "
            "logic. For example, a validator might only check the first occurrence "
            "of a parameter and find it valid, while the application's core logic "
            "might use the second (malicious) occurrence. This is common when the "
            "validator and the application logic are implemented in different "
            "languages or use different parsing libraries."
        ),
        "impact": (
            "Bypassing schema validation can lead to various injection attacks (SQLi, "
            "NoSQLi, Command Injection) that the validation was intended to prevent. "
            "It can also lead to business logic errors if the application processes "
            "unexpected data types or values. This vulnerability undermines the "
            "trust placed in the API's input validation layer and exposes the "
            "vulnerabilities of the underlying data processing logic."
        ),
        "mitigations": [
            "Ensure that the schema validator and the application logic use the same parsing behavior for duplicate parameters",
            "Configure the API Gateway or framework to reject any request containing duplicate parameters with the same name",
            "Perform validation on all occurrences of a parameter if duplicates are allowed",
            "Use a strict, unambiguous data format like JSON for all complex inputs and avoid traditional URL-encoded parameters",
            "Monitor logs for requests where the validator and the application seem to have different interpretations of the input",
        ],
        "cwe_ids": ["CWE-20"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "An API has a validator that ensures 'id' is a number. An attacker sends "
            "'GET /api/data?id=123&id=1' UNION SELECT...'. The validator checks the "
            "first 'id=123' and passes. The backend (e.g., PHP) takes the last 'id' "
            "which contains the SQL injection payload, bypassing the security check."
        ),
        "references": [
            "https://owasp.org/www-project-top-ten/2017/A1_2017-Injection",
            "https://www.imperva.com/learn/application-security/http-parameter-pollution/",
        ],
        "tags": ["api", "schema-validation", "hpp", "bypass", "injection"],
    },
    {
        "slug": "api-grpc-reflection-exposure-of-service-definitions",
        "title": "API gRPC Reflection Exposure of Service Definitions",
        "category_slug": "api",
        "parent_slug": "grpc-reflection-exposure",
        "severity": "Low",
        "platform_tags": ["api"],
        "description": (
            "gRPC reflection is a feature that allows clients to query the server for its "
            "service definitions, including method names, request/response formats, "
            "and data types. While useful for development and debugging, exposing "
            "reflection in production provides attackers with a complete, "
            "machine-readable map of the entire gRPC API. This eliminates the need "
            "for brute-force discovery and allows attackers to easily identify "
            "sensitive methods and craft precise payloads for further exploitation."
        ),
        "impact": (
            "The primary impact is significant information disclosure that facilitates "
            "reconnaissance. Attackers can use tools like 'grpcurl' to automatically "
            "enumerate the entire API surface, discover 'hidden' or internal-only "
            "methods, and understand the exact structure of the data expected by the "
            "server. This greatly reduces the barrier to entry for more serious "
            "attacks like BOLA, BFLA, or injection."
        ),
        "mitigations": [
            "Disable gRPC reflection in production environments by removing the reflection service from the gRPC server initialization",
            "Use environment variables to selectively enable reflection only in development or staging environments",
            "If reflection is absolutely necessary, protect it with strong authentication and restrict its access to trusted IP ranges",
            "Regularly audit the gRPC configuration to ensure reflection and other debug features are not accidentally enabled",
            "Use a gRPC-aware firewall or gateway to monitor and restrict access to the reflection service",
        ],
        "cwe_ids": ["CWE-200"],
        "owasp_refs": ["API7:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker finds a gRPC port open on a production server. They run "
            "'grpcurl -plaintext <host>:<port> list' and receive a list of all "
            "available services, including 'InternalAdminService'. They then use "
            "'describe' to see the exact structure of the 'DeleteAllData' method, "
            "which they then proceed to call."
        ),
        "references": [
            "https://github.com/grpc/grpc/blob/master/doc/server-reflection.md",
            "https://cloud.google.com/endpoints/docs/grpc/grpc-service-config",
        ],
        "tags": ["api", "grpc", "reflection", "reconnaissance", "information-disclosure"],
    },
    {
        "slug": "api-key-exposure-in-server-side-error-logs",
        "title": "API Key Exposure in Server-Side Error Logs",
        "category_slug": "api",
        "parent_slug": "api-key-in-response",
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "API keys, secrets, and bearer tokens are often accidentally logged by the "
            "server when an error occurs. This happens if the application logs the "
            "entire request object (including headers) or if the key is passed as a "
            "parameter in the URL and the server logs the full URL on error. If the "
            "logs are stored insecurely, or if they are accessible to unauthorized "
            "internal staff or via a log disclosure vulnerability, the API keys "
            "can be stolen and used to impersonate the application or its users."
        ),
        "impact": (
            "Exposure of API keys leads to unauthorized access and potential data "
            "breaches. If a high-privilege key (like an admin key or a service "
            "account key) is leaked, the attacker can gain full control over the "
            "API. This is a common way for attackers who have gained a small "
            "foothold in a network to escalate their privileges by finding secrets "
            "in logs or configuration files."
        ),
        "mitigations": [
            "Configure logging frameworks to automatically mask or redact sensitive headers (e.g., Authorization, X-API-Key)",
            "Avoid passing API keys or tokens in the URL; always use HTTP headers or a secure body",
            "Implement a strict log retention policy and ensure that logs are stored in a secure, encrypted location",
            "Restrict access to log files and log management systems using the principle of least privilege",
            "Use automated tools to scan logs for patterns of API keys and other secrets and alert on findings",
        ],
        "cwe_ids": ["CWE-532"],
        "owasp_refs": ["API7:2023"],
        "cve_ids": [],
        "scenario": (
            "An API crashes when a user sends an excessively long string. The server "
            "logs the error along with the full request: 'Error processing request "
            "/api/data?key=PROD_SECRET_KEY_123...'. An attacker who later gains "
            "read access to the log files finds the production API key and uses "
            "it to steal customer data."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x17-security-misconfiguration",
        ],
        "tags": ["api", "logging", "api-key", "data-leak", "secrets-management"],
    },
    {
        "slug": "api-mtls-misconfiguration-missing-certificate-revocation-check",
        "title": "API mTLS Misconfiguration (Missing Certificate Revocation Check)",
        "category_slug": "api",
        "parent_slug": "mtls-misconfiguration",
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Mutual TLS (mTLS) provides strong authentication by requiring both the "
            "client and the server to present a valid certificate. However, the "
            "security of mTLS is undermined if the server fails to check if a "
            "client's certificate has been revoked. If a client's private key is "
            "compromised and the certificate is revoked by the CA, the server "
            "will still accept it as valid if it doesn't consult a Certificate "
            "Revocation List (CRL) or use the Online Certificate Status Protocol "
            "(OCSP) during the handshake."
        ),
        "impact": (
            "This misconfiguration allows an attacker who has stolen a revoked "
            "certificate and its private key to continue impersonating the "
            "legitimate client. This bypasses the primary benefit of mTLS and "
            "allows unauthorized access to the API. It is especially critical in "
            "B2B integrations where certificates are often the only form of "
            "authentication and might be valid for long periods."
        ),
        "mitigations": [
            "Configure the API server to perform mandatory CRL or OCSP checks for all client certificates",
            "Use short-lived certificates to minimize the window of opportunity for an attacker using a compromised key",
            "Implement an automated process for certificate renewal and revocation within the organization",
            "Monitor for failed mTLS handshakes and investigate any patterns of revoked certificate usage",
            "Ensure that the CA used for mTLS provides a reliable and highly available CRL or OCSP responder",
        ],
        "cwe_ids": ["CWE-295"],
        "owasp_refs": ["API2:2023"],
        "cve_ids": [],
        "scenario": (
            "A partner's API certificate is stolen. The partner revokes the certificate. "
            "However, the target API server is not configured to check for "
            "revocations. The attacker uses the stolen certificate to access the "
            "API and steal sensitive partner data, despite the certificate being "
            "officially 'invalid'."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
        "tags": ["api", "mtls", "certificates", "authentication", "misconfiguration"],
    },
    {
        "slug": "api-path-injection-via-user-controlled-base-url",
        "title": "API Path Injection via User-Controlled Base URL",
        "category_slug": "api",
        "parent_slug": "api-path-injection",
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Some APIs allow users to specify a 'base URL' or a 'service name' that is "
            "then used to construct a full URL for an internal or external request. "
            "If the API doesn't properly sanitize this input, an attacker can "
            "use path traversal characters (like ../) or URL fragments (#) to "
            "manipulate the resulting URL. This can be used to redirect the "
            "API's request to a different endpoint on the same server or a "
            "completely different server, potentially leading to SSRF or "
            "unauthorized data access."
        ),
        "impact": (
            "The impact of path injection is similar to SSRF and Open Redirect. An "
            "attacker can trick the API into making requests to unintended "
            "destinations, potentially leaking sensitive authentication tokens "
            "sent in the request or gaining access to internal endpoints that "
            "are not directly exposed. It can also be used to bypass routing "
            "logic and access administrative functions by 'traversing' out of "
            "the intended path."
        ),
        "mitigations": [
            "Avoid allowing users to provide raw base URLs or service names; use a predefined whitelist instead",
            "Strictly sanitize any user-controlled input used in URL construction, removing characters like '..', '/', and '#'",
            "Use a robust URL parsing library to build URLs rather than simple string concatenation",
            "Validate that the final constructed URL points to an expected and authorized destination",
            "Implement strict egress rules at the network level to limit the destinations the API can reach",
        ],
        "cwe_ids": ["CWE-22"],
        "owasp_refs": ["API6:2023"],
        "cve_ids": [],
        "scenario": (
            "An API endpoint '/api/proxy?service=storage' constructs 'https://internal.local/storage/data'. "
            "An attacker sends '?service=auth/../admin'. The API constructs "
            "'https://internal.local/auth/../admin/data', which resolves to "
            "'https://internal.local/admin/data', bypassing the intended 'storage' service."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Path_Traversal",
        ],
        "tags": ["api", "path-traversal", "ssrf", "injection", "bypass"],
    },
    {
        "slug": "api-docs-exposure-on-production-environments",
        "title": "API Docs Exposure on Production Environments",
        "category_slug": "api",
        "parent_slug": "api-docs-public-exposure",
        "severity": "Low",
        "platform_tags": ["api"],
        "description": (
            "Interactive API documentation tools like Swagger UI, ReDoc, or GraphQL "
            "Playground are often left enabled on production servers. While helpful "
            "for developers, they provide a public, searchable, and interactive "
            "index of every single endpoint, method, and data structure in the "
            "API. This includes undocumented, internal, or 'hidden' endpoints "
            "that the organization did not intend to expose to the public. "
            "Attackers use these docs to quickly understand the API's "
            "functionality and identify potential targets for exploitation."
        ),
        "impact": (
            "Exposed API docs significantly lower the effort required for reconnaissance. "
            "They reveal the entire attack surface in a neatly organized format, "
            "often including example requests and descriptions of business logic. "
            "This makes it trivial for attackers to find vulnerable endpoints (like "
            "those with missing auth or BOLA flaws) and craft valid payloads. It "
            "also increases the risk of 'shadow APIs' being discovered and exploited."
        ),
        "mitigations": [
            "Disable all interactive API documentation and playgrounds in production environments",
            "Host API documentation on a separate, password-protected internal site rather than the production API server",
            "Use environment variables to selectively enable documentation only in development and staging environments",
            "If docs must be public, ensure they only include the specific endpoints intended for public use and exclude all internal ones",
            "Regularly scan production environments for common documentation paths like /swagger-ui, /docs, or /graphql"
        ],
        "cwe_ids": ["CWE-200"],
        "owasp_refs": ["API7:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker discovers '/api/v1/swagger-ui.html' on a company's main website. "
            "The documentation reveals a hidden endpoint '/api/v1/debug/execute-sql' "
            "that was meant for internal testing but is accessible from the internet. "
            "The attacker uses the UI's 'Try it out' feature to run a 'DROP TABLE' "
            "command, wiping out the production database."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/2023/en/0x17-security-misconfiguration",
            "https://www.ghostccamm.com/blog/swagger_api_recon/",
        ],
        "tags": ["api", "documentation", "swagger", "reconnaissance", "misconfiguration"],
    },
]
