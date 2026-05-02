API_EXTENDED3_VULNS = [
    {
        "slug": "grpc-unary-resource-exhaustion",
        "title": "gRPC Unary Call Resource Exhaustion",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api", "grpc"],
        "description": (
            "gRPC unary calls involve a single request and a single response. This vulnerability occurs when a "
            "server does not enforce limits on the size of the request message or the computational resources "
            "required to process it. An attacker can send a large message or a crafted payload that triggers "
            "expensive operations during deserialisation or business logic execution. Without proper resource "
            "limits, a flood of such requests can exhaust the server's CPU or memory."
        ),
        "impact": (
            "Server-wide Denial of Service, affecting all gRPC services hosted on the same infrastructure. In "
            "containerised environments, this can trigger Out-of-Memory (OOM) kills or CPU throttling, leading "
            "to service instability and cascading failures. For organisations relying on gRPC for internal "
            "communication, this results in immediate operational disruption."
        ),
        "mitigations": [
            "Implement MaxReceiveMessageSize on the gRPC server to limit the size of incoming requests",
            "Configure MaxConcurrentStreams to limit the number of active streams per connection",
            "Use interceptors to enforce per-user or per-IP rate limiting and quota management",
            "Apply request timeouts and deadlines to ensure expensive calls do not run indefinitely",
            "Monitor server-side resource usage per gRPC method and alert on anomalies",
        ],
        "cwe_ids": ["CWE-400", "CWE-770"],
        "owasp_refs": ["OWASP API4:2023 - Unrestricted Resource Consumption"],
        "cve_ids": [],
        "scenario": (
            "A gRPC service for image processing has no MaxReceiveMessageSize set. An attacker sends 50 "
            "concurrent requests, each containing a 100MB protobuf-encoded image. The server attempts to "
            "deserialise all messages simultaneously, exhausting RAM and triggering an OOM kill."
        ),
        "references": [
            "https://grpc.github.io/grpc/core/md_doc_statuscodes.html",
        ],
        "tags": ["grpc", "dos", "resource-exhaustion", "api"],
    },
    {
        "slug": "cswsh",
        "title": "Cross-Site WebSocket Hijacking (CSWSH)",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api", "web", "websocket"],
        "description": (
            "Cross-Site WebSocket Hijacking (CSWSH) targets the WebSocket handshake process. Because WebSockets "
            "are initiated via an HTTP request that often includes ambient credentials like session cookies, "
            "an attacker-controlled site can initiate a connection to a vulnerable server. If the server does "
            "not validate the Origin header during the handshake, it will establish a persistent, bidirectional "
            "channel with the attacker's site using the victim's session."
        ),
        "impact": (
            "Full bidirectional access to the victim's WebSocket session, allowing the attacker to steal real-time "
            "data, execute actions, and bypass same-origin policy protections. Since WebSockets are often used "
            "for sensitive data, this can lead to immediate account takeover or massive data exfiltration. "
            "Unlike traditional CSRF, CSWSH provides a persistent, interactive channel."
        ),
        "mitigations": [
            "Validate the Origin header during the WebSocket handshake against a strict allowlist",
            "Use unpredictable CSRF tokens as part of the initial WebSocket handshake request",
            "Implement session-specific authentication tokens passed in the WebSocket sub-protocol",
            "Enforce SameSite=Strict or SameSite=Lax on session cookies to prevent cross-site sending",
            "Log and monitor WebSocket handshake attempts from unrecognised or suspicious origins",
        ],
        "cwe_ids": ["CWE-352", "CWE-346"],
        "owasp_refs": ["OWASP API8:2023 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "A real-time stock trading API at ws://api.bank.com/trade uses cookies for auth but does not "
            "check the Origin header. An attacker hosts a page at evil.com that opens a WebSocket to "
            "the API. When a logged-in user visits, the attacker executes unauthorised sell orders."
        ),
        "references": [
            "https://portswigger.net/web-security/websockets#cross-site-websocket-hijacking",
        ],
        "tags": ["websocket", "csrf", "cswsh", "hijacking", "web"],
    },
    {
        "slug": "event-driven-api-message-injection",
        "title": "Event-Driven API Message Injection",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api", "kafka", "rabbitmq"],
        "description": (
            "Event-driven architectures use message brokers to transmit data between microservices. This "
            "vulnerability occurs when a service accepts payloads from untrusted sources and publishes them "
            "to an internal message bus without validation. Downstream services that consume these messages "
            "may assume they are trusted and process them insecurely, leading to traditional injection attacks "
            "or business logic bypasses within the internal network."
        ),
        "impact": (
            "Internal infrastructure compromise, data corruption, and unauthorised action execution across the "
            "microservice ecosystem. An attacker can inject messages that trigger administrative actions in "
            "internal services that have no external exposure. This exploits the 'trust by default' relationship "
            "common in event-driven systems."
        ),
        "mitigations": [
            "Implement a strict schema registry and validate all messages at producer and consumer level",
            "Apply the same level of input validation to internal message payloads as to external API requests",
            "Sign all messages at the producer level and verify signatures at the consumer level",
            "Use per-topic or per-exchange access controls (ACLs) to restrict service publishing permissions",
            "Sanitise all message data before use in downstream operations like database queries",
        ],
        "cwe_ids": ["CWE-20", "CWE-74"],
        "owasp_refs": ["OWASP API10:2023 - Unsafe Consumption of APIs"],
        "cve_ids": [],
        "scenario": (
            "A public API accepts log events and publishes them to Kafka. A downstream Audit Service "
            "consumes these and inserts them into a database using raw string concatenation. An attacker "
            "sends an event message containing a SQL injection payload, deleting the user table."
        ),
        "references": [
            "https://www.asyncapi.com/blog/security-in-event-driven-architectures",
        ],
        "tags": ["asyncapi", "kafka", "rabbitmq", "injection", "microservices"],
    },
    {
        "slug": "graphql-query-complexity-exhaustion",
        "title": "GraphQL Query Complexity Exhaustion",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api", "graphql"],
        "description": (
            "GraphQL's flexibility can be abused to create expensive queries that exhaust server resources. "
            "Query complexity exhaustion occurs when an attacker crafts a query with a high number of fields, "
            "deep nesting, or resource-intensive resolvers. Unlike query depth limiting, complexity analysis "
            "assigns a cost to each field. Without complexity limits, an attacker can send a query that triggers "
            "thousands of database operations, leading to Denial of Service."
        ),
        "impact": (
            "Server-side resource exhaustion, resulting in high latency or complete unavailability of the API. "
            "This can lead to increased infrastructure costs and potentially crash the API server or its "
            "underlying database. It is a more sophisticated form of DoS than depth-based attacks, targeting "
            "cumulative computational load."
        ),
        "mitigations": [
            "Implement query complexity analysis that assigns weights to fields and rejects expensive queries",
            "Use libraries like graphql-cost-analysis to enforce complexity limits automatically",
            "Limit the maximum number of items that can be requested in a single list field",
            "Monitor and log the complexity of queries in production to identify and tune thresholds",
            "Consider using persisted queries to restrict clients to pre-approved high-performance queries",
        ],
        "cwe_ids": ["CWE-770", "CWE-400"],
        "owasp_refs": ["OWASP API4:2023 - Unrestricted Resource Consumption"],
        "cve_ids": [],
        "scenario": (
            "A GraphQL schema has a user field with 50 sub-fields, each with its own resolver. An attacker "
            "requests all 50 fields for a list of 100 users. The server executes 5,000 independent "
            "database queries, causing connection pool exhaustion."
        ),
        "references": [
            "https://escape.tech/blog/9-graphql-security-best-practices/",
        ],
        "tags": ["graphql", "dos", "complexity", "resource-exhaustion", "api"],
    },
    {
        "slug": "json-rpc-method-injection",
        "title": "JSON-RPC Method Injection",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api", "web"],
        "description": (
            "JSON-RPC is a lightweight remote procedure call protocol. Method injection occurs when an "
            "application accepts a method name from user input and passes it directly to a dispatcher without "
            "validation. An attacker can manipulate the method parameter to call unauthorised or "
            "internal-only RPC methods, such as those used for system administration, debugging, or "
            "configuration management, potentially leading to RCE."
        ),
        "impact": (
            "Unauthorised access to sensitive system functions, data exfiltration, and potential full system "
            "compromise via RCE. Many internal JSON-RPC services have powerful administrative methods "
            "that should never be reachable via user-supplied parameters. A successful injection bypasses "
            "all intended functional boundaries."
        ),
        "mitigations": [
            "Use an explicit allowlist of permitted JSON-RPC method names for each client role",
            "Never use user-supplied input to dynamically construct or call method names in backend code",
            "Implement strict schema validation for the params object of every RPC method",
            "Secure JSON-RPC endpoints with strong authentication and authorisation checks",
            "Audit all available RPC methods and ensure administrative methods are not publicly accessible",
        ],
        "cwe_ids": ["CWE-74", "CWE-20"],
        "owasp_refs": ["OWASP API5:2023 - Broken Function Level Authorization"],
        "cve_ids": [],
        "scenario": (
            "A web dashboard uses JSON-RPC to communicate with a backend. An attacker intercepts a request "
            "for getProfile and changes it to executeSystemCommand with a cat /etc/passwd payload. The "
            "backend, lacking a method allowlist, executes the privileged method."
        ),
        "references": [
            "https://www.jsonrpc.org/specification",
        ],
        "tags": ["json-rpc", "injection", "rce", "remote-procedure-call", "api"],
    },
    {
        "slug": "api-versioning-sunset-bypass",
        "title": "API Versioning Sunset Header Bypass",
        "category_slug": "api",
        "parent_slug": "api-deprecated-version-active",
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Organisations use the Sunset HTTP header to signal when an API version will be decommissioned. "
            "This vulnerability occurs when an API gateway implements sunset logic based solely on headers or "
            "client-supplied version strings that can be manipulated. An attacker may find a deprecated "
            "version is still running for 'grandfathered' clients and access it by spoofing headers or "
            "finding path bypasses."
        ),
        "impact": (
            "Unauthorised access to vulnerable legacy API versions, bypassing current security controls like "
            "rate limiting or newer authentication requirements. This undermines decommissioning efforts "
            "and leaves a 'backdoor' open for attackers who find the hidden entry point to the legacy "
            "service."
        ),
        "mitigations": [
            "Enforce API version decommissioning at the routing layer, ensuring legacy code is unreachable",
            "Do not rely on client-supplied headers to determine whether to allow access to deprecated versions",
            "Implement hard cut-offs for API versions rather than soft warnings that can be bypassed",
            "Audit all gateway and proxy routing rules to ensure no hidden paths lead to legacy backends",
            "Monitor for traffic to deprecated endpoints and alert on connections after the sunset date",
        ],
        "cwe_ids": ["CWE-1059"],
        "owasp_refs": ["OWASP API9:2023 - Improper Inventory Management"],
        "cve_ids": [],
        "scenario": (
            "An API gateway returns 410 Gone for /v1/* after a sunset date. However, the rule only matches "
            "the URL path. An attacker discovers that the backend is also reachable via /legacy-v1/* and "
            "continues to use the insecure v1 API long after it was sunsetted."
        ),
        "references": [
            "https://www.rfc-editor.org/rfc/rfc8594",
        ],
        "tags": ["api-versioning", "sunset", "deprecated", "bypass", "inventory"],
    },
    {
        "slug": "api-cache-key-injection",
        "title": "Insecure API Cache Key Generation",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api", "web", "cdn"],
        "description": (
            "API caching relies on cache keys to uniquely identify stored responses. This vulnerability occurs "
            "when the cache key generation logic does not include all security-relevant parameters, such as "
            "authentication headers, or when it includes unvalidated user input. An attacker can perform cache "
            "poisoning by sending a request that causes the server to cache a malicious response for a key."
        ),
        "impact": (
            "Widespread distribution of malicious content, account takeover (if private responses are cached "
            "for all users), and Denial of Service. Cache poisoning affects many users through a single "
            "attacker interaction and can be difficult to clear. In APIs, this can lead to leaking sensitive "
            "data between users."
        ),
        "mitigations": [
            "Include all security-critical headers (Authorization, Vary: Cookie) in cache key generation",
            "Avoid including unvalidated or volatile query parameters in cache keys",
            "Use a strict, predictable schema for cache key construction; avoid user-influenced structures",
            "Configure caches to ignore junk query parameters used for cache busting or tracking",
            "Regularly audit cache hit patterns and alert on unexpected spikes for sensitive endpoints",
        ],
        "cwe_ids": ["CWE-524", "CWE-444"],
        "owasp_refs": ["OWASP API8:2023 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "An API caches responses based on the URL alone. An attacker sends a request with their own token, "
            "causing their settings to be cached for the URL. A legitimate victim then requests their settings; "
            "the cache returns the attacker's settings because the keys matched."
        ),
        "references": [
            "https://portswigger.net/web-security/web-cache-poisoning",
        ],
        "tags": ["caching", "cache-poisoning", "cdn", "api", "web"],
    },
    {
        "slug": "grpc-metadata-binary-injection",
        "title": "gRPC Binary Data Injection via Metadata",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api", "grpc"],
        "description": (
            "gRPC allows sending custom metadata in the call headers. Metadata keys ending with -bin are "
            "treated as binary data and are base64-encoded. This vulnerability occurs when a server-side "
            "interceptor or business logic takes these binary values and uses them insecurely, such as in "
            "deserialisation, file operations, or as arguments to other systems."
        ),
        "impact": (
            "System instability, data corruption, and potential code execution depending on how the binary "
            "metadata is used by the application. Since metadata is often processed by common interceptors "
            "for logging, a single vulnerability can affect all methods on the gRPC server. It is a stealthy "
            "injection vector."
        ),
        "mitigations": [
            "Implement strict validation and schema checking for all gRPC metadata, especially -bin values",
            "Limit the total size of all metadata allowed in a single gRPC call",
            "Avoid passing raw binary metadata values to dangerous functions without sanitisation",
            "Use a fail-safe approach: reject any metadata key or value that does not match an allowlist",
            "Monitor for unusually large or frequent binary metadata payloads indicative of injection",
        ],
        "cwe_ids": ["CWE-74", "CWE-20"],
        "owasp_refs": ["OWASP API3:2023 - Broken Object Property Level Authorization"],
        "cve_ids": [],
        "scenario": (
            "A gRPC interceptor reads trace-id-bin and uses it to name a log file: /tmp/ + trace-id. An "
            "attacker sends a base64-encoded string with path traversal (..%2f..%2fetc%2fpasswd). The "
            "server, confused by the binary data, creates or overwrites an internal file."
        ),
        "references": [
            "https://grpc.io/docs/guides/metadata/",
        ],
        "tags": ["grpc", "metadata", "injection", "binary-data", "api"],
    },
    {
        "slug": "graphql-circular-fragment-injection",
        "title": "GraphQL Circular Fragment Injection",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api", "graphql"],
        "description": (
            "GraphQL fragments are reusable query units. This vulnerability occurs when a server does not "
            "detect or block circular fragment definitions (e.g., A includes B, B includes A). An attacker "
            "can submit a query with a circular reference, causing the engine to enter an infinite loop or "
            "reach maximum recursion depth during validation or execution, leading to Denial of Service."
        ),
        "impact": (
            "Immediate Denial of Service for the GraphQL API. Depending on the engine, it can crash the process "
            "or cause it to hang indefinitely, requiring a manual restart. Even if the engine has a timeout, "
            "repeated circular queries can keep the server in a constant state of resource exhaustion."
        ),
        "mitigations": [
            "Implement a query validation rule that explicitly checks for and rejects circular fragments",
            "Set a maximum query depth limit to provide defense-in-depth against recursive queries",
            "Use a GraphQL engine that has built-in protection against circularity in fragment definitions",
            "Limit the total number of fragments allowed in a single query",
            "Monitor for validation errors and timeouts related to complex or malformed queries",
        ],
        "cwe_ids": ["CWE-674", "CWE-400"],
        "owasp_refs": ["OWASP API4:2023 - Unrestricted Resource Consumption"],
        "cve_ids": [],
        "scenario": (
            "An attacker sends a query with fragments: A on User { ...B } and B on User { ...A }. A "
            "vulnerable GraphQL parser attempts to expand the fragments indefinitely, consuming 100% CPU "
            "and eventually crashing the server with a stack overflow."
        ),
        "references": [
            "https://www.apollographql.com/blog/security/query-depth-limit/",
        ],
        "tags": ["graphql", "dos", "recursion", "circular-reference", "api"],
    },
    {
        "slug": "websocket-origin-bypass-injection",
        "title": "WebSocket Message Injection via Origin Bypass",
        "category_slug": "api",
        "parent_slug": "cswsh",
        "severity": "High",
        "platform_tags": ["api", "web", "websocket"],
        "description": (
            "Some WebSocket implementations attempt to enforce security by checking the Origin header but use "
            "weak validation logic (e.g., checking if the origin contains a string). An attacker can bypass "
            "these checks by hosting a malicious site on a domain that satisfies the validation (e.g., "
            "target.com.evil.com). Once bypassed, the attacker can establish a connection and inject "
            "malicious messages into the data stream."
        ),
        "impact": (
            "Unauthorised WebSocket communication leading to data injection, service manipulation, and "
            "potential social engineering against other users. An attacker can inject fake system alerts "
            "or chat messages that appear to come from a trusted source, exploiting the trusted nature "
            "of real-time channels."
        ),
        "mitigations": [
            "Use exact, case-sensitive string comparison for Origin header validation against an allowlist",
            "Avoid using 'contains' or 'starts with' logic for domain validation; use full domain matching",
            "Implement per-message authentication and integrity checks to ensure message provenance",
            "Use a dedicated authentication step as the first message of every WebSocket connection",
            "Log all WebSocket connections from origins that required fuzzy matching or failed validation",
        ],
        "cwe_ids": ["CWE-346", "CWE-20"],
        "owasp_refs": ["OWASP API8:2023 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "A server validates origins using: origin.contains('mybank.com'). An attacker registers "
            "mybank.com.evil.com. The server incorrectly accepts the origin, allowing the attacker to "
            "connect and inject a fake 'Payment Successful' message into the victim's dashboard."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/",
        ],
        "tags": ["websocket", "origin-bypass", "injection", "hijacking", "web"],
    },
]
