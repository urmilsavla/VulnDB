WEB_EXTENDED4_VULNS = [
    {
        "slug": "web-cache-deception-extended",
        "title": "Web Cache Deception",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Web Cache Deception occurs when an attacker tricks a web cache into storing a sensitive, private "
            "response from the server and making it available to other users. This is typically achieved by "
            "crafting a URL that ends with a static file extension (e.g., .css, .jpg, .js) but points to a "
            "dynamic, private page (e.g., /profile.php/test.css). If the cache is configured to cache all "
            "files with .css extensions and the server ignores the trailing part, the private /profile.php "
            "response is cached and becomes publicly accessible."
        ),
        "impact": (
            "Successful exploitation allows an attacker to access sensitive user information such as PII, "
            "session tokens, and account details of other users. This can lead to full account takeover and "
            "unauthorised data exfiltration without any direct interaction with the victim's session."
        ),
        "mitigations": [
            "Configure the web cache to only cache responses with static Content-Types, not based on the URL extension.",
            "Set Cache-Control: no-store or private headers on all sensitive, dynamic pages.",
            "Ensure the web server is configured to return a 404 for URLs that don't match expected patterns (e.g., /profile.php/anything).",
            "Use the X-Content-Type-Options: nosniff header to prevent browsers from misinterpreting the response type."
        ],
        "cwe_ids": ["CWE-524"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker shares a link /my-account/settings.css with a victim. The victim, who is logged in, "
            "clicks it. The server returns the victim's private settings page. The cache sees the .css "
            "extension and stores the response. The attacker then visits /my-account/settings.css and "
            "receives the cached private data of the victim."
        ),
        "references": ["https://omergil.blogspot.com/2017/02/web-cache-deception-attack.html"],
        "tags": ["cache", "deception", "information-disclosure", "web"]
    },
    {
        "slug": "graphql-injection",
        "title": "GraphQL Injection",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "GraphQL Injection occurs when user-supplied input is unsafely embedded into a GraphQL query, "
            "allowing an attacker to manipulate the query structure. While GraphQL is often perceived as "
            "more secure than REST, it is susceptible to similar injection patterns if input is concatenated "
            "into strings before being passed to the execution engine. This can allow attackers to bypass "
            "authorisation, access unauthorized fields, or perform denial-of-service via complex queries."
        ),
        "impact": (
            "Attackers can extract sensitive data that should be restricted, perform unauthorised "
            "mutations (creating/modifying data), and cause server-side resource exhaustion through "
            "deeply nested or circular queries (query complexity attacks)."
        ),
        "mitigations": [
            "Use GraphQL variables (parameterized queries) instead of string concatenation for all user input.",
            "Implement a strict allowlist of allowed queries (persisted queries).",
            "Enforce query depth and complexity limits to prevent DoS attacks.",
            "Disable introspection in production environments to prevent schema discovery by attackers."
        ],
        "cwe_ids": ["CWE-91"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "An application constructs a GraphQL query: `query { user(id: \"${userInput}\") { email } }`. "
            "An attacker provides `\") { email } ... on User { password } #` as input, which "
            "results in the password field being returned in the response."
        ),
        "references": ["https://portswigger.net/web-security/graphql-injection"],
        "tags": ["graphql", "injection", "api", "web"]
    },
    {
        "slug": "ssrf-image-processing",
        "title": "SSRF via Image Processing",
        "category_slug": "web",
        "parent_slug": "ssrf",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Server-Side Request Forgery (SSRF) via Image Processing occurs when an application allows users "
            "to provide a URL to an image that the server then fetches and processes (e.g., resizing, "
            "metadata extraction). If the server-side library (like ImageMagick or libvips) is misconfigured "
            "or contains vulnerabilities, an attacker can use this functionality to probe internal networks "
            "or access cloud metadata services."
        ),
        "impact": (
            "Attackers can perform internal port scanning, access internal administrative interfaces, "
            "and exfiltrate cloud instance credentials (e.g., AWS IMDS). In some cases, vulnerabilities "
            "in the image processing library (like ImageTragick) can lead to remote code execution."
        ),
        "mitigations": [
            "Validate and allowlist the domains from which images can be fetched.",
            "Use a dedicated, isolated service for image processing with no access to the internal network.",
            "Disable support for dangerous URI schemes (like gopher://, file://, ftp://) in the image processing library.",
            "Implement strict egress firewall rules to prevent the application from making arbitrary outbound requests."
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["A10:2021"],
        "cve_ids": ["CVE-2016-3714"],
        "scenario": (
            "An avatar upload feature allows users to 'Import from URL'. An attacker provides "
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/admin-role as the URL. "
            "The server fetches the URL and returns the AWS credentials in an error message or "
            "within the processed 'image' data."
        ),
        "references": ["https://imagetragick.com/"],
        "tags": ["ssrf", "image-processing", "cloud", "web"]
    },
    {
        "slug": "client-side-prototype-pollution-bypass",
        "title": "Client-Side Prototype Pollution (Bypass)",
        "category_slug": "web",
        "parent_slug": "prototype-pollution",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Client-side prototype pollution occurs when an attacker can inject properties into "
            "Object.prototype via client-side JavaScript (e.g., through URL parameters). This variant "
            "specifically focuses on bypassing common sanitization patterns or exploiting specific "
            "gadgets in front-end frameworks (like Angular or Vue) to achieve Cross-Site Scripting (XSS). "
            "By polluting the prototype, the attacker can influence the behavior of subsequent scripts "
            "that use the polluted properties."
        ),
        "impact": (
            "Successful exploitation leads to XSS, allowing the attacker to steal session cookies, "
            "perform actions on behalf of the user, and redirect users to malicious sites. It is "
            "particularly dangerous because it can bypass standard WAFs that don't inspect URL fragments."
        ),
        "mitigations": [
            "Avoid using recursive merge or clone functions on user-controlled objects in the browser.",
            "Use Object.create(null) for objects that store user-provided keys.",
            "Validate all input from location.search and location.hash before processing.",
            "Implement a strict Content Security Policy (CSP) to mitigate the impact of XSS."
        ],
        "cwe_ids": ["CWE-1321"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A website uses a vulnerable version of a library to parse query parameters: "
            "`?__proto__[onerror]=alert(1)`. If the website later creates an image element "
            "without setting an onerror handler, the polluted prototype property will be used: "
            "`<img src=x>` will trigger the alert."
        ),
        "references": ["https://portswigger.net/web-security/prototype-pollution/client-side"],
        "tags": ["prototype-pollution", "xss", "javascript", "web"]
    },
    {
        "slug": "web-crypto-api-misuse",
        "title": "Web Cryptographic API Misuse",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "The Web Crypto API provides low-level cryptographic primitives in the browser. Misuse occurs "
            "when developers implement cryptography incorrectly, such as using weak algorithms (e.g., SHA-1), "
            "insufficiently long keys, predictable initialization vectors (IVs), or failing to verify "
            "signatures. This can lead to the compromise of data integrity and confidentiality even "
            "when encryption is technically 'present'."
        ),
        "impact": (
            "Compromise of sensitive data stored in local storage or indexedDB, ability for attackers to "
            "forge signatures, and degradation of secure communication channels. This can result in "
            "unauthorised access to user data and bypass of security controls."
        ),
        "mitigations": [
            "Use well-vetted, high-level cryptographic libraries instead of direct Web Crypto API calls where possible.",
            "Ensure use of strong, modern algorithms like AES-GCM and SHA-256.",
            "Always use a unique, cryptographically strong random IV for every encryption operation.",
            "Store cryptographic keys securely (e.g., using the 'extractable: false' flag) to prevent theft via XSS."
        ],
        "cwe_ids": ["CWE-327"],
        "owasp_refs": ["A02:2021"],
        "cve_ids": [],
        "scenario": (
            "An application uses AES-CBC with a hardcoded IV to encrypt sensitive data before storing it "
            "in LocalStorage. An attacker, knowing the IV and seeing multiple encrypted blocks, "
            "can perform a padding oracle attack or use frequency analysis to decrypt the data."
        ),
        "references": ["https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API"],
        "tags": ["cryptography", "web-crypto", "security-misconfiguration", "web"]
    },
    {
        "slug": "idor-multi-tenant",
        "title": "IDOR in Multi-tenant Applications",
        "category_slug": "web",
        "parent_slug": "idor",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "Insecure Direct Object Reference (IDOR) in multi-tenant (SaaS) applications occurs when "
            "an attacker from one organization (tenant) can access the data of another organization "
            "by manipulating object identifiers. This usually happens when the application only checks "
            "if a user is authenticated but fails to verify that the requested object belongs to the "
            "user's specific tenant."
        ),
        "impact": (
            "Massive data breach involving multiple organizations' sensitive information. This can "
            "lead to legal repercussions, loss of customer trust, and significant financial damage "
            "for the SaaS provider."
        ),
        "mitigations": [
            "Include a tenant_id check in every database query (e.g., WHERE id = :id AND tenant_id = :tenant_id).",
            "Use a centralized authorization service that enforces multi-tenant isolation rules.",
            "Implement automated tests that specifically attempt cross-tenant data access.",
            "Use non-predictable UUIDs instead of sequential IDs to make enumeration harder."
        ],
        "cwe_ids": ["CWE-639"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "A user from 'Company A' logs in and sees their data at /api/data/101. They change the ID "
            "to /api/data/202 and, because the server doesn't verify the tenant, they see the "
            "private financial records of 'Company B'."
        ),
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Cheat_Sheet.html"],
        "tags": ["idor", "multi-tenant", "saas", "web"]
    },
    {
        "slug": "http-method-override-bypass",
        "title": "Broken Access Control via HTTP Method Override",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "tags": ["access-control", "bypass", "http-method"],
        "description": (
            "Many web frameworks and APIs support 'HTTP Method Override' headers (e.g., X-HTTP-Method-Override, "
            "_method parameter) to allow clients to perform PUT or DELETE requests using a POST. If the "
            "access control layer only inspects the 'real' HTTP method but the backend processes the "
            "overridden method, an attacker can bypass security restrictions intended for sensitive operations."
        ),
        "impact": (
            "Attackers can perform unauthorized actions such as deleting records or modifying "
            "configurations that are protected by method-based firewall rules or access control lists (ACLs)."
        ),
        "mitigations": [
            "Disable support for HTTP method override headers if they are not strictly necessary.",
            "Ensure that authorization checks are performed on the 'resolved' method, not just the original one.",
            "Uniformly apply security middleware to all requests regardless of the method used."
        ],
        "cwe_ids": ["CWE-285"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "A WAF is configured to block all DELETE requests to /api/users/*. An attacker sends a "
            "POST request to /api/users/123 with the header `X-HTTP-Method-Override: DELETE`. "
            "The WAF allows the POST, but the backend deletes the user."
        ),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"],
        "tags": ["access-control", "http-headers", "web"]
    },
    {
        "slug": "csp-bypass-jsonp",
        "title": "CSP Bypass via JSONP",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Content Security Policy (CSP) is used to prevent XSS by restricting the sources from which "
            "scripts can be loaded. However, if the CSP allowlist includes a domain that hosts a JSONP "
            "endpoint (e.g., google.com, facebook.com), an attacker can use that endpoint to bypass the "
            "CSP and execute arbitrary JavaScript. The attacker crafts a script tag that calls the "
            "JSONP endpoint with a callback parameter containing the malicious payload."
        ),
        "impact": (
            "Successful bypass of CSP leading to XSS. This allows attackers to execute malicious "
            "scripts in the context of the vulnerable site even when a 'strict' CSP is in place."
        ),
        "mitigations": [
            "Avoid allowlisting large third-party domains in your CSP; instead, use nonces or hashes for scripts.",
            "If using an allowlist, ensure that the allowed domains do not host any JSONP endpoints.",
            "Use the `script-src 'nonce-...'` or `script-src 'strict-dynamic'` approach for modern CSPs.",
            "Deprecate the use of JSONP in favor of CORS."
        ],
        "cwe_ids": ["CWE-79", "CWE-16"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A website has a CSP: `script-src 'self' https://trusted-cdn.com`. The CDN hosts a "
            "vulnerable JSONP endpoint at `/jsonp?callback=`. An attacker injects: "
            "`<script src=\"https://trusted-cdn.com/jsonp?callback=alert(document.domain)//\"></script>`. "
            "The browser loads the script, and because it's from an allowed domain, it executes the alert."
        ),
        "references": ["https://github.com/google/csp-evaluator"],
        "tags": ["csp", "xss", "jsonp", "web"]
    },
    {
        "slug": "xss-exif-metadata",
        "title": "XSS via File Metadata (EXIF)",
        "category_slug": "web",
        "parent_slug": "xss",
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "XSS via File Metadata occurs when an application extracts metadata from an uploaded file "
            "(like EXIF data from an image) and displays it on a page without proper encoding. Attackers "
            "can embed malicious JavaScript into metadata fields like 'Artist', 'Software', or 'Comment' "
            "using tools like exiftool. When another user (or an admin) views the file's details, the "
            "script executes."
        ),
        "impact": (
            "Stored XSS, leading to session hijacking, account takeover, or administrative compromise "
            "when a site administrator reviews uploaded content in a dashboard."
        ),
        "mitigations": [
            "Encode all metadata values before displaying them in HTML context.",
            "Strip all EXIF/metadata from uploaded files during the processing/optimization phase.",
            "Apply a strict CSP to prevent execution of inline scripts.",
            "Use a library that securely handles image processing and metadata extraction."
        ],
        "cwe_ids": ["CWE-79"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker uploads an image where they've set the 'Artist' EXIF field to "
            "`<script>alert('XSS')</script>`. A gallery site displays this 'Artist' information "
            "on the image's detail page. Any user viewing the page triggers the script."
        ),
        "references": ["https://owasp.org/www-community/attacks/xss/"],
        "tags": ["xss", "exif", "file-upload", "web"]
    },
    {
        "slug": "http-response-splitting",
        "title": "HTTP Response Splitting",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "HTTP Response Splitting occurs when an application incorporates user-supplied data into "
            "HTTP response headers without proper validation. An attacker can inject CR (Carriage Return) "
            "and LF (Line Feed) characters to terminate the current response and start a new one that "
            "they completely control. This can be used to perform cross-site scripting, web cache "
            "poisoning, and session hijacking."
        ),
        "impact": (
            "Attackers can inject malicious content into the browser, poison caches to serve "
            "malicious responses to other users, and bypass security filters that only inspect "
            "the first response."
        ),
        "mitigations": [
            "Sanitize all user input by removing or encoding CR (\\r) and LF (\\n) characters before "
            "including them in HTTP headers.",
            "Use modern web frameworks that automatically protect against header injection.",
            "Restrict the allowed characters for header values using an allowlist."
        ],
        "cwe_ids": ["CWE-113"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A redirect endpoint uses a 'next' parameter: `header(\"Location: \" . $_GET['next']);`. "
            "An attacker submits `next=foo\\r\\nSet-Cookie: session=evil`. The browser receives two "
            "responses (or an extra header), allowing the attacker to fixate a session cookie."
        ),
        "references": ["https://owasp.org/www-community/attacks/HTTP_Response_Splitting"],
        "tags": ["http", "injection", "response-splitting", "web"]
    },
    {
        "slug": "insecure-websocket",
        "title": "Insecure WebSocket Communication",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "WebSockets provide a full-duplex communication channel over a single TCP connection. "
            "Insecure communication occurs when WebSockets are used without encryption (ws:// instead "
            "of wss://), when origin validation is missing (allowing Cross-Site WebSocket Hijacking - CSWH), "
            "or when the application fails to perform authorization on messages sent over the socket."
        ),
        "impact": (
            "Data interception via Man-in-the-Middle (MitM) attacks, unauthorized execution of "
            "commands on behalf of a user (CSWH), and bypassing of standard web security controls "
            "like CSRF protection (which doesn't apply to WebSockets)."
        ),
        "mitigations": [
            "Always use WSS (WebSocket Secure) for encrypted communication.",
            "Verify the 'Origin' header on the server side during the WebSocket handshake to prevent CSWH.",
            "Implement robust authentication and authorization for every message sent over the WebSocket.",
            "Use CSRF tokens or similar mechanisms to protect the initial WebSocket handshake."
        ],
        "cwe_ids": ["CWE-1385", "CWE-924"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "A trading platform uses WebSockets for real-time updates. It doesn't check the Origin "
            "header. An attacker hosts a page at evil.com that opens a WebSocket to the platform. "
            "Because the browser sends the platform's session cookies, the attacker can send "
            "authenticated 'buy' commands through the socket."
        ),
        "references": ["https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking"],
        "tags": ["websocket", "hijacking", "cswh", "web"]
    },
    {
        "slug": "oauth2-state-bypass",
        "title": "OAuth 2.0 State Parameter Bypass",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "In OAuth 2.0, the `state` parameter is used to protect against Cross-Site Request Forgery (CSRF). "
            "A bypass occurs when an application fails to implement, validate, or use a sufficiently random "
            "state parameter during the authorization flow. This allows an attacker to link their own "
            "social account to a victim's account on the vulnerable application."
        ),
        "impact": (
            "Account takeover or account linking attacks. An attacker can associate their identity "
            "with a victim's session, potentially gaining access to the victim's data when they "
            "next log in via the social provider."
        ),
        "mitigations": [
            "Always use a non-guessable, cryptographically strong random value for the `state` parameter.",
            "Verify the `state` parameter in the callback against the value stored in the user's session.",
            "Ensure the `state` parameter is bound to the user's session to prevent cross-user attacks."
        ],
        "cwe_ids": ["CWE-352"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "An application doesn't use a `state` parameter in its 'Login with Google' flow. An attacker "
            "starts the flow on their own account and intercepts the callback URL. They trick a victim "
            "into clicking this callback URL. The victim's local session is now linked to the "
            "attacker's Google account."
        ),
        "references": ["https://portswigger.net/web-security/oauth"],
        "tags": ["oauth2", "csrf", "authentication", "web"]
    },
    {
        "slug": "ssrf-pdf-generation",
        "title": "SSRF via PDF Generation",
        "category_slug": "web",
        "parent_slug": "ssrf",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "PDF generation libraries (like wkhtmltopdf, dompdf) often render HTML and CSS to create "
            "PDFs. If an application allows users to provide HTML or if it improperly sanitizes data "
            "embedded in the PDF template, an attacker can use HTML tags (like <img>, <link>, <iframe>) "
            "to trigger Server-Side Request Forgery (SSRF) or read local files."
        ),
        "impact": (
            "Ability to read local files from the server (e.g., /etc/passwd), probe internal network "
            "services, and access cloud metadata endpoints. This can lead to sensitive information "
            "leakage and further exploitation of the infrastructure."
        ),
        "mitigations": [
            "Disable all external resource loading in the PDF generation library settings.",
            "Sanitize all user-supplied data using a robust HTML sanitizer before passing it to the PDF engine.",
            "Run the PDF generation process in a highly restricted container with no network access.",
            "Avoid using libraries that are known to be insecure or unmaintained."
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["A10:2021"],
        "cve_ids": ["CVE-2022-29361"],
        "scenario": (
            "An invoice generation feature allows users to set a custom 'Note'. An attacker sets "
            "the note to `<iframe src=\"file:///etc/passwd\"></iframe>`. The resulting PDF "
            "contains the contents of the server's password file."
        ),
        "references": ["https://www.noob.ninja/2017/11/local-file-read-via-xss-in-dynamic-pdf.html"],
        "tags": ["ssrf", "pdf", "file-read", "web"]
    },
    {
        "slug": "xxe-svg-upload-extended",
        "title": "XXE via SVG Upload",
        "category_slug": "web",
        "parent_slug": "xxe",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "SVG (Scalable Vector Graphics) is an XML-based image format. If an application allows "
            "users to upload SVG files and processes them using a vulnerable XML parser (e.g., to "
            "convert them to PNG or to display them), it may be susceptible to XML External Entity "
            "(XXE) injection. Attackers can embed malicious entity declarations within the SVG "
            "to read local files or trigger SSRF."
        ),
        "impact": (
            "Exfiltration of sensitive server-side files, internal network scanning, and potential "
            "denial of service (Billion Laughs attack)."
        ),
        "mitigations": [
            "Disable DTD and external entity resolution in the XML parser used for SVG processing.",
            "Sanitize SVG files by removing all <!DOCTYPE> and <!ENTITY> tags before processing.",
            "Use a secure image processing library that is specifically configured to handle SVGs safely.",
            "Convert SVGs to static formats (like PNG) on upload using a sandboxed process."
        ],
        "cwe_ids": ["CWE-611"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker uploads an SVG file containing: `<!DOCTYPE foo [ <!ENTITY xxe SYSTEM \"file:///etc/hostname\"> ]> "
            "<svg>&xxe;</svg>`. If the server processes this to generate a thumbnail, the "
            "thumbnail might display the server's hostname."
        ),
        "references": ["https://portswigger.net/web-security/xxe"],
        "tags": ["xxe", "svg", "image-processing", "web"]
    },
    {
        "slug": "lfi-php-wrapper",
        "title": "LFI via PHP Wrapper (php://filter)",
        "category_slug": "web",
        "parent_slug": "path-traversal",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "In PHP applications, the `php://filter` wrapper can be used to process files before "
            "they are included. If an application is vulnerable to Local File Inclusion (LFI), "
            "an attacker can use this wrapper to encode the target file's content (e.g., in Base64) "
            "before it's executed or displayed. This allows the attacker to read the source code "
            "of PHP files that would otherwise be executed by the server."
        ),
        "impact": (
            "Full source code disclosure of the application, including database credentials, "
            "API keys, and business logic. This provides a massive advantage for further "
            "exploits and understanding of the system's attack surface."
        ),
        "mitigations": [
            "Avoid using user input in file inclusion functions (include, require).",
            "Implement a strict allowlist for files that can be included.",
            "Disable dangerous PHP wrappers if not needed in the php.ini configuration.",
            "Use `open_basedir` to restrict the files that PHP can access."
        ],
        "cwe_ids": ["CWE-98", "CWE-22"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "An application has a vulnerability: `include($_GET['page']);`. An attacker requests "
            "`?page=php://filter/convert.base64-encode/resource=config.php`. The server returns "
            "the Base64 encoded source code of config.php, which the attacker decodes to find "
            "database passwords."
        ),
        "references": ["https://www.idontplaydarts.com/2011/02/using-php-filter-for-local-file-inclusion/"],
        "tags": ["lfi", "php", "source-code-disclosure", "web"]
    },
    {
        "slug": "ssti-liquid",
        "title": "SSTI in Liquid (Ruby/Shopify)",
        "category_slug": "web",
        "parent_slug": "ssti",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Liquid is a popular template engine used by Shopify and many Ruby-based applications. "
            "Server-Side Template Injection (SSTI) in Liquid occurs when user input is concatenated "
            "into a template. While Liquid is designed to be 'safe', misconfigurations or "
            "vulnerabilities in custom filters and tags can allow attackers to access sensitive "
            "objects or perform actions within the application context."
        ),
        "impact": (
            "Leakage of internal application data, access to environment variables, and in "
            "some cases, the ability to perform unauthorized actions through available objects. "
            "It is generally less likely to lead to RCE than Jinja2 but still highly critical."
        ),
        "mitigations": [
            "Never build Liquid templates using string concatenation of user input.",
            "Use the `Liquid::Template.parse` method with static strings and pass user data as variables.",
            "Restrict the classes and methods accessible to the Liquid context.",
            "Audit custom tags and filters for potential security flaws."
        ],
        "cwe_ids": ["CWE-94"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker provides `{{ site.users | map: 'email' }}` as a 'custom banner text' "
            "input. If the application renders this as part of a Liquid template, the attacker "
            "leaks the emails of all users in the system."
        ),
        "references": ["https://portswigger.net/research/server-side-template-injection"],
        "tags": ["ssti", "liquid", "ruby", "web"]
    },
    {
        "slug": "deserialization-ruby-marshal",
        "title": "Insecure Deserialization in Ruby (Marshal)",
        "category_slug": "web",
        "parent_slug": "insecure-deserialization",
        "severity": "Critical",
        "platform_tags": ["web"],
        "description": (
            "Ruby's `Marshal` module is used for serializing and deserializing objects. Like Java and "
            "Python's pickle, it is inherently insecure when used on untrusted data. An attacker "
            "can craft a malicious payload using 'gadget chains' (sequences of Ruby classes) "
            "that, when passed to `Marshal.load`, will execute arbitrary code or perform "
            "unauthorized file operations."
        ),
        "impact": (
            "Remote Code Execution (RCE) on the Ruby server, leading to full system compromise."
        ),
        "mitigations": [
            "Never use `Marshal.load` on data from untrusted sources (cookies, API parameters, etc.).",
            "Use JSON or YAML (with safe loading) for data exchange instead.",
            "If Marshal must be used, sign the data with a secret key (HMAC) and verify it before loading.",
            "Ensure the Ruby version and all gems are kept up to date."
        ],
        "cwe_ids": ["CWE-502"],
        "owasp_refs": ["A08:2021"],
        "cve_ids": ["CVE-2013-0156"],
        "scenario": (
            "A Rails application stores session data using Marshal in a cookie. An attacker uses "
            "a tool like `universal_ruby_payload` to generate a Marshal payload that executes "
            "`id`. They replace their session cookie with the payload and gain RCE."
        ),
        "references": ["https://www.elttam.com/blog/ruby-deserialization/"],
        "tags": ["deserialization", "ruby", "rce", "web"]
    },
    {
        "slug": "redos-server-side",
        "title": "Regular Expression Denial of Service (ReDoS)",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "ReDoS occurs when an application uses an inefficient regular expression that takes "
            "exponential time to process certain 'evil' inputs. If this happens on the server side "
            "during input validation or data processing, an attacker can send a crafted string "
            "that causes the CPU to spike to 100%, effectively taking down the application or "
            "the entire server."
        ),
        "impact": (
            "Denial of Service (DoS), making the application unavailable to legitimate users. "
            "In multi-process environments, a single ReDoS request can hang an entire worker, "
            "and a few requests can exhaust the entire pool."
        ),
        "mitigations": [
            "Avoid 'evil' regex patterns like nested quantifiers (e.g., `(a+)+$`) or overlapping groups.",
            "Use regex engines that provide protection against catastrophic backtracking (e.g., RE2).",
            "Set strict timeouts for all regular expression operations.",
            "Use simple string operations (like `startsWith`, `contains`) instead of regex where possible."
        ],
        "cwe_ids": ["CWE-1333"],
        "owasp_refs": ["A04:2021"],
        "cve_ids": ["CVE-2021-23358"],
        "scenario": (
            "A server uses `^([a-zA-Z0-9])(([-.]?[a-zA-Z0-9]+)*)@([a-zA-Z0-9])+...` for email "
            "validation. An attacker sends an email with 50,000 characters designed to trigger "
            "backtracking. The server's CPU hits 100% for several minutes processing the single request."
        ),
        "references": ["https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS"],
        "tags": ["redos", "dos", "performance", "web"]
    },
    {
        "slug": "credential-stuffing-extended",
        "title": "Broken Authentication via Credential Stuffing",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "Credential stuffing is a type of automated attack where large lists of compromised user "
            "credentials (usernames/passwords from previous data breaches) are used to gain "
            "unauthorized access to user accounts. This exploit relies on the fact that many "
            "users reuse the same password across multiple services. If an application lacks "
            "proper rate limiting and bot detection, it is highly vulnerable to this attack."
        ),
        "impact": (
            "Mass account takeover, leading to data theft, fraudulent transactions, and "
            "unauthorized access to private user information. This can cause significant brand "
            "damage and regulatory fines."
        ),
        "mitigations": [
            "Implement multi-factor authentication (MFA) to prevent access with just a password.",
            "Use robust rate limiting and CAPTCHAs on login and password reset endpoints.",
            "Monitor for unusual login patterns (e.g., many failed attempts from a single IP or "
            "attempts on many different accounts).",
            "Check user passwords against lists of known breached credentials during registration and "
            "password changes."
        ],
        "cwe_ids": ["CWE-307"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker obtains a database of 1 million credentials from a recent breach. They "
            "use a botnet to try these credentials against a popular e-commerce site. Because the "
            "site doesn't have rate limiting, the attacker successfully takes over 5,000 accounts "
            "within an hour."
        ),
        "references": ["https://owasp.org/www-community/attacks/Credential_Stuffing"],
        "tags": ["authentication", "credential-stuffing", "bot-attack", "web"]
    },
    {
        "slug": "idor-password-reset-token",
        "title": "IDOR in Password Reset Token Generation",
        "category_slug": "web",
        "parent_slug": "idor",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "description": (
            "This specific IDOR variant occurs when an attacker can influence the generation of "
            "a password reset token for another user. This might happen if the application "
            "accepts a user ID in the request to generate the token and returns the token in "
            "the response, or if the tokens are predictable (e.g., based on a timestamp or "
            "a simple incrementing value)."
        ),
        "impact": (
            "Immediate and full account takeover of any user in the system without any "
            "interaction from the victim. This is a critical security failure."
        ),
        "mitigations": [
            "Use cryptographically secure random values (CSPRNG) for password reset tokens.",
            "Never return reset tokens in the HTTP response; send them only via an out-of-band "
            "channel like email or SMS.",
            "Ensure the token generation process is bound to the requesting user's identity "
            "verified via an authoritative source (like the email address in the database).",
            "Set a short expiration time for reset tokens and invalidate them after a single use."
        ],
        "cwe_ids": ["CWE-640", "CWE-639"],
        "owasp_refs": ["A01:2021", "A07:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker calls `/api/reset-password?user_id=123`. The API returns "
            "`{\"status\": \"success\", \"token\": \"abc-789-xyz\"}`. The attacker then uses "
            "this token to set a new password for user 123."
        ),
        "references": ["https://owasp.org/www-community/attacks/Forgot_Password_Cheat_Sheet"],
        "tags": ["idor", "password-reset", "account-takeover", "web"]
    }
]

API_EXTENDED4_VULNS = [
    {
        "slug": "graphql-introspection-enabled",
        "title": "GraphQL Introspection Enabled",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "GraphQL's introspection feature allows clients to query the schema itself to discover "
            "available types, queries, mutations, and fields. While useful for development, leaving "
            "it enabled in production provides attackers with a complete map of the API's "
            "attack surface, including hidden or administrative fields that might not be "
            "adequately protected."
        ),
        "impact": (
            "Information disclosure about the API's structure, enabling attackers to "
            "efficiently find and exploit vulnerabilities like BOLA, BFLA, and injection "
            "points. It facilitates 'automated' vulnerability discovery."
        ),
        "mitigations": [
            "Disable introspection in production environments.",
            "Restrict access to introspection queries to authenticated, internal users only.",
            "Monitor for queries that target the `__schema` or `__type` meta-fields."
        ],
        "cwe_ids": ["CWE-200"],
        "owasp_refs": ["API10:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker sends a `__schema` query to a public GraphQL endpoint. They receive a "
            "detailed JSON description of all objects, including a sensitive `deleteUser` "
            "mutation and an `internalNotes` field on the `User` object that they then target."
        ),
        "references": ["https://graphql.org/learn/introspection/"],
        "tags": ["graphql", "introspection", "reconnaissance", "api"]
    },
    {
        "slug": "api-mass-assignment-put-patch",
        "title": "Mass Assignment in API Update (PUT/PATCH)",
        "category_slug": "api",
        "parent_slug": "mass-assignment",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Mass assignment in APIs occurs when an endpoint (typically PUT or PATCH) accepts a "
            "JSON object and applies all its properties to a backend model without filtering. "
            "Attackers can 'guess' or discover (via introspection) internal fields like "
            "`is_admin`, `balance`, or `verified_status` and include them in their update "
            "requests to escalate privileges or manipulate data."
        ),
        "impact": (
            "Privilege escalation, unauthorized data modification, and bypass of business logic. "
            "This can result in full account takeover or financial fraud."
        ),
        "mitigations": [
            "Use an explicit allowlist of properties that are allowed to be updated via the API.",
            "Use Data Transfer Objects (DTOs) or separate 'input' models to decouple API inputs from "
            "internal database models.",
            "Validate that the user has the necessary permissions to modify each property they provide."
        ],
        "cwe_ids": ["CWE-915"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker sends a PATCH request to `/api/v1/profile` with the body "
            "`{\"bio\": \"Hacker\", \"role\": \"admin\"}`. If the API is vulnerable, it updates "
            "their role in the database, granting them administrative access."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x13-broken-object-property-level-authorization"],
        "tags": ["mass-assignment", "api-security", "privilege-escalation", "api"]
    },
    {
        "slug": "api-bola-delete",
        "title": "Broken Object Level Authorization (BOLA) in API Delete",
        "category_slug": "api",
        "parent_slug": "idor",
        "severity": "Critical",
        "platform_tags": ["api"],
        "description": (
            "BOLA (also known as IDOR) in a DELETE endpoint occurs when the API fails to verify "
            "that the authenticated user has permission to delete the specific resource identified "
            "in the URL. Attackers can iterate through IDs and delete data belonging to other "
            "users or organizations."
        ),
        "impact": (
            "Permanent data loss and denial of service for affected users. If used on critical "
            "resources like user accounts or financial records, it can cause catastrophic "
            "operational damage."
        ),
        "mitigations": [
            "Perform an authorization check for every DELETE request to ensure the user owns the "
            "resource or has administrative permission.",
            "Use random, non-guessable UUIDs for resource identifiers.",
            "Implement a 'soft delete' mechanism to allow for data recovery in case of exploitation."
        ],
        "cwe_ids": ["CWE-639", "CWE-285"],
        "owasp_refs": ["API1:2023"],
        "cve_ids": [],
        "scenario": (
            "A user deletes their own post via `DELETE /api/posts/101`. They then try "
            "`DELETE /api/posts/102`, `103`, etc. The server processes these requests and "
            "deletes other users' posts because it only checks if the user is logged in."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x11-broken-object-level-authorization"],
        "tags": ["bola", "idor", "data-loss", "api"]
    },
    {
        "slug": "api-improper-assets-management-docs",
        "title": "Improper Assets Management (Unprotected API Documentation)",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["api"],
        "description": (
            "Exposing API documentation (e.g., Swagger/OpenAPI UI, Postman collections) to the public "
            "without authentication is a form of improper assets management. While not a direct "
            "exploit, it provides attackers with a detailed roadmap of all endpoints, parameters, "
            "and data structures, significantly accelerating their reconnaissance efforts."
        ),
        "impact": (
            "Information disclosure that facilitates more complex attacks like BOLA, BFLA, and "
            "injection. It makes it easy for attackers to discover 'hidden' or 'internal-only' "
            "API versions and endpoints."
        ),
        "mitigations": [
            "Protect all API documentation pages with authentication.",
            "Disable documentation endpoints in production environments unless strictly necessary.",
            "Limit the detail provided in public documentation; keep internal implementation "
            "details private."
        ],
        "cwe_ids": ["CWE-200"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker discovers `/swagger-ui.html` on a production server. They see a list "
            "of all V1 and V2 endpoints, including some marked 'Internal Use Only' that are "
            "poorly protected, which they then exploit."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x19-improper-inventory-management"],
        "tags": ["documentation", "reconnaissance", "inventory-management", "api"]
    },
    {
        "slug": "api-excessive-data-exposure-search",
        "title": "Excessive Data Exposure in API Search",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Excessive Data Exposure occurs when an API returns more information than is necessary "
            "for the client, relying on the client to filter the data. In a search endpoint, this "
            "often means returning full user or object records instead of just the fields "
            "required for the search results display."
        ),
        "impact": (
            "Leakage of sensitive information such as hashed passwords, internal IDs, home "
            "addresses, or PII. Attackers can collect this data in bulk by performing broad "
            "searches."
        ),
        "mitigations": [
            "Review every API response to ensure it only contains the minimum set of required fields.",
            "Use DTOs to explicitly define the structure of data returned by the API.",
            "Implement field-level authorization to ensure users can only see the fields they "
            "are permitted to access."
        ],
        "cwe_ids": ["CWE-213"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "A mobile app calls `/api/users/search?name=John`. The API returns an array of "
            "objects. While the app only shows the names, the JSON response includes "
            "`email`, `phone_number`, and `last_login_ip` for every user matching the search."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x13-broken-object-property-level-authorization"],
        "tags": ["data-exposure", "pii", "api-security", "api"]
    },
    {
        "slug": "api-lack-of-rate-limiting-auth",
        "title": "Lack of Resources and Rate Limiting on API Auth",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Failing to implement rate limiting on authentication-related endpoints (login, token "
            "refresh, MFA verify) makes an API vulnerable to brute-force and credential stuffing "
            "attacks. It also allows attackers to perform denial of service by overwhelming the "
            "authentication service or the underlying database."
        ),
        "impact": (
            "Account takeover via brute force, denial of service for legitimate users, and "
            "increased infrastructure costs due to processing malicious traffic."
        ),
        "mitigations": [
            "Implement strict rate limiting on all authentication and sensitive endpoints.",
            "Use CAPTCHAs or other challenge-response mechanisms for repeated failed attempts.",
            "Limit the number of active sessions per user.",
            "Implement account lockout policies after a certain number of failed attempts."
        ],
        "cwe_ids": ["CWE-307", "CWE-770"],
        "owasp_refs": ["API4:2023"],
        "cve_ids": [],
        "scenario": (
            "An API endpoint `/api/v1/auth/login` accepts JSON credentials. An attacker sends "
            "100 requests per second attempting to guess a specific user's password. Because "
            "there is no rate limiting, they successfully guess the password after a few hours."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x14-unrestricted-resource-consumption"],
        "tags": ["rate-limiting", "brute-force", "auth-security", "api"]
    },
    {
        "slug": "api-bfla-admin",
        "title": "Broken Function Level Authorization in API Admin Endpoints",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["api"],
        "description": (
            "Broken Function Level Authorization (BFLA) occurs when an API fails to properly "
            "enforce authorization for sensitive functions, allowing a user with low privileges "
            "to perform high-privilege operations. This often happens in administrative "
            "endpoints that are 'hidden' or use predictable naming conventions (e.g., "
            "`/api/admin/deleteUser`)."
        ),
        "impact": (
            "Full administrative compromise of the API, allowing attackers to manage users, "
            "delete data, modify configurations, and access sensitive system information."
        ),
        "mitigations": [
            "Implement a centralized authorization middleware that verifies the user's role and "
            "permissions for every sensitive endpoint.",
            "Apply the principle of least privilege: deny access by default.",
            "Use different authentication mechanisms or domains for administrative APIs."
        ],
        "cwe_ids": ["CWE-285"],
        "owasp_refs": ["API5:2023"],
        "cve_ids": [],
        "scenario": (
            "A regular user discovers they can call `POST /api/v1/admin/export-all-users` "
            "using their standard session token. The API only checks if they are logged in, "
            "not if they are an administrator, allowing them to download the entire user database."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x15-broken-function-level-authorization"],
        "tags": ["bfla", "privilege-escalation", "admin-security", "api"]
    },
    {
        "slug": "api-ssrf-webhook",
        "title": "SSRF in API Webhook Implementation",
        "category_slug": "api",
        "parent_slug": "ssrf",
        "severity": "High",
        "platform_tags": ["api", "cloud"],
        "description": (
            "Webhooks allow an API to notify other services about events. If the API allows "
            "users to provide an arbitrary URL for the webhook and doesn't properly validate it, "
            "an attacker can use the API's own infrastructure to make requests to internal "
            "services or cloud metadata endpoints."
        ),
        "impact": (
            "Internal network scanning, access to internal APIs, and exfiltration of "
            "cloud service credentials (like AWS IMDS). This can lead to lateral movement "
            "within the VPC."
        ),
        "mitigations": [
            "Validate webhook URLs against an allowlist of permitted domains.",
            "Block requests to private/reserved IP ranges and internal hostnames.",
            "Use a dedicated egress proxy with strict filtering for all outbound webhook traffic.",
            "Implement a signing mechanism for webhooks so the receiver can verify the source."
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["API7:2023"],
        "cve_ids": [],
        "scenario": (
            "A 'Notification' feature allows users to 'Add Webhook URL'. An attacker enters "
            "`http://169.254.169.254/latest/meta-data/` as the URL. When an event occurs, "
            "the server's response (or an error log) reveals cloud metadata to the attacker."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x17-server-side-request-forgery"],
        "tags": ["ssrf", "webhook", "cloud-security", "api"]
    },
    {
        "slug": "api-key-exposure-client",
        "title": "API Key Exposure in Client-Side Code",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api", "web", "mobile"],
        "description": (
            "Hardcoding API keys, secrets, or tokens in client-side code (JavaScript, mobile apps) "
            "is a common security mistake. Since these keys are easily extracted by anyone "
            "with access to the application, they can be used to make unauthorized requests "
            "to the API, potentially incurring costs or accessing data."
        ),
        "impact": (
            "Unauthorized use of the API, financial loss (if the API is billed per request), "
            "and potential access to sensitive data if the key has broad permissions."
        ),
        "mitigations": [
            "Never hardcode secrets in client-side applications.",
            "Use a backend proxy to make API calls that require secrets.",
            "Implement short-lived, scoped access tokens for client-side use.",
            "Use environment variables and secret management systems during development and deployment."
        ],
        "cwe_ids": ["CWE-798"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker inspects a mobile app's binary and finds a string `STRIPE_SECRET_KEY=sk_live_...`. "
            "They use this key to make unauthorized refunds or view transaction history via "
            "the Stripe API."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x19-improper-inventory-management"],
        "tags": ["secrets-management", "information-disclosure", "hardcoded-credentials", "api"]
    },
    {
        "slug": "api-insecure-microservice-comm",
        "title": "Insecure Communication between Microservices",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api", "cloud"],
        "description": (
            "In many microservice architectures, internal communication between services is "
            "often unencrypted (HTTP) and unauthenticated, relying on the 'security' of the "
            "internal network. If an attacker gains a foothold in the network, they can "
            "eavesdrop on sensitive traffic or impersonate one service to another."
        ),
        "impact": (
            "Interception of sensitive data (PII, tokens) passed between services and the "
            "ability to perform lateral movement and unauthorized actions across the "
            "entire system."
        ),
        "mitigations": [
            "Implement mTLS (mutual TLS) for all communication between microservices.",
            "Use a service mesh (like Istio or Linkerd) to manage secure communication and "
            "authentication.",
            "Treat the internal network as untrusted (Zero Trust Architecture).",
            "Implement service-level authorization (e.g., using OAuth scopes or OPA)."
        ],
        "cwe_ids": ["CWE-319", "CWE-306"],
        "owasp_refs": ["API6:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a public-facing web server. They use a packet sniffer "
            "to see internal API traffic between the Web server and the User service, "
            "capturing cleartext passwords being passed during the login process."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x16-unrestricted-access-to-sensitive-business-flows"],
        "tags": ["microservices", "mtls", "zero-trust", "api"]
    },
    {
        "slug": "api-missing-auth-sensitive-action",
        "title": "Missing Authorization for Sensitive Actions in API",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "This occurs when an API requires authentication for most requests but fails to "
            "protect specific sensitive actions or endpoints. This often happens with "
            "callback endpoints, health checks, or debug routes that were meant for "
            "internal use but are accidentally exposed."
        ),
        "impact": (
            "Unauthorized execution of critical system functions, such as resetting "
            "configurations, clearing logs, or triggering batch jobs. This can lead to "
            "system instability and data breaches."
        ),
        "mitigations": [
            "Ensure that *every* API endpoint is protected by an authorization check by default.",
            "Regularly audit all API routes to identify any that are missing authentication "
            "or authorization middleware.",
            "Use automated tools to scan for unprotected endpoints."
        ],
        "cwe_ids": ["CWE-306"],
        "owasp_refs": ["API5:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker finds an endpoint `POST /api/v1/debug/reset-db` that was used "
            "during development. The endpoint has no authentication, allowing the attacker "
            "to wipe the entire production database with a single request."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x15-broken-function-level-authorization"],
        "tags": ["authentication", "broken-access-control", "api-security", "api"]
    },
    {
        "slug": "api-improper-versioning-v1",
        "title": "Improper API Versioning (Accessing Deprecated V1)",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Applications often maintain multiple versions of an API simultaneously. 'Improper "
            "versioning' occurs when a newer, secure version (V2) is released, but the older, "
            "vulnerable version (V1) remains active and accessible. Attackers will target "
            "the older versions to exploit vulnerabilities that have been patched in the "
            "latest release."
        ),
        "impact": (
            "Attackers can bypass security improvements and fixes introduced in newer versions, "
            "allowing them to exploit known flaws like BOLA or mass assignment that still "
            "exist in the deprecated endpoints."
        ),
        "mitigations": [
            "Strictly enforce a sunset policy for old API versions.",
            "Implement consistent security controls across all active API versions.",
            "Monitor traffic to deprecated versions and encourage clients to migrate to "
            "the latest version.",
            "Disable old versions as soon as they are no longer required by any supported clients."
        ],
        "cwe_ids": ["CWE-1104"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "An API provider patches a critical BOLA vulnerability in `/api/v2/user/data`. "
            "However, they leave `/api/v1/user/data` active for 'backward compatibility'. "
            "The attacker continues to use the V1 endpoint to steal user data."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x19-improper-inventory-management"],
        "tags": ["versioning", "inventory-management", "backward-compatibility", "api"]
    },
    {
        "slug": "api-unprotected-monitoring-actuator",
        "title": "Unprotected API Monitoring Endpoints (Spring Boot Actuator)",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api", "java"],
        "description": (
            "Frameworks like Spring Boot provide 'Actuator' endpoints for monitoring and "
            "managing the application (e.g., /health, /env, /heapdump, /beans). If these "
            "endpoints are exposed without authentication, they can leak highly sensitive "
            "information about the application's environment, configuration, and internal "
            "state."
        ),
        "impact": (
            "Leakage of environment variables (including database passwords and API keys), "
            "access to heap dumps containing sensitive user data, and the ability to "
            "shutdown or restart the application. This is often a precursor to RCE."
        ),
        "mitigations": [
            "Require authentication for all monitoring and management endpoints.",
            "Disable non-essential Actuator endpoints in production.",
            "Restrict access to these endpoints to internal networks only.",
            "Use the `management.endpoints.web.exposure.include` property to only expose "
            "necessary endpoints."
        ],
        "cwe_ids": ["CWE-200", "CWE-16"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": ["CVE-2018-1270"],
        "scenario": (
            "An attacker discovers `/actuator/env` on a public API. They find the "
            "`SPRING_DATASOURCE_PASSWORD` environment variable, which they then use to "
            "directly access the application's production database."
        ),
        "references": ["https://www.veracode.com/blog/research/exploiting-spring-boot-actuators"],
        "tags": ["monitoring", "information-disclosure", "spring-boot", "api"]
    },
    {
        "slug": "api-injection-jwt-claims",
        "title": "API Injection via JWT Claims",
        "category_slug": "api",
        "parent_slug": "jwt-vulnerabilities",
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "If an API trust claims from a JWT (like `user_id` or `tenant_id`) and uses them "
            "directly in database queries without sanitization, it can be vulnerable to "
            "injection attacks. This is common when the JWT is issued by a different, "
            "potentially compromised or misconfigured service, or when the API doesn't "
            "properly verify the JWT signature before using its claims."
        ),
        "impact": (
            "SQL Injection, NoSQL Injection, or BOLA/IDOR depending on how the claim is used. "
            "Attackers can manipulate the JWT to access data belonging to other users "
            "or organizations."
        ),
        "mitigations": [
            "Always verify the JWT signature before processing its claims.",
            "Treat all data from JWT claims as untrusted and use parameterized queries "
            "or proper sanitization.",
            "Ensure the JWT is issued by a trusted authority and use a strong, private "
            "signing key."
        ],
        "cwe_ids": ["CWE-89", "CWE-347"],
        "owasp_refs": ["API2:2023", "API8:2023"],
        "cve_ids": [],
        "scenario": (
            "An API uses the `org_id` claim from a JWT to filter results: "
            "`SELECT * FROM data WHERE org_id = '` + jwt.claims['org_id'] + `'`. "
            "An attacker modifies the JWT to have an `org_id` of `1' OR '1'='1` and, "
            "if the signature isn't verified, leaks data for all organizations."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x12-broken-authentication"],
        "tags": ["jwt", "injection", "bola", "api"]
    },
    {
        "slug": "api-broken-object-property-auth-response",
        "title": "Broken Object Property Level Authorization in API Responses",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "This occurs when an API endpoint returns an object but fails to check if the "
            "requesting user should have access to *all* properties of that object. While "
            "similar to excessive data exposure, this specifically focuses on cases "
            "where access to certain properties depends on the user's role or relationship "
            "to the object."
        ),
        "impact": (
            "Unauthorized disclosure of sensitive object attributes, such as internal "
            "notes, proprietary metadata, or private user details. This can lead to "
            "information leakage and facilitate further attacks."
        ),
        "mitigations": [
            "Implement property-level authorization checks in the data serialization layer.",
            "Use different DTOs for different user roles (e.g., UserPublicDTO vs UserAdminDTO).",
            "Ensure that the backend logic filters out restricted properties before sending "
            "the response."
        ],
        "cwe_ids": ["CWE-285", "CWE-213"],
        "owasp_refs": ["API3:2023"],
        "cve_ids": [],
        "scenario": (
            "A GET request to `/api/projects/1` returns a project object. For regular members, "
            "it should only show the name and description. However, the API also returns "
            "the `budget` and `client_contact_info` fields, which should only be visible "
            "to project managers."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x13-broken-object-property-level-authorization"],
        "tags": ["access-control", "data-exposure", "api-security", "api"]
    },
    {
        "slug": "api-improper-error-handling-leak",
        "title": "Improper Error Handling in API leaking internal structure",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["api"],
        "description": (
            "When an API encounters an error, returning verbose error messages, stack traces, "
            "or database query snippets can leak sensitive information about the backend "
            "architecture, library versions, and data models. Attackers use this information "
            "to tailor their exploits to the specific technologies used by the API."
        ),
        "impact": (
            "Information disclosure that aids in the discovery of other vulnerabilities. "
            "Stack traces can reveal file paths, class names, and vulnerable library "
            "versions."
        ),
        "mitigations": [
            "Use a global error handler to catch all exceptions and return generic, non-informative "
            "error messages to the client.",
            "Log the detailed error information server-side for debugging, but never send it "
            "in the API response.",
            "Set appropriate HTTP status codes to indicate the type of error without "
            "leaking details."
        ],
        "cwe_ids": ["CWE-209"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "An attacker sends a malformed JSON body to an API. The server returns a 500 "
            "Internal Server Error with a full Java stack trace, revealing that the "
            "application uses a vulnerable version of the Jackson library and leaking "
            "internal file paths."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x19-improper-inventory-management"],
        "tags": ["error-handling", "information-disclosure", "reconnaissance", "api"]
    },
    {
        "slug": "api-json-rpc-input-validation",
        "title": "Lack of Input Validation in API JSON-RPC",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "JSON-RPC is a protocol for remote procedure calls using JSON. Because it "
            "often involves calling internal functions directly, a lack of strict input "
            "validation on the 'params' field can lead to severe vulnerabilities, including "
            "type confusion, buffer overflows, or unauthorized function execution if the "
            "dispatcher is not properly secured."
        ),
        "impact": (
            "Remote Code Execution (RCE), denial of service, or unauthorized access to "
            "internal system functions. The impact depends on the functions exposed "
            "via the JSON-RPC interface."
        ),
        "mitigations": [
            "Implement strict schema validation for every JSON-RPC method and its parameters.",
            "Use an allowlist of permitted methods that can be called via the RPC interface.",
            "Perform deep type checking on all input parameters to prevent type confusion "
            "attacks.",
            "Sanitize all inputs before using them in any internal logic or system calls."
        ],
        "cwe_ids": ["CWE-20"],
        "owasp_refs": ["API6:2023"],
        "cve_ids": [],
        "scenario": (
            "An Ethereum node's JSON-RPC interface is exposed. An attacker calls the "
            "`personal_unlockAccount` method with a long, crafted password string that "
            "triggers a buffer overflow in the underlying C++ code, leading to RCE."
        ),
        "references": ["https://www.jsonrpc.org/specification"],
        "tags": ["json-rpc", "input-validation", "rpc-security", "api"]
    },
    {
        "slug": "api-insecure-callback",
        "title": "Insecure API Callback Implementation",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api"],
        "description": (
            "Some APIs allow clients to specify a callback URL to receive asynchronous results. "
            "If the API doesn't validate this URL, it's vulnerable to SSRF. Additionally, "
            "if the API doesn't use a secret to sign the callback, an attacker can send "
            "forged callback messages to the client, tricking them into processing "
            "malicious data."
        ),
        "impact": (
            "SSRF on the API server and data poisoning/injection on the client's side. "
            "This can compromise both the API provider and the API consumer."
        ),
        "mitigations": [
            "Validate callback URLs against a strict allowlist.",
            "Require clients to register their callback URLs in advance.",
            "Sign all callback payloads using a shared secret or a digital signature "
            "(e.g., using JWS).",
            "Include a nonce or unique ID in the callback to prevent replay attacks."
        ],
        "cwe_ids": ["CWE-918", "CWE-345"],
        "owasp_refs": ["API7:2023"],
        "cve_ids": [],
        "scenario": (
            "A payment processor sends a callback to a merchant when a transaction is "
            "complete. An attacker sends a forged 'Success' callback to the merchant's "
            "endpoint for a transaction they never paid for, tricking the merchant into "
            "shipping the goods."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x17-server-side-request-forgery"],
        "tags": ["callback", "webhook", "forgery", "api"]
    },
    {
        "slug": "api-gateway-bypass-extended",
        "title": "API Gateway Bypass",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["api", "cloud"],
        "description": (
            "API Gateways are often used to centralize security functions like rate limiting, "
            "authentication, and WAF. A 'bypass' occurs when an attacker can access the "
            "backend microservices directly, skipping the gateway's security controls. "
            "This often happens due to misconfigured network rules (security groups) that "
            "allow traffic from sources other than the gateway."
        ),
        "impact": (
            "Complete nullification of the security benefits provided by the API Gateway. "
            "Attackers can perform unlimited brute force, bypass authentication, and "
            "exploit vulnerabilities that the gateway's WAF would have blocked."
        ),
        "mitigations": [
            "Configure backend services to *only* accept traffic from the API Gateway's IP "
            "addresses or security group.",
            "Implement a 'secret header' or mTLS between the gateway and the backend to "
            "verify that requests are coming through the authorized path.",
            "Regularly audit network configurations to ensure no direct paths exist from "
            "the public internet to internal services."
        ],
        "cwe_ids": ["CWE-288"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "An API Gateway is at `api.example.com` and rate limits requests. An attacker "
            "discovers the direct IP address of the backend service and sends thousands of "
            "requests per second to it, bypassing the rate limit and crashing the service."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x19-improper-inventory-management"],
        "tags": ["gateway", "network-security", "bypass", "api"]
    },
    {
        "slug": "api-shadow-endpoints",
        "title": "Shadow APIs (Undocumented Endpoints)",
        "category_slug": "api",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["api"],
        "description": (
            "Shadow APIs are endpoints that exist in the production environment but are not "
            "documented, monitored, or protected by the same security standards as the "
            "official API. They often include legacy features, testing routes, or "
            "unintentionally exposed internal functions."
        ),
        "impact": (
            "Vulnerabilities in shadow endpoints (like BOLA or injection) can be exploited "
            "to gain access to sensitive data or system functions, often without the "
            "security team's knowledge or detection by monitoring tools."
        ),
        "mitigations": [
            "Use API discovery tools to identify all endpoints active in the production "
            "environment.",
            "Maintain a comprehensive and up-to-date API inventory.",
            "Ensure that security controls are applied uniformly to all endpoints, "
            "documented or not.",
            "Regularly decommission old or unused API versions and features."
        ],
        "cwe_ids": ["CWE-1059", "CWE-1104"],
        "owasp_refs": ["API9:2023"],
        "cve_ids": [],
        "scenario": (
            "A developer adds a `/api/v1/internal/test-db-connection` endpoint for "
            "troubleshooting and forgets to remove it. An attacker finds it and "
            "discovers it's vulnerable to SQL injection, which they then use to "
            "extract the entire user database."
        ),
        "references": ["https://owasp.org/www-project-api-security/2023/en/0x19-improper-inventory-management"],
        "tags": ["shadow-api", "inventory-management", "reconnaissance", "api"]
    }
]
