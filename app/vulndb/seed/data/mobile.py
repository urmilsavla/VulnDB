VULNERABILITIES = [

    {
        "slug": "mobile-improper-credential-usage",
        "title": "Improper Credential Usage",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "hardcoded"],
        "description": (
            "Improper credential usage encompasses hardcoded credentials in mobile application binaries, insecure "
            "credential transmission, and improper credential storage. Developers frequently embed API keys, "
            "secrets, or passwords directly in app code or resources, making them trivially extractable via "
            "static analysis. Credentials may also be passed in URL parameters (logged by proxies and servers) "
            "or stored in unprotected local storage. This is consistently one of the most commonly found mobile "
            "vulnerabilities during security assessments."
        ),
        "impact": (
            "Hardcoded API keys enable unauthorised access to backend services, third-party APIs, and cloud resources. "
            "Hardcoded credentials can grant backdoor access to administrative functionality. Stolen credentials "
            "may provide access to all users' data if they are shared service credentials."
        ),
        "mitigations": [
            "Never hardcode credentials, API keys, or secrets in app code, resources, or configuration files.",
            "Use certificate pinning and runtime key injection from a secure backend rather than embedding keys.",
            "Store user credentials in the platform keychain (iOS Keychain, Android Keystore) with appropriate access controls.",
            "Scan the compiled APK/IPA with tools like MobSF, APKLeaks, and TruffleHog before release.",
            "Use short-lived, scoped tokens for API access rather than long-lived hardcoded keys.",
        ],
        "cwe_ids": ["CWE-798", "CWE-259"],
        "owasp_refs": ["OWASP M1:2024 - Improper Credential Usage"],
        "cve_ids": [],
        "scenario": (
            "Reverse engineering an Android APK reveals: private static final String API_KEY = 'sk-live-xxxx'. "
            "This AWS S3 access key is extracted and used to access and download all user-uploaded files "
            "from the production S3 bucket."
        ),
        "references": ["https://owasp.org/www-project-mobile-top-10/"],
    },
    {
        "slug": "mobile-supply-chain",
        "title": "Inadequate Supply Chain Security",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "supply-chain"],
        "description": (
            "Mobile applications rely heavily on third-party SDKs for analytics, advertising, social login, and "
            "crash reporting. These SDKs often request broad permissions, collect user data, and are updated "
            "independently of the host app. A compromised or malicious SDK can exfiltrate user data, inject "
            "ads, or conduct surveillance without the app developer's knowledge. Additionally, insecure build "
            "pipelines can introduce tampered binaries, and insufficient code signing verification enables "
            "repackaged app distribution."
        ),
        "impact": (
            "Malicious SDK behaviour can lead to mass user data exfiltration, unauthorised surveillance, "
            "credential theft, and reputational damage. Supply chain attacks via SDKs are particularly "
            "impactful because they affect all users of any app using the compromised SDK."
        ),
        "mitigations": [
            "Audit all third-party SDKs before integration — review their permissions, privacy policies, and data collection practices.",
            "Pin SDK versions and verify checksums or signatures before including in builds.",
            "Use a software composition analysis (SCA) tool to continuously monitor SDK vulnerabilities.",
            "Apply the principle of least privilege to SDK permissions — do not grant more than required.",
            "Implement a secure build pipeline with signed reproducible builds and artifact verification.",
        ],
        "cwe_ids": ["CWE-494", "CWE-829"],
        "owasp_refs": ["OWASP M2:2024 - Inadequate Supply Chain Security"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-project-mobile-top-10/"],
    },
    {
        "slug": "mobile-insecure-auth",
        "title": "Insecure Authentication and Authorization",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "Critical",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "authentication"],
        "description": (
            "Mobile app authentication failures occur when security decisions are made on the client side, when "
            "local authentication (biometrics, PIN) is not enforced at the server level, or when the app exposes "
            "functionality before authentication completes. Common issues include: offline authentication that allows "
            "app access without server verification, storing the authenticated state in an unprotected flag, "
            "accepting any response from the auth endpoint as success, and not re-authenticating for sensitive operations."
        ),
        "impact": (
            "Authentication bypass allows an attacker with device access to use the application without valid "
            "credentials. Client-side auth decisions can be bypassed by modifying app code or intercepting "
            "and manipulating API responses, leading to unauthorised access to user data and functionality."
        ),
        "mitigations": [
            "Enforce all authentication and authorisation checks server-side — never make security decisions based on client-side state.",
            "Use platform biometric APIs that bind authentication to server-issued tokens (not local bypass flags).",
            "Implement short-lived session tokens that require regular re-authentication.",
            "Require step-up authentication (re-enter password) for sensitive operations like payments and account changes.",
            "Verify authentication state on every API request using server-side session/token validation.",
        ],
        "cwe_ids": ["CWE-287", "CWE-306"],
        "owasp_refs": ["OWASP M3:2024 - Insecure Authentication and Authorization"],
        "cve_ids": [],
        "scenario": (
            "An iOS app stores isAuthenticated=true in NSUserDefaults after login. "
            "On jailbreak, an attacker modifies this value directly. The app presents the home screen "
            "without contacting the server — full app access is granted without credentials."
        ),
        "references": ["https://owasp.org/www-project-mobile-top-10/"],
    },
    {
        "slug": "mobile-input-validation",
        "title": "Insufficient Input/Output Validation",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "injection"],
        "description": (
            "Mobile applications that fail to validate input and encode output are vulnerable to injection "
            "attacks in the mobile context. This includes SQL injection via local SQLite databases, "
            "JavaScript injection in WebViews, path traversal via file handling, intent injection via exported "
            "components processing untrusted data, and XSS in hybrid applications that render user content "
            "in WebViews. The mobile attack surface for injection is broad, spanning local data stores, "
            "IPC mechanisms, and embedded web views."
        ),
        "impact": (
            "SQLite injection enables reading or modifying local application data including cached credentials "
            "and sensitive records. JavaScript injection in WebViews can steal cookies and bypass same-origin "
            "policy. Intent injection can trigger unintended actions or data exfiltration through exported components."
        ),
        "mitigations": [
            "Use parameterised queries for all SQLite database operations.",
            "Disable JavaScript in WebViews unless explicitly required, and enable only for trusted content.",
            "Set WebView.setAllowFileAccessFromFileURLs(false) and WebView.setAllowUniversalAccessFromFileURLs(false).",
            "Validate all data received via Intents, Content Providers, and IPC mechanisms as untrusted input.",
            "Enable Safe Browsing in WebViews to detect malicious URLs.",
        ],
        "cwe_ids": ["CWE-20", "CWE-89", "CWE-79"],
        "owasp_refs": ["OWASP M4:2024 - Insufficient Input/Output Validation"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-project-mobile-top-10/"],
    },
    {
        "slug": "mobile-insecure-communication",
        "title": "Insecure Communication",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "tls", "mitm"],
        "description": (
            "Mobile applications that do not enforce proper TLS configuration are vulnerable to man-in-the-middle "
            "attacks. Issues include accepting self-signed certificates, disabled certificate validation, weak cipher "
            "suites, transmitting sensitive data over HTTP, and the absence of certificate pinning for sensitive "
            "operations. On Android, applications targeting older API levels may accept user-installed CA certificates, "
            "enabling interception with a user-installed proxy certificate."
        ),
        "impact": (
            "An attacker on the same network or in a position to intercept traffic can read and modify all "
            "communications between the app and its backend — stealing credentials, session tokens, and sensitive "
            "data, or injecting malicious responses."
        ),
        "mitigations": [
            "Enforce TLS 1.2+ for all network communications — reject HTTP for any sensitive operation.",
            "Implement certificate pinning for critical API communications using network security config (Android) or TrustKit (iOS).",
            "Configure the Android Network Security Config to disable cleartext traffic and user-added CA certificates.",
            "Use up-to-date TLS cipher suites and disable SSLv3, TLS 1.0, and weak ciphers.",
            "Validate the full certificate chain including hostname, expiry, and revocation status.",
        ],
        "cwe_ids": ["CWE-319", "CWE-295"],
        "owasp_refs": ["OWASP M5:2024 - Insecure Communication"],
        "cve_ids": [],
        "scenario": (
            "An Android app overrides onReceivedSslError() to call handler.proceed() unconditionally. "
            "An attacker performs a MITM attack with a self-signed certificate and intercepts all API traffic "
            "including login credentials."
        ),
        "references": ["https://mobile-security.gitbook.io/mobile-security-testing-guide/"],
    },
    {
        "slug": "mobile-privacy-controls",
        "title": "Inadequate Privacy Controls",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "Medium",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "privacy", "gdpr"],
        "description": (
            "Mobile applications often collect more data than necessary, fail to obtain proper user consent, "
            "share data with third-party SDKs without disclosure, and retain data longer than required. "
            "Privacy control failures include: excessive permission requests (location, contacts, camera "
            "without justification), covert data collection by embedded analytics SDKs, failure to honour "
            "user consent revocation, and insecure data sharing with advertising networks."
        ),
        "impact": (
            "Regulatory violations (GDPR, CCPA, PDPA) resulting in significant fines, reputational damage, "
            "user trust loss, and legal liability. Covert data collection exposes users to surveillance, "
            "profiling, and targeted attacks based on leaked personal information."
        ),
        "mitigations": [
            "Request only the minimum permissions required for app functionality — use runtime permissions.",
            "Provide clear, granular consent mechanisms before collecting any personal data.",
            "Audit all third-party SDKs for data collection practices and disclose in privacy policy.",
            "Implement data minimisation — collect only what is necessary, retain only as long as needed.",
            "Honour user consent revocation and implement data deletion upon request.",
        ],
        "cwe_ids": ["CWE-359"],
        "owasp_refs": ["OWASP M6:2024 - Inadequate Privacy Controls"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-project-mobile-top-10/"],
    },
    {
        "slug": "mobile-binary-protections",
        "title": "Insufficient Binary Protections",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "Medium",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "reverse-engineering"],
        "description": (
            "Mobile applications that lack binary protection measures are vulnerable to static and dynamic analysis, "
            "reverse engineering, and code tampering. Absent protections include: no code obfuscation, no integrity "
            "checking (app can be repackaged), no anti-debugging measures, and no root/jailbreak detection. "
            "These gaps make it trivial to understand business logic, extract secrets, and bypass client-side controls."
        ),
        "impact": (
            "Reverse engineering enables extraction of hardcoded credentials and business logic, cloning of the "
            "application with added malware, and bypassing client-side security controls. Repackaged malicious "
            "apps can be distributed to target users."
        ),
        "mitigations": [
            "Apply code obfuscation using ProGuard/R8 (Android) or obfuscation tools for iOS.",
            "Implement root/jailbreak detection to restrict sensitive functionality on compromised devices.",
            "Add application integrity verification to detect repackaging — check app signature at runtime.",
            "Use anti-tampering checks to detect modified app binaries.",
            "Implement runtime anti-debugging detection to impede dynamic analysis.",
        ],
        "cwe_ids": ["CWE-656"],
        "owasp_refs": ["OWASP M7:2024 - Insufficient Binary Protections"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-project-mobile-top-10/"],
    },
    {
        "slug": "mobile-security-misconfiguration",
        "title": "Security Misconfiguration",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "misconfiguration"],
        "description": (
            "Mobile application security misconfiguration covers a wide range of incorrect settings: debug mode "
            "left enabled in production builds (exposes debuggable=true in AndroidManifest.xml, LLDB attachment "
            "points), overly permissive network security configuration (allowing cleartext, trusting user CAs), "
            "exposed backup configuration (allowBackup=true with sensitive data), Firebase/backend misconfiguration "
            "allowing unauthenticated access, and insecure default settings in third-party libraries."
        ),
        "impact": (
            "Debug-enabled apps allow dynamic analysis and runtime manipulation without device compromise. "
            "Backup misconfigurations expose sensitive data through ADB backup. Firebase misconfigurations "
            "have led to massive data breaches affecting millions of users."
        ),
        "mitigations": [
            "Set android:debuggable='false' in release builds and validate with automated build checks.",
            "Configure network_security_config.xml to disallow cleartext and reject user-installed CAs.",
            "Set android:allowBackup='false' or use android:fullBackupContent with exclusion rules.",
            "Audit Firebase and backend security rules to ensure authenticated-only access.",
            "Automate security configuration checks in CI/CD using MobSF or similar tooling.",
        ],
        "cwe_ids": ["CWE-16", "CWE-215"],
        "owasp_refs": ["OWASP M8:2024 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://owasp.org/www-project-mobile-top-10/"],
    },
    {
        "slug": "mobile-insecure-data-storage",
        "title": "Insecure Data Storage",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "data-storage"],
        "description": (
            "Mobile applications frequently store sensitive data in insecure locations accessible to other "
            "applications, forensic tools, or physical device access. Common insecure storage locations include "
            "SharedPreferences/NSUserDefaults (not encrypted), SQLite databases without encryption, external "
            "storage (SD card), application logs, clipboard, and temporary files. Data exposed in these locations "
            "can be accessed by malicious apps on rooted/jailbroken devices, backup tools, or during forensic "
            "analysis of a lost or stolen device."
        ),
        "impact": (
            "Sensitive data including session tokens, PII, health records, financial information, and authentication "
            "credentials are exposed to any party with physical or logical access to the device."
        ),
        "mitigations": [
            "Store sensitive data using platform secure storage (iOS Keychain, Android Keystore).",
            "Encrypt SQLite databases using SQLCipher when sensitive data must be stored locally.",
            "Avoid storing sensitive data in external storage, logs, clipboard, or SharedPreferences.",
            "Implement a data retention policy — purge sensitive cached data when the user logs out.",
            "Test data storage by examining the file system after typical app usage on a rooted/jailbroken device.",
        ],
        "cwe_ids": ["CWE-922", "CWE-312"],
        "owasp_refs": ["OWASP M9:2024 - Insecure Data Storage"],
        "cve_ids": [],
        "scenario": (
            "An iOS banking app stores the authentication token in NSUserDefaults under 'auth_token'. "
            "On a backed-up device, the unencrypted backup contains the token in plain text. "
            "An attacker with access to the backup extracts the token and authenticates to the banking API."
        ),
        "references": ["https://mobile-security.gitbook.io/mobile-security-testing-guide/"],
    },
    {
        "slug": "mobile-insufficient-cryptography",
        "title": "Insufficient Cryptography",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["owasp-mobile", "pentest", "android", "ios", "cryptography"],
        "description": (
            "Mobile applications often implement cryptography incorrectly — using weak algorithms (MD5, SHA1, DES), "
            "hardcoding encryption keys in the binary, using static IVs for CBC mode encryption, implementing custom "
            "cryptographic schemes, or using ECB mode which reveals patterns in encrypted data. These failures "
            "render encrypted data decryptable to an attacker who can retrieve the key or exploit the weak algorithm."
        ),
        "impact": (
            "Weak or improperly implemented cryptography allows attackers to decrypt sensitive locally stored data, "
            "forge authentication tokens, and recover passwords from weakly hashed storage."
        ),
        "mitigations": [
            "Use modern, strong algorithms: AES-256-GCM for symmetric encryption, RSA-2048+/ECDH for asymmetric.",
            "Generate random IVs for each encryption operation — never use static or predictable IVs.",
            "Use PBKDF2, bcrypt, or Argon2 for password hashing — never MD5 or SHA1 without salt.",
            "Store cryptographic keys in platform secure enclaves (Android Keystore, iOS Secure Enclave).",
            "Leverage platform cryptography APIs rather than implementing custom schemes.",
        ],
        "cwe_ids": ["CWE-327", "CWE-326"],
        "owasp_refs": ["OWASP M10:2024 - Insufficient Cryptography"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://mobile-security.gitbook.io/mobile-security-testing-guide/"],
    },
    {
        "slug": "mobile-deeplink-hijacking",
        "title": "Deep Link Hijacking",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["pentest", "bugbounty", "android", "ios", "deeplink"],
        "description": (
            "Deep link hijacking occurs when a malicious application registers the same URI scheme or App Link "
            "as a legitimate app, intercepting links intended for the target. On Android, custom URI schemes "
            "can be registered by any app, creating an ambiguity resolved via a chooser dialog. OAuth callbacks "
            "via deep links are a particularly common exploitation path, where authentication tokens passed in "
            "the URI are intercepted by the malicious app."
        ),
        "impact": (
            "Interception of OAuth access tokens passed via deep link callbacks, theft of password reset tokens "
            "embedded in app links, and hijacking of authenticated navigation containing sensitive parameters."
        ),
        "mitigations": [
            "Use HTTPS-based App Links (Android) and Universal Links (iOS) instead of custom URI schemes.",
            "Validate the source of deep links and reject links from unknown origins.",
            "Never pass sensitive tokens in custom URI scheme deep links.",
            "Implement one-time use deep link tokens that expire immediately after consumption.",
            "Verify App Link/Universal Link association files are correctly configured with domain ownership proof.",
        ],
        "cwe_ids": ["CWE-939"],
        "owasp_refs": ["OWASP M3:2024 - Insecure Authentication and Authorization"],
        "cve_ids": [],
        "scenario": (
            "A banking app uses mybank://oauth-callback?code=AUTH_CODE for OAuth. "
            "A malicious app registers the same scheme, captures the auth code, and exchanges it for an access token."
        ),
        "references": ["https://developer.android.com/training/app-links"],
    },
    {
        "slug": "mobile-exported-components",
        "title": "Insecure Exported Android Components",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["pentest", "bugbounty", "android", "components"],
        "description": (
            "Android application components (Activities, Services, Broadcast Receivers, Content Providers) that are "
            "exported without proper access controls can be invoked by any application on the device. Exported "
            "Activities may bypass login screens, exported Content Providers may expose the application's database, "
            "exported Services may trigger sensitive operations, and exported Broadcast Receivers may process "
            "malicious intents."
        ),
        "impact": (
            "Bypassing authentication to access restricted screens, reading or writing application data via "
            "exported Content Providers, triggering sensitive background operations via exported Services, "
            "and injecting malicious intents into Broadcast Receivers."
        ),
        "mitigations": [
            "Set android:exported='false' for all components not intended for inter-app communication.",
            "Apply android:permission attributes to exported components requiring custom permissions.",
            "Validate all Intent data received by exported components as untrusted external input.",
            "Audit AndroidManifest.xml for all exported components and their access control requirements.",
            "Use MobSF or Drozer to identify and test all exported components during security assessment.",
        ],
        "cwe_ids": ["CWE-926", "CWE-284"],
        "owasp_refs": ["OWASP M8:2024 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "An Android app exports its AccountSettingsActivity without restrictions. "
            "A malicious app calls startActivity() targeting the component directly, "
            "opening the account settings screen without requiring login."
        ),
        "references": ["https://developer.android.com/guide/topics/manifest/activity-element"],
    },
    {
        "slug": "mobile-webview-javascript-injection",
        "title": "WebView JavaScript Injection",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["pentest", "android", "ios", "webview", "xss"],
        "description": (
            "Android and iOS WebViews that load untrusted content with JavaScript enabled, or that expose "
            "Java/ObjC objects to JavaScript via addJavascriptInterface / WKScriptMessageHandler without "
            "proper validation, are vulnerable to JavaScript injection attacks. An attacker who can control "
            "the URL loaded in a WebView, or inject into the displayed content, can access native device APIs "
            "exposed to the JavaScript bridge, read local files (file:// URLs), and steal cookies shared with the WebView."
        ),
        "impact": (
            "Arbitrary code execution in the context of the mobile application via JavaScript bridge abuse, "
            "reading device files accessible to the app, stealing session cookies, accessing contacts/location "
            "via exposed native interfaces, and bypassing same-origin policy through file:// access."
        ),
        "mitigations": [
            "Disable JavaScript in WebViews unless explicitly required for functionality.",
            "Never load untrusted URLs in WebViews that have addJavascriptInterface enabled.",
            "Validate all URLs loaded in WebViews against an allowlist of trusted domains.",
            "Set WebView.setAllowFileAccessFromFileURLs(false) to prevent local file access.",
            "Use @JavascriptInterface annotation only on methods explicitly intended for JS access, not entire objects.",
        ],
        "cwe_ids": ["CWE-79", "CWE-749"],
        "owasp_refs": ["OWASP M4:2024 - Insufficient Input/Output Validation"],
        "cve_ids": ["CVE-2012-6636"],
        "scenario": (
            "An Android app uses addJavascriptInterface(new AppInterface(), 'Android') in a WebView loading "
            "external URLs. An attacker performs MITM and injects: "
            "Android.readFile('/data/data/com.app/shared_prefs/user.xml') into the page, "
            "exfiltrating stored credentials via the JavaScript bridge."
        ),
        "references": ["https://labs.withsecure.com/publications/webview-addjavascriptinterface-remote-code-execution"],
    },
    {
        "slug": "mobile-tapjacking",
        "title": "Tapjacking (UI Redressing on Mobile)",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "Medium",
        "platform_tags": ["mobile"],
        "tags": ["pentest", "android", "ui-redressing"],
        "description": (
            "Tapjacking is the mobile equivalent of clickjacking, where a malicious application draws a transparent "
            "or semi-transparent overlay on top of a target application's sensitive UI elements. The victim "
            "believes they are interacting with the malicious app's UI but is actually tapping buttons, granting "
            "permissions, or confirming actions in the underlying target application. Android's filterTouchesWhenObscured "
            "attribute and setFilterTouchesWhenObscured() method are the primary defences."
        ),
        "impact": (
            "Tricking users into granting sensitive permissions (camera, microphone, location, device admin), "
            "confirming financial transactions, enabling accessibility services for the attacker, or performing "
            "other sensitive actions without informed consent."
        ),
        "mitigations": [
            "Set android:filterTouchesWhenObscured='true' on all sensitive UI elements to reject touches when the view is obscured.",
            "Call setFilterTouchesWhenObscured(true) programmatically on permission-granting and sensitive-action buttons.",
            "Implement overlay detection — check if the screen is being overlaid before presenting sensitive dialogs.",
            "Target modern Android API levels where overlay restrictions are enforced by the OS.",
            "Test for tapjacking using Tapjacking test apps during security assessment.",
        ],
        "cwe_ids": ["CWE-1021"],
        "owasp_refs": ["OWASP M8:2024 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://developer.android.com/reference/android/view/View#setFilterTouchesWhenObscured(boolean)"],
    },
    {
        "slug": "mobile-sensitive-data-logs",
        "title": "Sensitive Data Exposure in Logs",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "Medium",
        "platform_tags": ["mobile"],
        "tags": ["pentest", "android", "ios", "data-storage", "logging"],
        "description": (
            "Mobile developers commonly log sensitive information during development — credentials, API keys, session "
            "tokens, PII, and HTTP request/response bodies — using Android's Log.d/Log.e or NSLog on iOS. "
            "When debug logging is not stripped in release builds, this data is accessible to any application "
            "with READ_LOGS permission (pre-Android 4.1) or via ADB (requiring USB access) or forensic tools "
            "on rooted/jailbroken devices. Third-party crash reporting SDKs may also inadvertently capture and "
            "transmit logged sensitive data."
        ),
        "impact": (
            "Exposure of credentials, session tokens, and PII to other applications, forensic analysts, or "
            "developers with ADB access. Crash reporting SDKs capturing sensitive log data can transmit it "
            "to third-party servers without user consent."
        ),
        "mitigations": [
            "Remove or disable all debug logging in release builds — use build flavors to separate debug/production logging.",
            "Use a logging library with log level control that can be globally disabled in production.",
            "Never log sensitive data (passwords, tokens, PII, card numbers) at any log level.",
            "Audit the codebase for Log.d, Log.v, NSLog, print statements containing sensitive data before release.",
            "Configure crash reporting SDKs to exclude log data or apply data scrubbing rules.",
        ],
        "cwe_ids": ["CWE-532", "CWE-312"],
        "owasp_refs": ["OWASP M9:2024 - Insecure Data Storage"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://mobile-security.gitbook.io/mobile-security-testing-guide/"],
    },
    {
        "slug": "mobile-man-in-the-disk",
        "title": "Man-in-the-Disk Attack",
        "parent_slug": None,
        "category_slug": "mobile",
        "severity": "High",
        "platform_tags": ["mobile"],
        "tags": ["pentest", "android", "storage", "external-storage"],
        "description": (
            "The Man-in-the-Disk attack exploits Android applications that use external storage (SD card or "
            "shared storage) for storing files that are later processed by the application. Since external storage "
            "is world-readable and world-writable by any application with READ/WRITE_EXTERNAL_STORAGE permission, "
            "a malicious app can monitor, modify, or replace files that the target application reads from external "
            "storage — including update files, resources, configuration, and cached data — leading to code execution "
            "or data manipulation."
        ),
        "impact": (
            "A malicious app can replace application update packages to achieve code execution, modify "
            "configuration files to change application behaviour, intercept files being written to/read from "
            "external storage containing sensitive data, and potentially escalate privileges through tampered "
            "update mechanisms."
        ),
        "mitigations": [
            "Avoid storing security-sensitive files on external storage — use internal app storage exclusively.",
            "Cryptographically sign any files that must be stored externally and verify signatures before processing.",
            "Check file integrity before loading external resources into the application.",
            "Use Android's scoped storage (API 29+) which restricts access to application-specific directories.",
            "Never execute or load code from external storage locations.",
        ],
        "cwe_ids": ["CWE-668"],
        "owasp_refs": ["OWASP M9:2024 - Insecure Data Storage"],
        "cve_ids": [],
        "scenario": None,
        "references": ["https://research.checkpoint.com/2018/man-in-the-disk-a-new-attack-surface-for-android-apps/"],
    },
]
