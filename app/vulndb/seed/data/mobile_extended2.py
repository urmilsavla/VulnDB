MOBILE_EXTENDED2_VULNS = [

    # ── Foundational Mobile Issues ────────────────────────────────────────────
    {
        "slug": "mobile-cleartext-traffic",
        "title": "Cleartext HTTP Traffic Permitted",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile applications that allow cleartext HTTP traffic transmit sensitive data (credentials, "
            "session tokens, PII, financial data) in plaintext over the network. On Android, "
            "android:usesCleartextTraffic=\"true\" in the manifest or a permissive Network Security "
            "Config enables HTTP. On iOS, NSAllowsArbitraryLoads or specific exception domains in "
            "App Transport Security (ATS) allow HTTP. These configurations are commonly enabled to "
            "support legacy backends, third-party SDKs, or development environments and forgotten in "
            "production releases."
        ),
        "impact": (
            "Plaintext traffic exposes all transmitted data to network attackers (hostile Wi-Fi, ISPs, "
            "rogue access points). Authentication tokens captured in transit enable account takeover "
            "without alerting the user. Embedded SDK traffic may leak device identifiers, location data, "
            "and behavioral data to attackers and unintended third parties."
        ),
        "mitigations": [
            "Set android:usesCleartextTraffic=\"false\" and minSdkVersion=28+ for default secure behavior",
            "Define a strict Network Security Config that prohibits cleartext traffic",
            "On iOS, do not set NSAllowsArbitraryLoads; require HTTPS for all endpoints",
            "Audit third-party SDKs for HTTP endpoints; replace SDKs that cannot use HTTPS",
            "Test apps with mitmproxy or Charles Proxy to verify no HTTP traffic is generated",
        ],
        "cwe_ids": ["CWE-319"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An e-commerce mobile app authenticates over HTTPS but loads product images via HTTP from "
            "a legacy CDN. The image requests include a session token in cookies. An attacker on the "
            "same Wi-Fi captures the cookies via tcpdump and uses them to access the user's account "
            "from a desktop browser."
        ),
        "references": [
            "https://developer.android.com/training/articles/security-config",
        ],
        "tags": ["http", "cleartext", "tls", "android", "ios", "mobile"],
    },
    {
        "slug": "mobile-sqli-local-database",
        "title": "Local SQLite Database SQL Injection",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile apps frequently use SQLite for local storage of user data, messages, settings, and "
            "cached server responses. When app code constructs SQL queries by string concatenation with "
            "user-controlled inputs (search terms, filter criteria, message content), SQL injection is "
            "possible against the local database. While the impact is local to the app's own data store, "
            "it can lead to full local data extraction, bypass of local access controls (PIN/password "
            "stored in DB), or insertion of fake records."
        ),
        "impact": (
            "Local SQL injection can dump all stored data including encrypted vault contents, message "
            "history, and authentication credentials. In apps that store decrypted secrets in SQLite for "
            "performance, injection bypasses application-layer access controls. On rooted devices the "
            "DB is directly readable, but in unrooted scenarios SQLi remains the vector for cross-user "
            "data access (for multi-user/multi-profile mobile apps)."
        ),
        "mitigations": [
            "Always use parameterised queries with SQLite (rawQuery with selectionArgs on Android; sqlite3_bind on iOS)",
            "Use ORM libraries (Room on Android, Core Data on iOS) that prevent injection by default",
            "Encrypt the SQLite database with SQLCipher when storing sensitive data",
            "Validate user inputs against an allowlist before any query construction",
            "Audit raw SQL usage in mobile code with static analysis tools",
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A note-taking app's search feature uses: db.rawQuery('SELECT * FROM notes WHERE body LIKE \\'%' + searchTerm + '%\\''). "
            "An attacker enters a search term: ' UNION SELECT password, NULL, NULL FROM credentials -- "
            "exfiltrating stored authentication credentials through the search results."
        ),
        "references": [
            "https://developer.android.com/training/data-storage/sqlite",
        ],
        "tags": ["sqli", "sqlite", "mobile", "local-database"],
    },
    {
        "slug": "mobile-webview-file-access",
        "title": "WebView with File Access Enabled",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android WebViews can be configured to allow file:// URL access (setAllowFileAccess(true), "
            "setAllowFileAccessFromFileURLs(true), setAllowUniversalAccessFromFileURLs(true)). When "
            "combined with content loaded from untrusted sources, file URL access enables cross-origin "
            "reads to the local filesystem. A malicious HTML page loaded via file:// can read other "
            "files in the app's data directory using XMLHttpRequest, exfiltrating local databases, "
            "preferences, and cached tokens."
        ),
        "impact": (
            "WebView file access vulnerabilities enable local file disclosure, including the app's "
            "private data directory contents. Attackers can read SQLite databases, SharedPreferences "
            "XML files, and any other locally stored files. Combined with downloaded content (a "
            "malicious HTML attachment), this provides a path from network input to local data theft "
            "without requiring root access."
        ),
        "mitigations": [
            "Set setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false), setAllowUniversalAccessFromFileURLs(false)",
            "Never load file:// URLs in WebViews unless absolutely required",
            "Avoid loading HTML content from external sources in WebViews",
            "Use loadDataWithBaseURL(null, ...) instead of loadUrl(file://...) where possible",
            "Audit WebView configurations across the codebase using static analysis (MobSF, QARK)",
        ],
        "cwe_ids": ["CWE-200", "CWE-22"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2014-6041"],
        "scenario": (
            "An email app renders email attachments as HTML in a WebView with universal file access "
            "enabled. An attacker emails a malicious .html attachment that, when opened, uses XMLHttpRequest "
            "to read file:///data/data/com.email.app/databases/messages.db and POSTs the database contents "
            "to attacker.com — exfiltrating all of the user's email."
        ),
        "references": [
            "https://developer.android.com/reference/android/webkit/WebSettings",
        ],
        "tags": ["webview", "file-access", "android", "mobile"],
    },
    {
        "slug": "mobile-webview-javascript-bridge",
        "title": "Insecure WebView JavaScript Bridge (addJavascriptInterface)",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android's addJavascriptInterface() exposes Java objects to JavaScript running in a WebView. "
            "Pre-Android 4.2, this exposed all public methods including reflection access (getClass, "
            "getRuntime, exec) — enabling RCE from any JavaScript that the WebView loaded. Even on modern "
            "Android, exposed bridge methods often grant access to sensitive native functionality without "
            "proper authorization checks. Combined with HTTP-loaded content, MITM attackers can inject "
            "JavaScript to invoke bridge methods."
        ),
        "impact": (
            "Insecure JS bridges enable JavaScript-to-native code execution. On vulnerable Android versions, "
            "attackers achieve full app-context RCE. On modern Android, bridge methods that expose file I/O, "
            "credential access, or transaction processing can be invoked by attacker-controlled JavaScript "
            "(via XSS in loaded content or MITM injection). Many cordova/ionic hybrid apps have historically "
            "been vulnerable."
        ),
        "mitigations": [
            "Set minSdkVersion to 17+ where addJavascriptInterface only exposes @JavascriptInterface-annotated methods",
            "Annotate only the minimum required methods with @JavascriptInterface; perform input validation",
            "Never expose methods that can read files, execute commands, or access cryptographic material",
            "Only load HTTPS content in WebViews with JS bridges; validate certificates strictly",
            "Consider WebMessagePort for message passing instead of direct method exposure",
        ],
        "cwe_ids": ["CWE-749", "CWE-94"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2012-6636"],
        "scenario": (
            "A banking app uses a WebView with addJavascriptInterface to expose a 'PaymentBridge' Java "
            "object with methods like makePayment(amount, recipient). The WebView loads HTML over HTTP. "
            "An attacker on hostile Wi-Fi MITMs the HTML, injects: PaymentBridge.makePayment(1000, "
            "'attacker_account'), and the app processes the payment without user interaction."
        ),
        "references": [
            "https://developer.android.com/reference/android/webkit/WebView#addJavascriptInterface(java.lang.Object,%20java.lang.String)",
        ],
        "tags": ["webview", "javascript-bridge", "android", "rce", "mobile"],
    },
    {
        "slug": "mobile-tap-jacking-overlay",
        "title": "Tapjacking via SYSTEM_ALERT_WINDOW Overlay",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android's SYSTEM_ALERT_WINDOW permission allows apps to draw overlays over other apps. "
            "Malicious apps abuse this to overlay invisible or deceptive UI elements on top of "
            "legitimate apps' sensitive controls — tricking users into tapping buttons they cannot see "
            "or believe are something different. Banking confirmations, permission grants, and OS dialogs "
            "have all been targeted. Defense requires the underlying app to use FLAG_WINDOW_IS_OBSCURED "
            "or filterTouchesWhenObscured to detect and reject overlay-affected touches."
        ),
        "impact": (
            "Tapjacking enables unauthorized actions: granting accessibility permissions to malware, "
            "approving banking transactions, granting device administrator access. Cloak & Dagger "
            "research demonstrated full device compromise via overlay attacks combined with accessibility "
            "service abuse. Overlay-based banking trojans (Cerberus, Anubis) extract credentials by "
            "displaying fake login screens over legitimate banking apps."
        ),
        "mitigations": [
            "Set android:filterTouchesWhenObscured=\"true\" on sensitive UI elements",
            "Check MotionEvent.FLAG_WINDOW_IS_OBSCURED in onTouchEvent and reject overlay-affected touches",
            "Use BiometricPrompt or KeyguardManager.createConfirmDeviceCredentialIntent for sensitive confirmations (system-level UI)",
            "Educate users about apps requesting Display Over Other Apps permission",
            "Implement device integrity checks; warn when overlay-capable apps are installed",
        ],
        "cwe_ids": ["CWE-1021"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A 'free wallpaper' app requests SYSTEM_ALERT_WINDOW. When the user opens their banking app, "
            "the malware overlays an invisible button over the 'Confirm Transfer' control with text "
            "'Tap to play game'. The user taps, expecting game interaction, but actually confirms a "
            "transfer to the attacker's account."
        ),
        "references": [
            "https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-fratantonio.pdf",
        ],
        "tags": ["tapjacking", "overlay", "android", "ui-redressing", "mobile"],
    },
    {
        "slug": "mobile-accessibility-service-abuse",
        "title": "Accessibility Service Abuse",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Android"],
        "description": (
            "Android's Accessibility Service framework grants apps with BIND_ACCESSIBILITY_SERVICE "
            "the ability to read screen content, dispatch input events, and interact with the UI of "
            "other apps. Designed for users with disabilities, this powerful API is extensively abused "
            "by Android banking trojans (FluBot, Cerberus, BRATA) to steal credentials, intercept SMS "
            "OTPs, and silently grant additional permissions to themselves. Users are typically "
            "tricked via social engineering into enabling the accessibility service for the malicious app."
        ),
        "impact": (
            "Once granted, accessibility services have effectively unrestricted access to device UI. "
            "Banking credentials are captured by reading text fields; SMS OTPs are intercepted before "
            "the user sees them; transactions are auto-approved; additional permissions are granted "
            "by automatically clicking 'Allow' dialogs; the malware can grant itself device administrator "
            "to prevent uninstall. This is the single most powerful permission abuse vector in Android."
        ),
        "mitigations": [
            "App-side: detect accessibility services accessing your app and warn the user (BankBot detection)",
            "Use FLAG_SECURE on sensitive screens to prevent accessibility services from reading content",
            "Implement out-of-band confirmation (push notification with confirm button) for sensitive operations",
            "Detect when uninstall is being prevented by device admin and warn the user",
            "Educate users to never grant accessibility permission to apps unless absolutely required for accessibility",
        ],
        "cwe_ids": ["CWE-269", "CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A user installs a 'flashlight pro' app that requests accessibility permission with a "
            "convincing tutorial. Once enabled, the app silently waits for the user to open their "
            "banking app, reads the entered credentials and OTP via the accessibility service, and "
            "authenticates a wire transfer using the captured information."
        ),
        "references": [
            "https://developer.android.com/guide/topics/ui/accessibility/service",
        ],
        "tags": ["accessibility", "trojan", "android", "credential-theft", "mobile"],
    },
    {
        "slug": "mobile-deeplink-parameter-injection",
        "title": "Deep Link Parameter Injection",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile apps that handle deep links (myapp://action?param=value or universal/app links) often "
            "pass URL parameters directly into application logic without validation. Attackers craft "
            "malicious deep links via phishing emails, QR codes, or web-page redirects that invoke "
            "in-app actions with attacker-controlled parameters. Common impacts: triggering money "
            "transfers with attacker-supplied recipient and amount, bypassing authentication by "
            "linking to post-auth screens, or injecting JavaScript into in-app WebViews opened via "
            "deep link."
        ),
        "impact": (
            "Deep link parameter injection enables single-tap exploitation: a victim clicking a "
            "crafted link in an email or messaging app can trigger transfers, account modifications, "
            "or open malicious WebView content. The URL appearance often resembles legitimate "
            "company links, making detection difficult. Banking, payment, and social apps are common "
            "targets."
        ),
        "mitigations": [
            "Validate all deep link parameters against expected types and value ranges",
            "Require user confirmation before executing actions triggered via deep links",
            "Reject deep links that bypass authentication or skip required UI steps",
            "Use Universal Links (iOS) and App Links (Android) for HTTPS-verified deep links",
            "Sandbox WebView content opened via deep links; do not pass user-supplied URLs directly",
        ],
        "cwe_ids": ["CWE-20", "CWE-939"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A payments app supports deep links: paymentsapp://transfer?to=USER&amount=AMOUNT. An "
            "attacker sends a phishing message: 'Your friend tagged you in a photo: paymentsapp://transfer?to=attacker&amount=500'. "
            "When the victim clicks the link, the app initiates a $500 transfer to the attacker's "
            "account with the user only seeing a brief processing screen."
        ),
        "references": [
            "https://developer.android.com/training/app-links",
        ],
        "tags": ["deep-link", "parameter-injection", "android", "ios", "mobile"],
    },
    {
        "slug": "mobile-keyboard-cache",
        "title": "Sensitive Data Cached by Third-Party Keyboards",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile keyboards (Gboard, Swiftkey, third-party keyboards) cache typed text for autocorrect "
            "and predictive typing. By default, keyboards cache passwords, credit card numbers, and "
            "other sensitive data the user types. The cache can be uploaded to keyboard vendor servers "
            "for personalization features. Users who switch to malicious third-party keyboards expose "
            "everything they type to the keyboard developer. Apps that don't mark sensitive fields "
            "appropriately allow this caching."
        ),
        "impact": (
            "Cached keyboard data can be uploaded to keyboard vendors, accessed by other apps with "
            "appropriate permissions, or recovered from device backups. Malicious keyboards (or compromised "
            "keyboard vendors) can exfiltrate every typed character including credentials, payment data, "
            "and private messages. The 2017 AI.type keyboard breach exposed 31 million users' typed data."
        ),
        "mitigations": [
            "Mark sensitive input fields with appropriate input types: textPassword on Android, "
            ".secureTextEntry on iOS",
            "Use IME_FLAG_NO_PERSONALIZED_LEARNING on Android to disable keyboard learning for sensitive fields",
            "Implement custom in-app keyboards for high-security inputs (PINs, payment data)",
            "On iOS, set autocorrectionType=.no and spellCheckingType=.no on sensitive UITextFields",
            "Educate users about risks of installing third-party keyboards",
        ],
        "cwe_ids": ["CWE-200", "CWE-922"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A banking app's recipient name field is a regular text input without proper flags. The "
            "user types account holder names which are cached by their keyboard. The keyboard vendor's "
            "MongoDB instance is misconfigured and publicly exposed; an attacker downloads the cache "
            "and recovers a list of payees the user has historically transferred money to."
        ),
        "references": [
            "https://developer.android.com/reference/android/view/inputmethod/EditorInfo#IME_FLAG_NO_PERSONALIZED_LEARNING",
        ],
        "tags": ["keyboard", "cache", "android", "ios", "mobile", "privacy"],
    },
    {
        "slug": "mobile-no-jailbreak-detection",
        "title": "No Root / Jailbreak / Emulator Detection",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile apps handling sensitive data (banking, healthcare, enterprise) that don't detect "
            "compromised runtime environments (rooted Android, jailbroken iOS, Frida-instrumented, "
            "emulator-running) operate under invalid security assumptions. On these environments, "
            "attackers can extract keys from memory, hook authentication functions, bypass certificate "
            "pinning, and inspect all app behavior. While runtime detection can be bypassed by "
            "determined attackers, its absence enables casual exploitation by less-sophisticated actors."
        ),
        "impact": (
            "Without environment integrity checks, attackers can use rooted/jailbroken devices to "
            "extract credentials, bypass PIN/biometric authentication via Frida, and replay decrypted "
            "API traffic. Mobile malware that requires root to operate gains additional capabilities "
            "to attack unsuspecting apps. Compliance frameworks (PCI DSS, HIPAA) increasingly require "
            "runtime application self-protection (RASP) for sensitive mobile apps."
        ),
        "mitigations": [
            "Implement multi-vector root/jailbreak detection: file checks, package checks, system property checks",
            "Detect Frida and other dynamic instrumentation tools (process names, ports, library presence)",
            "Detect emulators via hardware characteristics (battery, sensors, telephony)",
            "Use Google Play Integrity API (Android) and DeviceCheck/App Attest (iOS) for hardware-attested integrity",
            "Treat detection failures as warnings rather than hard blocks; provide degraded functionality on suspicious devices",
        ],
        "cwe_ids": ["CWE-693"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A digital wallet app has no jailbreak detection. An attacker installs the app on a "
            "jailbroken device, uses Frida to hook the PIN verification function and force it to "
            "always return success, then uses the wallet's payment functionality without ever knowing "
            "the original user's PIN."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["jailbreak-detection", "root-detection", "rasp", "mobile"],
    },
    {
        "slug": "mobile-firebase-misconfig",
        "title": "Firebase Database Public Read/Write Misconfiguration",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Firebase Realtime Database and Firestore offer real-time NoSQL storage commonly used by "
            "mobile apps. The default 'test mode' security rules allow public read/write — explicitly "
            "warning that they should be changed before production. Despite the warning, many apps "
            "ship with these permissive rules in production, exposing the entire database to anyone "
            "who can find the Firebase project URL (typically extractable from the APK via google-services.json). "
            "Tools like Firebase Scanner enumerate misconfigured projects automatically."
        ),
        "impact": (
            "Public Firebase databases expose all stored user data: profiles, messages, location history, "
            "photos, and authentication artifacts. Public-write databases enable mass tampering, "
            "deletion, or insertion of malicious content visible to all users. The 2018 Appthority "
            "study found 113 GB of data exposed across 2,300 misconfigured Firebase databases used by "
            "popular mobile apps."
        ),
        "mitigations": [
            "Define strict Firebase security rules requiring authentication and ownership checks",
            "Test rules using Firebase Rules Playground before deploying",
            "Audit existing apps for Firebase URLs and check rules: curl https://PROJECT.firebaseio.com/.json",
            "Use Firebase Authentication and reference auth.uid in security rules for ownership checks",
            "Enable Firebase Security Rules monitoring and alerting on unusually open rules",
        ],
        "cwe_ids": ["CWE-284", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A startup's mobile app uses Firebase Realtime Database with default test-mode rules. A "
            "researcher extracts the Firebase URL from the APK's google-services.json, requests "
            "https://PROJECT.firebaseio.com/.json, and downloads the entire database — 800,000 user "
            "records including hashed passwords, emails, and internal admin notes."
        ),
        "references": [
            "https://firebase.google.com/docs/database/security",
        ],
        "tags": ["firebase", "misconfiguration", "mobile", "data-exposure"],
    },
    {
        "slug": "mobile-debug-logs-production",
        "title": "Debug Logging Enabled in Production Builds",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Production mobile apps that retain debug logging output sensitive data — API requests/responses, "
            "authentication tokens, decryption results, internal state — to logcat (Android) or Console (iOS). "
            "Pre-Android 4.1, logcat was readable by any app with READ_LOGS permission; modern Android "
            "restricts this but logs are still accessible via ADB on developer-mode devices, in crash "
            "reports collected by analytics SDKs, and in device backups. Log statements committed during "
            "development are commonly forgotten in release builds."
        ),
        "impact": (
            "Sensitive log data enables credential extraction during forensic analysis, debug-build "
            "support investigations, and crash report harvesting. Authentication tokens logged to file "
            "may persist in backups long after the user has logged out. Third-party crash reporting "
            "SDKs (Crashlytics, Sentry) that capture log buffers can inadvertently transmit credentials "
            "to vendor servers."
        ),
        "mitigations": [
            "Strip debug logging from release builds using ProGuard/R8 rules or build flavors",
            "Use a logging library that disables verbose/debug output in release configurations (Timber)",
            "Never log sensitive data even in debug builds; use placeholder strings",
            "Configure crash reporting SDKs to scrub logs before transmission",
            "Audit code for Log.d, NSLog, print() calls that may include sensitive variables",
        ],
        "cwe_ids": ["CWE-532", "CWE-200"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A production banking app contains: Log.d('API', 'Request: ' + request.toString() + ' Response: ' + response.toString()). "
            "The response includes the user's session JWT. On a developer-mode device, an attacker "
            "running adb logcat captures the JWT and uses it from a desktop to access the user's account."
        ),
        "references": [
            "https://developer.android.com/reference/android/util/Log",
        ],
        "tags": ["logging", "debug", "production", "mobile", "android", "ios"],
    },
    {
        "slug": "mobile-task-hijacking",
        "title": "Android Task Hijacking (StrandHogg)",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android task hijacking, popularized as StrandHogg, exploits Android's task and back-stack "
            "management. A malicious app can declare its activity with taskAffinity=\"com.target.app\" "
            "and android:allowTaskReparenting=\"true\" — making Android place the malicious activity "
            "in the target app's task. When the user launches the legitimate app, the malicious "
            "activity appears instead, perfectly mimicking the target app and capturing any input "
            "(credentials, PINs). The user has no visual indication they're interacting with malware."
        ),
        "impact": (
            "Task hijacking enables undetectable phishing in mobile contexts: the user opens their "
            "banking app from the launcher and sees a perfect-looking login screen — actually rendered "
            "by the malicious app. Captured credentials are exfiltrated, then the user is forwarded to "
            "the real app to avoid suspicion. Variants include StrandHogg 2.0 (CVE-2020-0096) which "
            "doesn't require any manifest declarations and was patched by Google in May 2020."
        ),
        "mitigations": [
            "Set android:taskAffinity=\"\" on the app's launcher activity to prevent task reparenting",
            "Set android:launchMode=\"singleTask\" combined with taskAffinity to maintain task isolation",
            "Apply Android security patches; ensure devices run May 2020 or later for StrandHogg 2 mitigation",
            "Implement runtime detection of task hijacking by checking the activity stack on resume",
            "Use FLAG_ACTIVITY_NEW_TASK with explicit component for sensitive operations",
        ],
        "cwe_ids": ["CWE-1021", "CWE-290"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2020-0096"],
        "scenario": (
            "A malicious app on a user's device declares taskAffinity=\"com.bank.app\". When the user "
            "taps the bank app icon, Android brings the malicious app's fake login activity to the "
            "foreground (it's in the bank app's task). The user enters credentials into the fake screen, "
            "the malware forwards them to the attacker, then exits — the real bank app appears next "
            "and the user sees their actual logged-out screen."
        ),
        "references": [
            "https://promon.co/security-news/strandhogg/",
        ],
        "tags": ["task-hijacking", "strandhogg", "android", "phishing", "mobile"],
    },
    {
        "slug": "mobile-fingerprint-cryptoobject-missing",
        "title": "Biometric Auth Without CryptoObject Binding",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Android's BiometricPrompt and iOS's LocalAuthentication both support binding a biometric "
            "authentication event to a hardware-backed cryptographic key operation. Apps that simply "
            "call .authenticate() and check a boolean callback without performing any cryptographic "
            "operation in the secure hardware are vulnerable to bypass — the boolean result can be "
            "intercepted with Frida, or the relevant callback invoked manually. The secure pattern "
            "uses BiometricPrompt.CryptoObject (Android) or LAContext + SecKeyCreateSignature (iOS) "
            "to sign or decrypt data using a key that requires biometric unlock."
        ),
        "impact": (
            "Insecure biometric implementations are bypassable in seconds on rooted/jailbroken devices "
            "with public Frida scripts. Banking, payment, and password manager apps relying on the "
            "boolean callback pattern are exposed. The user's biometric becomes purely cosmetic — "
            "providing zero actual security against compromised devices."
        ),
        "mitigations": [
            "Use BiometricPrompt.CryptoObject with a Keystore key that requires user authentication",
            "On iOS, generate keys with kSecAccessControlBiometryAny / kSecAccessControlBiometryCurrentSet",
            "Perform a cryptographic operation (sign, encrypt, decrypt) within the biometric callback",
            "Verify the cryptographic result server-side before granting access to sensitive operations",
            "Test biometric implementation with Frida hooks to verify callback bypasses fail",
        ],
        "cwe_ids": ["CWE-287", "CWE-603"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A password manager calls BiometricPrompt.authenticate() and on success calls openVault(). "
            "An attacker on a rooted device hooks the AuthenticationCallback.onAuthenticationSucceeded "
            "method with Frida and invokes it directly — the openVault() function runs without any "
            "actual fingerprint scan. All stored passwords are decrypted and exfiltrated."
        ),
        "references": [
            "https://developer.android.com/training/sign-in/biometric-auth",
        ],
        "tags": ["biometric", "cryptoobject", "android", "ios", "mobile"],
    },
    {
        "slug": "mobile-touch-id-bypass",
        "title": "iOS Touch ID / Face ID Local Authentication Bypass",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["iOS"],
        "description": (
            "iOS apps using LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics) without "
            "binding to a Secure Enclave key operation are bypassable. The boolean success callback "
            "can be intercepted via Frida or Objection. The proper implementation uses SecKeyCreateSignature "
            "with a key generated with kSecAttrAccessControl set to .biometryCurrentSet or .biometryAny — "
            "ensuring the cryptographic operation cannot succeed without actual biometric verification "
            "performed by the Secure Enclave."
        ),
        "impact": (
            "Insecure Touch ID/Face ID checks can be bypassed in 30 seconds on a jailbroken device. "
            "Banking apps, password vaults, and document storage apps using only the boolean result "
            "are not actually protected by biometrics — only by the absence of jailbroken devices "
            "in the typical user base. Determined attackers (forensics, malware on jailbroken devices) "
            "can trivially defeat the protection."
        ),
        "mitigations": [
            "Generate keys with SecAccessControl set to .biometryCurrentSet for biometric-bound operations",
            "Perform a cryptographic operation (signature, encryption) that requires the biometric-protected key",
            "Verify the cryptographic proof server-side before granting access to sensitive data",
            "Detect jailbroken devices and apply additional protections or block the app",
            "Test bypass attempts with Objection: ios biometrics bypass",
        ],
        "cwe_ids": ["CWE-287"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An iOS document vault app uses LAContext.evaluatePolicy() and on success calls loadDocuments(). "
            "An attacker on a jailbroken device runs: objection -g com.docs.app explore, then "
            "ios biometrics bypass. The callback succeeds without any biometric verification, and "
            "the attacker browses all stored documents."
        ),
        "references": [
            "https://developer.apple.com/documentation/localauthentication/lacontext",
        ],
        "tags": ["touch-id", "face-id", "biometric", "ios", "mobile"],
    },
    {
        "slug": "mobile-android-keystore-misuse",
        "title": "Android Keystore Misuse (Software-Backed When Hardware Available)",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android"],
        "description": (
            "Android Keystore can use either hardware-backed (TEE/StrongBox) or software-backed key "
            "storage. Hardware-backed keys cannot be extracted from the device, while software-backed "
            "keys are stored in the encrypted KeyStore file but can theoretically be extracted on "
            "rooted devices. Apps that don't check KeyInfo.isInsideSecureHardware() may unknowingly "
            "use software-backed storage on devices that support hardware. Additionally, keys without "
            "user authentication binding (setUserAuthenticationRequired) can be used by any malware "
            "with the same UID."
        ),
        "impact": (
            "Software-backed keys on rooted/compromised devices can be extracted offline, enabling "
            "decryption of all data encrypted with those keys. Keys without user authentication binding "
            "can be used silently by other code paths in the same app — including malicious code "
            "introduced via supply chain compromise. Cryptographic protections become significantly "
            "weaker than the developer assumed."
        ),
        "mitigations": [
            "Check KeyInfo.isInsideSecureHardware() and SecurityLevel after key generation; warn or refuse on insecure devices",
            "Set setUserAuthenticationRequired(true) for keys protecting sensitive operations",
            "Use setIsStrongBoxBacked(true) on Android 9+ devices for additional StrongBox protection",
            "Regenerate keys if hardware-backed storage becomes available after OS update",
            "Document the security level required and degrade functionality gracefully on weak devices",
        ],
        "cwe_ids": ["CWE-321", "CWE-922"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An app generates an AES key for encrypting local secrets without checking hardware backing. "
            "On a low-end device without TEE support, the key is software-backed. An attacker who roots "
            "the device extracts the encrypted key file from /data/misc/keystore, brute-forces the "
            "user's lockscreen PIN to derive the encryption KEK, and decrypts all stored secrets."
        ),
        "references": [
            "https://developer.android.com/training/articles/keystore",
        ],
        "tags": ["keystore", "android", "hardware-backed", "mobile"],
    },
    {
        "slug": "mobile-ios-keychain-misuse",
        "title": "iOS Keychain Misuse (Insecure Accessibility Settings)",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS"],
        "description": (
            "iOS Keychain items can be created with various accessibility settings: kSecAttrAccessibleAlways "
            "(always accessible — least secure), kSecAttrAccessibleAfterFirstUnlock (after first unlock "
            "since boot), kSecAttrAccessibleWhenUnlocked (only when device is unlocked), and "
            "kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly (most secure — requires passcode and not "
            "synced to iCloud Keychain). Items stored with overly permissive accessibility settings "
            "can be extracted from device backups, accessed by background processes, or synced to "
            "iCloud where they may be exposed via Apple ID compromise."
        ),
        "impact": (
            "Insecure keychain accessibility settings expose credentials to backup-based forensic "
            "extraction (kSecAttrAccessibleAlways items appear in iTunes backups and iCloud), background "
            "process access, and Apple ID compromise (synced items follow the user's iCloud account). "
            "The default setting in many apps is also too permissive for the data being stored."
        ),
        "mitigations": [
            "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly for all sensitive credentials",
            "Use kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly for highest-sensitivity data",
            "Add SecAccessControl with biometry requirements for credentials requiring user verification",
            "Audit Keychain queries in the codebase for the accessibility constants used",
            "Test backup behavior to verify sensitive items are excluded from device backups",
        ],
        "cwe_ids": ["CWE-922", "CWE-312"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A messaging app stores OAuth tokens in the iOS Keychain with kSecAttrAccessibleAlways. "
            "The user's encrypted iCloud backup is compromised in a phishing attack against their "
            "Apple ID. The attacker downloads the backup, extracts the keychain database, and recovers "
            "the OAuth tokens — gaining persistent access to the user's messaging account."
        ),
        "references": [
            "https://developer.apple.com/documentation/security/keychain_services/keychain_items/restricting_keychain_item_accessibility",
        ],
        "tags": ["keychain", "ios", "accessibility", "mobile"],
    },
    {
        "slug": "mobile-android-allowing-debug-keys",
        "title": "App Signed with Debug Keys in Production",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android applications must be signed before installation. Debug builds use Android Studio's "
            "auto-generated debug.keystore, which is shared across developers and machines (the keystore "
            "password is publicly known). Production apps signed with debug keys can be impersonated: "
            "any attacker can produce updates with the same signature, enabling malicious updates that "
            "appear legitimate to Android's signature verification. Additionally, debug-signed APKs "
            "have looser security expectations."
        ),
        "impact": (
            "Debug-signed production apps can be replaced or updated by malicious actors who possess "
            "any debug keystore (effectively anyone with Android Studio installed). This enables "
            "supply chain attacks where users install 'updates' from third-party sources that have "
            "valid signatures matching the production app — bypassing Android's signature verification."
        ),
        "mitigations": [
            "Use Google Play App Signing (Play Integrity) for production builds",
            "Generate dedicated production keystores; protect them with strong passwords and HSM where possible",
            "Verify signing config in CI/CD: reject release builds signed with debug.keystore",
            "Audit Play Console signing certificates to ensure production apps use the production key",
            "Use APK Signature Scheme v2/v3/v4 for stronger signature verification on modern Android",
        ],
        "cwe_ids": ["CWE-321", "CWE-345"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A small studio releases their game APK signed with the default debug.keystore (forgotten "
            "in build configuration). An attacker creates a 'modded' version of the game with embedded "
            "malware, signs it with the same publicly-known debug key, and distributes it on third-party "
            "stores. Users who installed the original can install the malicious update without signature "
            "warnings."
        ),
        "references": [
            "https://developer.android.com/studio/publish/app-signing",
        ],
        "tags": ["signing", "debug-keys", "android", "mobile"],
    },
    {
        "slug": "mobile-anti-debug-missing",
        "title": "No Anti-Debugging / Anti-Tampering Protections",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile apps without anti-debugging and anti-tampering protections are easily reverse-engineered "
            "and modified. Standard tools — apktool, jadx, dex2jar, IDA Pro, Ghidra — can decompile, "
            "analyze, and re-sign apps. Without ProGuard/R8 obfuscation, control flow obfuscation, "
            "string encryption, or runtime integrity checks, attackers can: extract API keys and "
            "credentials, understand and patch authentication logic, modify the app to bypass payment "
            "screens, and create modded versions for piracy or fraud."
        ),
        "impact": (
            "Lack of protection accelerates attacks on premium apps (license bypass, IAP fraud), banking "
            "apps (logic understanding for targeted exploitation), and games (cheating, server abuse). "
            "Reverse engineering of one app reveals API contracts that can be abused at scale by automated "
            "tools. Anti-tampering is part of OWASP MASVS Resilience requirements."
        ),
        "mitigations": [
            "Apply ProGuard or R8 with aggressive obfuscation for release builds (Android)",
            "Enable bitcode and use commercial obfuscators for iOS (iXGuard, Promon)",
            "Implement runtime integrity checks: signature verification, debugger detection, root/jailbreak detection",
            "Use control flow obfuscation and string encryption for security-critical code paths",
            "Use Google Play Integrity / Apple App Attest to verify app integrity server-side",
        ],
        "cwe_ids": ["CWE-693"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A subscription-based mobile app has no obfuscation or anti-tampering. A pirate decompiles "
            "the APK with jadx, locates the isPremiumUser() check returning false, modifies it to "
            "return true, repackages and signs the APK, and distributes it via Telegram. Within a "
            "month, 60,000 users install the modded version, costing the developer significant subscription revenue."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["anti-debug", "obfuscation", "tampering", "mobile"],
    },
    {
        "slug": "mobile-sensitive-data-in-screenshots",
        "title": "Sensitive Data Captured in Crash Reports / Screenshots",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Crash reporting SDKs (Crashlytics, Sentry, Bugsnag, Instabug) capture device state including "
            "screenshots, view hierarchies, network requests, and log buffers at the moment of crash. "
            "When the app crashes while displaying sensitive data (account balances, decrypted messages, "
            "credentials), this data is transmitted to the SDK vendor's servers and may be visible to "
            "support engineers, vendor employees, or via vendor data breaches. Many apps don't configure "
            "scrubbing rules for these SDKs."
        ),
        "impact": (
            "Crash reports may contain user PII, authentication tokens, payment details, and other "
            "sensitive data — all sent to third-party services. Vendor breaches expose this data: in "
            "2022, a popular crash reporting service exposure leaked screenshots from thousands of "
            "apps. Even without breaches, vendor employees with debug access may view sensitive customer data."
        ),
        "mitigations": [
            "Configure crash reporting SDK scrubbing rules to redact sensitive fields and tokens",
            "Disable screenshot/replay features in crash reporting for security-sensitive apps",
            "Use FLAG_SECURE on Android and isPasswordEnabled views on iOS to exclude from screenshots",
            "Implement custom crash handlers that filter the report before submission",
            "Avoid logging sensitive data even in debug-only contexts",
        ],
        "cwe_ids": ["CWE-200", "CWE-532"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A banking app crashes while the user is viewing their decrypted account number and balance. "
            "The crash report includes a screenshot uploaded to a crash reporting service. The service's "
            "support tier (vendor employees) has access to crash reports and one rogue employee "
            "harvests screenshots from banking app crashes for targeted fraud."
        ),
        "references": [
            "https://docs.sentry.io/platforms/android/data-management/sensitive-data/",
        ],
        "tags": ["crash-report", "screenshot", "third-party-sdk", "mobile"],
    },
    {
        "slug": "mobile-third-party-sdk-leakage",
        "title": "Third-Party SDK Data Leakage",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile apps frequently bundle 10-50+ third-party SDKs for analytics, advertising, crash "
            "reporting, push notifications, payment processing, and social media integration. Each SDK "
            "executes within the app's process with full app permissions. SDKs may exfiltrate device "
            "identifiers (IMEI, MAC, advertising ID), location data, contacts, installed apps, and "
            "user behavioral data — sometimes contractually allowed but often beyond what the privacy "
            "policy discloses. The app developer is legally responsible for SDK behavior under GDPR/CCPA."
        ),
        "impact": (
            "User privacy violations expose the app developer to GDPR fines (up to 4% of global revenue) "
            "and CCPA penalties. Sensitive corporate data leaked through SDKs in enterprise apps can "
            "violate confidentiality agreements. SDK-embedded malicious code (supply chain attacks like "
            "the SourMint incident in 2020) can directly steal user credentials and financial data."
        ),
        "mitigations": [
            "Audit all bundled SDKs for actual data collection vs. their documentation",
            "Use network monitoring (mitmproxy) to observe SDK traffic patterns",
            "Minimize SDK count; prefer first-party implementations for non-essential features",
            "Pin SDK versions and review SDK changelogs for new data collection features",
            "Implement runtime SDK consent controls so users can opt out of specific data sharing",
        ],
        "cwe_ids": ["CWE-200", "CWE-829"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An e-commerce app bundles a popular ad network SDK that, unknown to the developer, was "
            "compromised in a supply chain attack. The malicious SDK update silently exfiltrates "
            "credit card numbers entered into the app's payment screen via memory scraping. 250,000 "
            "credit cards are stolen before the SDK update is identified and rolled back."
        ),
        "references": [
            "https://www.snyk.io/blog/sourmint-the-malicious-mintegral-sdk/",
        ],
        "tags": ["third-party-sdk", "supply-chain", "privacy", "mobile"],
    },
]
