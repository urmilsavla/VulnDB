MOBILE_EXTENDED_VULNS = [

    # ── Android — Insecure Activity Export ────────────────────────────────────
    {
        "slug": "android-exported-activity",
        "title": "Android Insecure Exported Activity",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android Activities marked with `android:exported=\"true\"` in the manifest (or implicitly "
            "exported via intent-filters) can be launched by any application or ADB command on the device. "
            "When exported Activities handle sensitive operations — authentication, payment processing, "
            "settings modification — without verifying the calling package or requiring authentication, "
            "malicious applications can launch them directly and perform unauthorized actions on behalf "
            "of the user or access protected functionality."
        ),
        "impact": (
            "An exported Activity can be abused to bypass authentication (launching the post-login "
            "Activity directly), trigger privileged operations (initiating payments or data exports), "
            "or access sensitive views (admin panels, debug screens). Combined with deep link handling, "
            "exported Activities can be triggered from browsers and web content on Android."
        ),
        "mitigations": [
            "Set android:exported=false for all Activities not intended for external launch",
            "Add android:permission to exported Activities to restrict which apps can start them",
            "Validate authentication state at the start of every Activity, not just entry points",
            "Verify the calling package identity using getCallingPackage() for sensitive operations",
            "Audit AndroidManifest.xml for unintentionally exported components using QARK or MobSF",
        ],
        "cwe_ids": ["CWE-284", "CWE-926"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A banking app's TransferActivity is exported for deep link support. An attacker installs "
            "a malicious app that fires: `Intent intent = new Intent(); intent.setComponent(new ComponentName('com.bank.app', "
            "'com.bank.app.TransferActivity')); intent.putExtra('amount', 9999); startActivity(intent);` "
            "initiating a transfer without any authentication check."
        ),
        "references": [
            "https://developer.android.com/guide/topics/manifest/activity-element#exported",
        ],
        "tags": ["android", "activity", "exported", "intent", "mobile"],
    },

    # ── Android Broadcast Receiver Abuse ──────────────────────────────────────
    {
        "slug": "android-broadcast-receiver-abuse",
        "title": "Android Insecure Broadcast Receiver",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android"],
        "description": (
            "Android broadcast receivers that are exported without required permissions accept intent "
            "broadcasts from any application. When receivers handle sensitive actions — triggering "
            "logout, initiating sync, modifying settings, or processing payment events — without "
            "verifying the sender's identity, malicious applications can send crafted intents to "
            "trigger these actions. Implicit broadcasts (listening to system-wide actions like "
            "BOOT_COMPLETED) are also abused to run malicious code at boot."
        ),
        "impact": (
            "Insecure broadcast receivers can be exploited to trigger denial of service (force logout), "
            "manipulate application state, inject malicious data into sync operations, or steal "
            "broadcast data intended for the legitimate application. SMS broadcast receivers that "
            "process payment confirmation messages without authentication are particularly dangerous."
        ),
        "mitigations": [
            "Set android:exported=false for receivers not intended for inter-app communication",
            "Use android:permission to restrict which apps can send broadcasts to your receiver",
            "Use LocalBroadcastManager for intra-app communication (not accessible from other apps)",
            "Validate intent data thoroughly before acting on it in any broadcast receiver",
            "Use ordered broadcasts with result codes to prevent tampering with broadcast results",
        ],
        "cwe_ids": ["CWE-925", "CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A wallet app's PaymentReceiver listens for com.walletapp.PAYMENT_RECEIVED broadcasts. "
            "A malicious app sends a crafted broadcast with a spoofed payment confirmation, "
            "causing the wallet app to credit funds to the attacker's account without a real transaction."
        ),
        "references": [
            "https://developer.android.com/guide/topics/manifest/receiver-element",
        ],
        "tags": ["android", "broadcast-receiver", "intent", "mobile", "exported"],
    },

    # ── Android Content Provider SQL Injection ────────────────────────────────
    {
        "slug": "android-content-provider-sqli",
        "title": "Android Content Provider SQL Injection",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android Content Providers expose structured data to other applications via a URI-based "
            "interface similar to SQL. When exported Content Providers construct SQL queries using "
            "caller-supplied selection parameters without parameterized queries, SQL injection is "
            "possible from any application on the device or via ADB. The `selection` and `sortOrder` "
            "parameters of the query() method are common injection points. Since Content Providers "
            "can access sensitive databases (contacts, messages, application data), SQL injection "
            "can lead to data theft."
        ),
        "impact": (
            "Content Provider SQL injection allows any application on the device to query arbitrary "
            "tables in the target application's SQLite database, bypassing the provider's intended "
            "access controls. This can expose all stored user data including credentials, session "
            "tokens, private messages, and financial records."
        ),
        "mitigations": [
            "Use parameterized queries (selectionArgs parameter) for all Content Provider queries",
            "Validate and sanitize selection and sortOrder parameters against an allowlist",
            "Set android:exported=false unless external access is explicitly required",
            "Add android:readPermission and android:writePermission to restrict access",
            "Use SQLiteQueryBuilder.setStrictProjectionMap() to prevent column injection",
        ],
        "cwe_ids": ["CWE-89", "CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A password manager app exposes its Content Provider for backup integrations. "
            "A malicious app queries: `contentResolver.query(PROVIDER_URI, null, '1=1 UNION SELECT password,null,null FROM passwords--', null, null)` "
            "and retrieves all stored passwords through the content provider."
        ),
        "references": [
            "https://developer.android.com/guide/topics/providers/content-provider-creating",
        ],
        "tags": ["android", "content-provider", "sql-injection", "mobile", "sqlite"],
    },

    # ── Android Debug Mode ────────────────────────────────────────────────────
    {
        "slug": "android-debug-mode-production",
        "title": "Android Debug Mode Enabled in Production",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android applications shipped with `android:debuggable=true` in the AndroidManifest.xml "
            "allow any application on the device (or ADB-connected computer) to attach a debugger, "
            "inspect application memory, read/write the application's private data directory, and "
            "bypass security controls. Debuggable apps can have their code paused, inspected, and "
            "modified at runtime. This flag is often set during development and accidentally included "
            "in production release builds."
        ),
        "impact": (
            "On a rooted device or via ADB with developer mode enabled, a debuggable application can "
            "be fully compromised: memory can be dumped to extract encryption keys and credentials, "
            "method return values can be altered to bypass authentication checks, and the private "
            "data directory (/data/data/com.app) is accessible via run-as. SSL pinning and "
            "certificate validation can be bypassed with Frida or JDWP."
        ),
        "mitigations": [
            "Ensure android:debuggable=false in production release builds",
            "Use buildConfigField and buildTypes to set debuggable=false for release variants",
            "Implement build verification checks in CI/CD to reject APKs with debuggable=true",
            "Enable ProGuard/R8 obfuscation in production to increase reverse engineering difficulty",
            "Perform runtime debugger detection as a defense-in-depth measure",
        ],
        "cwe_ids": ["CWE-489", "CWE-94"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A banking app is released with debuggable=true. An attacker installs it on a rooted device, "
            "attaches Frida via JDWP, hooks the `validatePin()` method, and modifies the return value "
            "to always return true — bypassing PIN authentication entirely without needing the real PIN."
        ),
        "references": [
            "https://developer.android.com/guide/topics/manifest/application-element#debug",
        ],
        "tags": ["android", "debug", "production", "mobile", "frida"],
    },

    # ── Android Backup Enabled ────────────────────────────────────────────────
    {
        "slug": "android-backup-enabled",
        "title": "Android Application Backup Enabled",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android"],
        "description": (
            "Android applications with `android:allowBackup=true` (the default before API 31) allow "
            "the application's private data to be backed up via ADB (`adb backup`) or Google Cloud "
            "Backup. An attacker with physical access to an unlocked device or a signed-in Google "
            "account can extract the entire application data directory including databases, shared "
            "preferences, and cached tokens. Backup can also be used for cloning app state to another "
            "device, bypassing session controls that rely on device binding."
        ),
        "impact": (
            "ADB backup extraction retrieves SQLite databases containing credentials, authentication "
            "tokens, private messages, and cached API responses. On rooted devices or via Google Cloud "
            "Backup, this data is accessible without physical device access. Restoring a backup to a "
            "new device can clone sessions and bypass device-trust security controls."
        ),
        "mitigations": [
            "Set android:allowBackup=false for applications handling sensitive data",
            "If backup is required, implement BackupAgent with excludeFromBackup for sensitive files",
            "Use EncryptedSharedPreferences and encrypted SQLCipher databases for sensitive local storage",
            "Implement device binding that detects when a session is restored on a new device",
            "Audit backup behavior with: adb backup -apk -shared com.your.app",
        ],
        "cwe_ids": ["CWE-312", "CWE-200"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A healthcare app stores patient records in a SQLite database without encryption. "
            "The app has allowBackup=true. An attacker with physical access to a patient's phone "
            "runs `adb backup -apk com.healthcare.app` and extracts the full medical record database "
            "including diagnoses, prescriptions, and insurance numbers."
        ),
        "references": [
            "https://developer.android.com/guide/topics/manifest/application-element#allowbackup",
        ],
        "tags": ["android", "backup", "adb", "mobile", "data-exposure"],
    },

    # ── Android SharedPreferences Exposure ────────────────────────────────────
    {
        "slug": "android-insecure-sharedprefs",
        "title": "Android Insecure Data in SharedPreferences",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android"],
        "description": (
            "Android SharedPreferences stores key-value pairs in XML files under the application's "
            "private data directory. While nominally private, these files are accessible on rooted "
            "devices, via ADB backup, and by malicious apps with root access. Storing sensitive data "
            "— authentication tokens, user credentials, session cookies, PII, API keys — in "
            "SharedPreferences in plaintext is a common anti-pattern. The MODE_WORLD_READABLE mode "
            "(deprecated) made these files publicly readable to all apps."
        ),
        "impact": (
            "Sensitive data stored in SharedPreferences can be extracted from rooted devices, "
            "from device backups, from device forensics in law enforcement or physical attack "
            "scenarios. Tokens and credentials extracted from SharedPreferences enable account "
            "takeover without requiring the user's password. Long-lived tokens stored insecurely "
            "may remain valid for months or years."
        ),
        "mitigations": [
            "Use EncryptedSharedPreferences (Jetpack Security library) for all sensitive data",
            "Store authentication tokens in the Android Keystore system with biometric binding",
            "Minimize the lifetime of sensitive data cached locally; prefer server-side session management",
            "Never store passwords, even hashed, in SharedPreferences",
            "Audit SharedPreferences usage with static analysis tools (MobSF, QARK)",
        ],
        "cwe_ids": ["CWE-312", "CWE-200"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A social media app stores the OAuth refresh token in SharedPreferences as: "
            "`prefs.edit().putString('refresh_token', token).apply()`. On a rooted device, "
            "an attacker reads /data/data/com.social.app/shared_prefs/credentials.xml, "
            "extracts the refresh token, and exchanges it for a new access token — gaining "
            "persistent account access."
        ),
        "references": [
            "https://developer.android.com/topic/security/data",
        ],
        "tags": ["android", "sharedpreferences", "storage", "mobile", "plaintext"],
    },

    # ── iOS NSUserDefaults Exposure ────────────────────────────────────────────
    {
        "slug": "ios-nsuserdefaults-sensitive-data",
        "title": "iOS Sensitive Data in NSUserDefaults / UserDefaults",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS"],
        "description": (
            "NSUserDefaults (UserDefaults in Swift) is iOS's simple key-value persistence mechanism, "
            "storing data in a plist file under the app's container. This storage is unencrypted and "
            "accessible to: other apps in the same App Group (intentional sharing), iTunes/iCloud "
            "backups (unless excluded), and forensic tools on jailbroken devices or in data breach "
            "scenarios. Applications that store authentication tokens, session data, user credentials, "
            "or PII in UserDefaults are vulnerable to data exposure."
        ),
        "impact": (
            "UserDefaults data is included in iTunes and iCloud backups by default. An attacker with "
            "access to a user's iCloud account, a backup file, or a jailbroken device can extract "
            "all UserDefaults plist data. Authentication tokens extracted from UserDefaults enable "
            "account takeover. This also violates Apple App Store Review Guidelines and potential "
            "regulatory requirements (GDPR, HIPAA)."
        ),
        "mitigations": [
            "Store sensitive data exclusively in the iOS Keychain, which is hardware-backed and encrypted",
            "Mark data that must persist locally with the appropriate Keychain access group and accessibility",
            "Use NSURLSessionConfiguration.ephemeral to avoid caching sensitive network responses",
            "Exclude sensitive data from iCloud backup using the NSURLIsExcludedFromBackupKey attribute",
            "Audit UserDefaults keys for sensitive content using static analysis and runtime inspection",
        ],
        "cwe_ids": ["CWE-312", "CWE-200"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An iOS banking app stores the session JWT in: `UserDefaults.standard.set(token, forKey: 'session_token')`. "
            "An attacker with access to the victim's iCloud backup uses a forensic tool to extract the "
            "app's plist file and finds the JWT, using it to access the victim's account from a "
            "different device."
        ),
        "references": [
            "https://developer.apple.com/documentation/security/keychain_services",
        ],
        "tags": ["ios", "nsuserdefaults", "storage", "mobile", "keychain"],
    },

    # ── iOS URL Scheme Hijacking ──────────────────────────────────────────────
    {
        "slug": "ios-url-scheme-hijacking",
        "title": "iOS Custom URL Scheme Hijacking",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["iOS"],
        "description": (
            "iOS custom URL schemes (e.g., myapp://) are not globally unique — any application can "
            "register the same scheme. When multiple apps register the same scheme, iOS may invoke "
            "any of them (typically the first installed or non-deterministically). A malicious app "
            "that registers the same custom URL scheme as a legitimate app can hijack OAuth redirects, "
            "deep link payloads, and inter-app communication flows. This is particularly dangerous "
            "for OAuth 2.0 flows that use custom schemes as redirect URIs."
        ),
        "impact": (
            "URL scheme hijacking allows a malicious app to intercept OAuth authorization codes "
            "delivered to the legitimate app, achieving account takeover. Other inter-app communication "
            "payloads — file paths, commands, session tokens — can also be hijacked. This attack "
            "requires the malicious app to be installed on the device, which can occur through "
            "MDM push in enterprise environments or App Store policy bypass."
        ),
        "mitigations": [
            "Use Universal Links (HTTPS-based deep links) instead of custom URL schemes for OAuth redirects",
            "Implement PKCE in OAuth flows so intercepted authorization codes cannot be exchanged",
            "Validate incoming URL scheme payloads have expected structure and include CSRF state tokens",
            "Register unique, brand-specific URL schemes to reduce collision probability",
            "Prefer ASWebAuthenticationSession for OAuth flows, which prevents scheme hijacking",
        ],
        "cwe_ids": ["CWE-939", "CWE-287"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A social login app uses myapp://oauth/callback as the OAuth redirect URI. A malicious "
            "app on the same device registers the myapp:// scheme. When the user logs in, iOS delivers "
            "the authorization code to the malicious app instead of the legitimate one. The malicious "
            "app exchanges the code for tokens and gains full account access."
        ),
        "references": [
            "https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app",
        ],
        "tags": ["ios", "url-scheme", "oauth", "hijacking", "mobile"],
    },

    # ── iOS Binary Protections ────────────────────────────────────────────────
    {
        "slug": "ios-missing-binary-protections",
        "title": "iOS Missing Binary Protections (PIE, Stack Canary, ARC)",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS"],
        "description": (
            "iOS binary security features provide defense-in-depth against memory corruption exploitation. "
            "Position-Independent Executable (PIE) enables ASLR to randomize the binary's load address. "
            "Stack canaries detect stack buffer overflows before return address hijacking. Automatic "
            "Reference Counting (ARC) reduces use-after-free vulnerabilities. When these protections "
            "are absent — often in legacy codebases or third-party SDKs — memory corruption vulnerabilities "
            "become significantly easier to exploit on jailbroken devices."
        ),
        "impact": (
            "Missing binary protections lower the bar for exploitation of memory corruption vulnerabilities. "
            "Without PIE, code execution payloads can use fixed addresses. Without stack canaries, "
            "simple stack overflows can redirect execution flow. Applications without these protections "
            "are more vulnerable to exploitation via malicious inputs, particularly in "
            "native C/C++ code within the app or included SDKs."
        ),
        "mitigations": [
            "Compile all targets with -fPIE and link with -pie flags (default in modern Xcode)",
            "Ensure stack protection is enabled: -fstack-protector-all in compiler flags",
            "Use ARC (Automatic Reference Counting) for all Objective-C and Swift code",
            "Audit third-party SDKs using otool -hv to verify PIE and stack canary flags",
            "Enable App Sandbox and use latest Xcode with default security compile settings",
        ],
        "cwe_ids": ["CWE-119", "CWE-693"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A mobile game uses a legacy C++ network library compiled without PIE. Security researchers "
            "discover a buffer overflow in the protocol parser. Without ASLR randomization (no PIE), "
            "the exploit uses hardcoded ROP gadget addresses, achieving code execution on "
            "jailbroken devices that have the game installed."
        ),
        "references": [
            "https://developer.apple.com/documentation/security",
        ],
        "tags": ["ios", "binary-protection", "pie", "aslr", "stack-canary", "mobile"],
    },

    # ── Mobile SSL Pinning Bypass ─────────────────────────────────────────────
    {
        "slug": "mobile-ssl-pinning-bypass",
        "title": "Mobile SSL Certificate Pinning Bypass",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "SSL certificate pinning binds a mobile application to specific server certificates or "
            "public keys, preventing traffic interception even when a user-trusted CA certificate is "
            "installed. However, pinning implementations can often be bypassed using dynamic "
            "instrumentation (Frida, Objection), patched APKs with pinning code removed, or framework-level "
            "hooks. Weak pinning that validates only the leaf certificate (vs. public key) is "
            "particularly brittle. Apps that rely solely on pinning without defense-in-depth security "
            "are completely exposed when pinning is bypassed."
        ),
        "impact": (
            "When SSL pinning is bypassed, an attacker with a MITM position can intercept and modify "
            "all encrypted API traffic — stealing credentials, session tokens, and sensitive data, "
            "and injecting malicious responses. This fully compromises the security of the mobile-server "
            "communication channel and negates TLS protections."
        ),
        "mitigations": [
            "Implement public key pinning (not certificate pinning) to survive certificate rotation",
            "Use multiple pinned keys (primary + backup) to enable rotation without app update",
            "Combine pinning with runtime integrity checks (anti-debug, anti-tamper, root detection)",
            "Implement certificate transparency monitoring to detect unauthorized certificate issuance",
            "Use OkHttp CertificatePinner on Android and TrustKit on iOS for robust pinning",
        ],
        "cwe_ids": ["CWE-295", "CWE-345"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A penetration tester uses Objection to bypass SSL pinning in a banking app: "
            "`objection -g com.bank.app explore` then `ios sslpinning disable`. All API calls "
            "are now visible in Burp Suite including the session token in every request header, "
            "which the tester uses to access the account API from a desktop."
        ),
        "references": [
            "https://owasp.org/www-project-mobile-app-security/",
        ],
        "tags": ["ssl-pinning", "mitm", "mobile", "android", "ios", "frida"],
    },

    # ── Mobile Root/Jailbreak Detection Bypass ────────────────────────────────
    {
        "slug": "mobile-root-jailbreak-bypass",
        "title": "Root / Jailbreak Detection Bypass",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Many mobile applications implement root (Android) and jailbreak (iOS) detection to "
            "prevent operation in compromised environments. Common detection techniques check for "
            "the presence of Cydia/Magisk, su binaries, suspicious mount points, or build tags. "
            "These checks are routinely bypassed using Frida hooks, Magisk modules (MagiskHide), "
            "Shadowroot/Liberty Lite on iOS, or patched APKs where detection code is removed. "
            "Applications that treat detection as a complete security control rather than a "
            "speed bump are over-reliant on this mechanism."
        ),
        "impact": (
            "On a rooted/jailbroken device, an attacker can: dump application memory and extract "
            "keys/tokens, bypass authentication checks via method hooking, access the app's private "
            "file storage, perform dynamic analysis with full privileges, and extract and reverse "
            "engineer proprietary algorithms. Root/JB bypass enables all subsequent attacks that "
            "require privileged device access."
        ),
        "mitigations": [
            "Implement root/jailbreak detection as defense-in-depth, not a primary security control",
            "Use multiple detection vectors with server-side enforcement; don't rely solely on client-side checks",
            "Implement app integrity verification using Google Play Integrity API or DeviceCheck (iOS)",
            "Use hardware-backed key storage (Keystore/Secure Enclave) that resists extraction even on rooted devices",
            "Apply anti-tampering protections (DexGuard, iXGuard) to resist patched APK distribution",
        ],
        "cwe_ids": ["CWE-693", "CWE-602"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A mobile payment app blocks rooted devices. An attacker installs Magisk with Zygisk and "
            "uses the MagiskHide module to hide root from the app's detection. The app runs normally "
            "and the attacker uses Frida to hook the payment authorization method, skipping the PIN "
            "check and authorizing transactions without authentication."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["jailbreak", "root", "bypass", "mobile", "android", "ios"],
    },

    # ── Mobile Clipboard Exposure ─────────────────────────────────────────────
    {
        "slug": "mobile-clipboard-exposure",
        "title": "Sensitive Data Exposed via Device Clipboard",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile applications that use the system clipboard for sensitive data — copying passwords, "
            "authentication tokens, one-time codes, credit card numbers, or encryption keys — expose "
            "this data to any background application that monitors clipboard content. Android apps "
            "with the READ_CLIPBOARD permission (or background apps on pre-Android 10 versions) can "
            "silently read clipboard content. iOS displays a notification when clipboard is accessed "
            "in iOS 14+ but the data is still readable. Password managers that copy passwords to "
            "clipboard without auto-clearing are particularly affected."
        ),
        "impact": (
            "Clipboard sniffing malware silently harvests passwords, OTPs, and credentials copied "
            "by users. Banking apps that encourage users to copy account numbers or one-time codes "
            "are high-value targets. TikTok and LinkedIn were found reading clipboard content "
            "unnecessarily in 2020 (iOS 14 clipboard privacy indicator disclosure). Persistent "
            "clipboard access provides a passive credential harvesting channel."
        ),
        "mitigations": [
            "Avoid placing sensitive data on the clipboard; use secure input fields or direct-fill APIs",
            "Auto-clear clipboard content after a short timeout (30-60 seconds) when copying sensitive data",
            "Use Android ClipboardManager with ClipData and clear via setPrimaryClip(ClipData.newPlainText('', ''))",
            "On iOS 16+, use UIPasteboard.withUniqueName() for temporary, sandboxed clipboard usage",
            "Inform users when sensitive content is copied and provide clear instructions to clear clipboard",
        ],
        "cwe_ids": ["CWE-312", "CWE-200"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A password manager copies vault passwords to clipboard for auto-fill convenience. "
            "A malicious keyboard app on Android accesses ClipboardManager via ContentResolver "
            "and silently logs every clipboard entry, building a database of all passwords the "
            "user copies from their password manager over time."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["clipboard", "mobile", "android", "ios", "credential-exposure"],
    },

    # ── Mobile Screenshot in App Switcher ─────────────────────────────────────
    {
        "slug": "mobile-screenshot-app-switcher",
        "title": "Sensitive Data in App Switcher Screenshots",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "When users press the home button or switch apps, iOS and Android capture a screenshot "
            "of the current app state to display as a preview in the app switcher. Applications "
            "that display sensitive information — banking balances, medical records, messages, "
            "passwords — without implementing screen privacy controls will have this data captured "
            "in the screenshot and stored on disk. These screenshots can be accessed by "
            "forensic tools, via iCloud/Google backups, or by other apps in certain rooted/jailbroken "
            "device scenarios."
        ),
        "impact": (
            "App switcher screenshots expose sensitive content to shoulder surfing and to forensic "
            "analysis. On jailbroken iOS devices, app screenshots are accessible in "
            "Library/Caches/Snapshots. On Android, task recents snapshots may be accessible to "
            "privileged apps. iCloud and Google backups may include these screenshots, extending "
            "their lifetime beyond the device itself."
        ),
        "mitigations": [
            "On iOS: set the privacy screen in applicationWillResignActive/sceneWillResignActive",
            "On Android: add FLAG_SECURE (WindowManager.LayoutParams.FLAG_SECURE) to the window",
            "Display a blurred overlay or logo screen when the app transitions to background",
            "Implement the privacy screen on all Activities/ViewControllers that display sensitive data",
            "Test background behavior by pressing the home button while sensitive data is displayed",
        ],
        "cwe_ids": ["CWE-200", "CWE-312"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A banking app displays the account balance and recent transactions without FLAG_SECURE. "
            "A user's partner takes the phone and swipes through the app switcher, seeing the full "
            "account balance screenshot. On a jailbroken device, a forensic tool later extracts "
            "all app snapshots including those containing transaction history."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["screenshot", "app-switcher", "mobile", "android", "ios", "privacy"],
    },

    # ── Mobile Insecure Push Notifications ────────────────────────────────────
    {
        "slug": "mobile-insecure-push-notifications",
        "title": "Sensitive Data in Push Notification Payload",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile push notifications (APNs for iOS, FCM for Android) can include payload data that "
            "appears in the notification banner and lock screen. When sensitive data — OTPs, "
            "transaction details, personal messages, medical alerts — is included in the notification "
            "payload rather than the notification data being fetched locally by the app, it is "
            "transmitted through third-party push infrastructure and displayed on lock screens "
            "visible to anyone with physical access to the device."
        ),
        "impact": (
            "Sensitive push notification content is visible on the lock screen without authentication, "
            "readable by any person with physical access. OTPs in notifications are intercepted by "
            "SIM swap attackers. Transaction details in notifications may leak account activity to "
            "unauthorized observers. Push notification payloads are also logged by Apple/Google "
            "infrastructure, creating additional data exposure vectors."
        ),
        "mitigations": [
            "Send only opaque, non-sensitive identifiers in push notification payloads (notification IDs)",
            "Use Notification Service Extensions (iOS) / Firebase Data Messages to fetch content after auth",
            "Implement notification content hiding when the device is locked in notification settings",
            "Encrypt sensitive payload data with app-specific keys that only the app can decrypt",
            "Avoid sending OTPs via push notification; use in-app delivery after authentication",
        ],
        "cwe_ids": ["CWE-312", "CWE-200"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A banking app sends: `{alert: 'Transaction approved: $500 to John Smith at Wells Fargo', "
            "balance: '$12,340'}` in the push notification payload. This content appears on the lock "
            "screen. Anyone physically near the phone — or watching a shoulder surfing video — can "
            "see the victim's transaction and account balance."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["push-notification", "mobile", "android", "ios", "data-exposure"],
    },

    # ── Android Dynamic Code Loading ──────────────────────────────────────────
    {
        "slug": "android-dynamic-code-loading",
        "title": "Android Insecure Dynamic Code Loading",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android"],
        "description": (
            "Android applications that load external DEX files, JAR files, or native libraries "
            "from untrusted locations (SD card, world-writable directories, remote URLs) are "
            "vulnerable to code injection. The DexClassLoader API allows loading code from arbitrary "
            "file paths, and if the source path is writable by other apps or accessible to MITM "
            "attackers, malicious code can be injected into the application's process. "
            "Plugin architectures and hot-code-push features commonly introduce this vulnerability."
        ),
        "impact": (
            "Successful dynamic code injection executes attacker-controlled code within the "
            "application's security context, with access to all of the app's data, permissions, "
            "and resources. This completely bypasses Google Play Protect scanning as the malicious "
            "code is not present in the original APK. Remote code update features that don't "
            "validate code integrity are particularly high-risk."
        ),
        "mitigations": [
            "Never load code from external storage (SD card) or non-application private directories",
            "Verify cryptographic signatures on all dynamically loaded code before execution",
            "Use app bundles and Play Feature Delivery instead of custom plugin loading mechanisms",
            "Disable remote code update features that bypass Google Play integrity checks",
            "Scan loaded DEX files using file integrity hashes verified against a pinned server response",
        ],
        "cwe_ids": ["CWE-494", "CWE-829"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A mobile app downloads plugin DEX files to /sdcard/plugins/ and loads them with DexClassLoader. "
            "A malicious app on the same device (with WRITE_EXTERNAL_STORAGE permission) replaces "
            "the plugin DEX with a malicious one. The next time the app loads the plugin, the "
            "malicious code executes with the banking app's permissions, exfiltrating credentials."
        ),
        "references": [
            "https://developer.android.com/reference/dalvik/system/DexClassLoader",
        ],
        "tags": ["android", "dynamic-code", "code-injection", "dex", "mobile"],
    },

    # ── Mobile Reverse Engineering ─────────────────────────────────────────────
    {
        "slug": "mobile-hardcoded-credentials",
        "title": "Hardcoded Credentials and API Keys in Mobile Binaries",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile applications frequently contain hardcoded credentials, API keys, encryption keys, "
            "and backend URLs embedded in the compiled binary or resource files. These can be "
            "extracted using decompilation tools (jadx, apktool for Android; Hopper, Ghidra for iOS), "
            "string extraction utilities, or static analysis frameworks. AWS keys, Stripe keys, "
            "hardcoded admin passwords, and internal API endpoints are commonly found in production "
            "mobile apps through binary analysis."
        ),
        "impact": (
            "Hardcoded API keys with production access levels can be extracted by any user who "
            "downloads the app. Hardcoded AWS credentials have led to account-level cloud compromise. "
            "Hardcoded encryption keys reduce the security of any local data encryption to zero. "
            "Hardcoded admin credentials enable direct backend access. Unlike server-side secrets, "
            "mobile binary secrets cannot be changed without releasing a new app version."
        ),
        "mitigations": [
            "Never hardcode secrets in mobile application code or resources",
            "Fetch API keys dynamically from a secure backend endpoint after authentication",
            "Use platform key management (Android Keystore, iOS Secure Enclave) for cryptographic keys",
            "Obfuscate strings using tools like ProGuard/R8 (Android) or LLVM obfuscation (iOS) as defense-in-depth",
            "Scan APK/IPA files for secrets in CI/CD using tools like MobSF, semgrep-mobile, or GitGuardian",
        ],
        "cwe_ids": ["CWE-798", "CWE-321"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A researcher runs jadx on a popular food delivery APK and finds: "
            "`private static final String STRIPE_KEY = 'sk_live_REAL_KEY_HERE'` in the payment module. "
            "The key has full Stripe API access. The researcher reports it; the company had to "
            "rotate the key and notify 50,000 merchants about the potential exposure."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["hardcoded-credentials", "mobile", "android", "ios", "reverse-engineering", "api-key"],
    },

    # ── React Native Bundle Tampering ────────────────────────────────────────
    {
        "slug": "react-native-bundle-tampering",
        "title": "React Native JavaScript Bundle Tampering",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "iOS", "React Native"],
        "description": (
            "React Native applications bundle JavaScript code that is loaded and executed at runtime. "
            "The bundled JavaScript (index.android.bundle or main.jsbundle) is often stored in an "
            "accessible location and may not be integrity-checked. On Android, the bundle is typically "
            "in the APK's assets or downloaded remotely via OTA update mechanisms (CodePush). "
            "An attacker can extract, modify, and repackage the JS bundle to bypass client-side "
            "security checks, extract hardcoded secrets, or inject malicious logic. Remote bundle "
            "updates without integrity verification are particularly vulnerable."
        ),
        "impact": (
            "JS bundle modification allows bypassing client-side authentication checks, modifying "
            "API call parameters (price, quantity, recipient), extracting hardcoded secrets from "
            "JavaScript source, and injecting analytics/tracking code. OTA update mechanisms "
            "without server-side signing allow MITM replacement of the entire application logic "
            "without going through app store review."
        ),
        "mitigations": [
            "Enable JavaScript bundle encryption using Hermes bytecode compilation",
            "Implement bundle integrity verification using cryptographic hashes validated server-side",
            "Sign OTA update bundles and verify signatures before loading new bundles",
            "Obfuscate JavaScript bundle contents using tools like metro-obfuscator or javascript-obfuscator",
            "Avoid storing sensitive logic exclusively in JavaScript; validate critical operations server-side",
        ],
        "cwe_ids": ["CWE-494", "CWE-346"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A fintech React Native app uses CodePush for OTA updates without bundle signing. "
            "An attacker performs a MITM attack on the update check endpoint, serving a modified "
            "bundle that changes the transfer confirmation flow to auto-confirm any amount "
            "without displaying a verification step to the user."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["react-native", "bundle", "tampering", "mobile", "ota-update"],
    },

    # ── Mobile Biometric Authentication Bypass ────────────────────────────────
    {
        "slug": "mobile-biometric-bypass",
        "title": "Biometric Authentication Bypass",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Mobile biometric authentication (fingerprint, Face ID) is only as secure as the "
            "cryptographic binding between the biometric authentication event and the sensitive "
            "operation being authorized. Implementations that perform local biometric checks "
            "and then proceed to sensitive operations without cryptographic proof of the "
            "authentication event can be bypassed by hooking the biometric result callback "
            "with Frida or patching the condition check. The secure pattern binds biometric "
            "authentication to an Android Keystore / iOS Secure Enclave key operation so that "
            "the sensitive operation can only succeed if hardware biometric verification passed."
        ),
        "impact": (
            "Biometric bypass on rooted/jailbroken devices allows accessing any biometric-protected "
            "feature without presenting a valid fingerprint or face. On Android, hooking the "
            "onAuthenticationSucceeded callback and calling it programmatically bypasses insecure "
            "implementations. The result is authentication bypass for payment authorization, "
            "vault access, and account authentication."
        ),
        "mitigations": [
            "Bind biometric authentication to cryptographic operations using BiometricPrompt with CryptoObject on Android",
            "Use iOS LocalAuthentication with Secure Enclave key operations for hardware-backed biometric binding",
            "Never make security decisions based solely on the boolean result of a biometric callback",
            "Require server-side validation of cryptographic proof generated during biometric authentication",
            "Implement root/jailbreak detection as an additional defense layer",
        ],
        "cwe_ids": ["CWE-287", "CWE-603"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A banking app checks fingerprint with `biometricManager.authenticate()` and on success "
            "calls `proceedToTransfer()`. An attacker hooks the authentication callback with Frida: "
            "`Java.use('android.hardware.biometrics.BiometricPrompt$AuthenticationCallback').onAuthenticationSucceeded.implementation = function() { proceedToTransfer(); }` "
            "bypassing fingerprint entirely."
        ),
        "references": [
            "https://developer.android.com/training/sign-in/biometric-auth",
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["biometric", "fingerprint", "face-id", "mobile", "android", "ios", "bypass"],
    },

    # ── Mobile Memory Scraping ────────────────────────────────────────────────
    {
        "slug": "mobile-memory-scraping",
        "title": "Sensitive Data Remaining in Memory",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "iOS"],
        "description": (
            "Sensitive data such as passwords, cryptographic keys, PINs, and decrypted credentials "
            "that remain in application memory longer than necessary can be extracted via memory "
            "dumps on rooted/jailbroken devices. Immutable string types (Java String, Swift String, "
            "NSString) cannot be explicitly cleared and may persist in memory due to garbage collection "
            "non-determinism. On rooted Android devices, /proc/pid/mem allows reading another "
            "process's memory. Frida's memory scanning APIs can search for patterns in live process memory."
        ),
        "impact": (
            "Memory scraping extracts credentials and keys from running processes. On rooted/jailbroken "
            "devices it enables offline extraction of encryption keys, which can be used to decrypt "
            "local encrypted storage. PIN codes and passwords that persist in memory after input can "
            "be extracted without needing to observe user input."
        ),
        "mitigations": [
            "Use mutable byte arrays (char[], byte[]) for sensitive data and explicitly zero them after use",
            "Minimize the time sensitive data resides in memory; clear immediately after use",
            "Use Android Keystore and iOS Secure Enclave so cryptographic keys never leave hardware",
            "Avoid concatenating sensitive strings as they create multiple copies in memory",
            "Use SecureString equivalents where available in the platform SDK",
        ],
        "cwe_ids": ["CWE-316", "CWE-226"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A password manager decrypts vault entries into Java String objects for display. "
            "The Strings are not explicitly cleared and remain in heap memory until GC. "
            "An attacker on a rooted device uses Frida: `Memory.scan(range.base, range.size, pattern)` "
            "to search process memory and extracts 40 decrypted passwords from heap before GC runs."
        ),
        "references": [
            "https://mas.owasp.org/MASTG/",
        ],
        "tags": ["memory", "mobile", "android", "ios", "credential-exposure", "frida"],
    },

    # ── Mobile Insecure Intent Data ───────────────────────────────────────────
    {
        "slug": "android-sensitive-data-in-intent",
        "title": "Android Sensitive Data Transmitted via Intents",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android"],
        "description": (
            "Android Intents are the primary inter-component communication mechanism and are logged "
            "by the system in several ways. Implicit intents (without a specific target) are "
            "visible to all apps registered to handle them. Intent extras passed between components "
            "may be logged in Android's system log, recorded by intent fuzzing frameworks, or "
            "intercepted by malicious apps that register intent receivers with higher priority. "
            "Sensitive data (passwords, tokens, OTPs) passed as intent extras may be exposed "
            "through Android's intent broadcast mechanism."
        ),
        "impact": (
            "Sensitive data in intents can be intercepted by malicious applications registered as "
            "higher-priority receivers for the same intent action. Intent data is also captured in "
            "Android's Activity Manager logs accessible via ADB. In debuggable apps, all intent "
            "data is trivially readable. Tokens in intents may be captured and replayed."
        ),
        "mitigations": [
            "Never place sensitive data (passwords, tokens, OTPs) in Intent extras",
            "Use explicit intents (with specific ComponentName) rather than implicit intents for sensitive operations",
            "Pass resource identifiers instead of sensitive data values in intents",
            "Use Android's Keystore or in-memory session management for sensitive data access",
            "Audit logcat output in development to identify inadvertently logged intent data",
        ],
        "cwe_ids": ["CWE-312", "CWE-925"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An app passes an OTP between activities via: `intent.putExtra('otp', '123456')`. "
            "A malicious app registers a broadcast receiver with the highest priority for the same "
            "action, intercepts the intent, reads the OTP from the extras, and uses it to "
            "authenticate with the backend before the legitimate app processes it."
        ),
        "references": [
            "https://developer.android.com/guide/components/intents-filters",
        ],
        "tags": ["android", "intent", "sensitive-data", "mobile", "broadcast"],
    },

    # ── iOS App Transport Security Bypass ─────────────────────────────────────
    {
        "slug": "ios-ats-disabled",
        "title": "iOS App Transport Security (ATS) Disabled",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS"],
        "description": (
            "App Transport Security (ATS) is an iOS feature that enforces HTTPS connections with "
            "strong TLS settings by default. Developers frequently disable ATS globally "
            "(NSAllowsArbitraryLoads: YES) or add broad exceptions to accommodate legacy APIs, "
            "third-party SDKs, or development convenience. Disabling ATS allows the app to make "
            "unencrypted HTTP connections, connect to servers with invalid certificates, use weak "
            "TLS versions (TLS 1.0), and disable forward secrecy — exposing all network traffic "
            "to interception."
        ),
        "impact": (
            "ATS disabled allows MITM attacks on any HTTP connection the app makes, including those "
            "to advertising SDKs, analytics services, and CDNs. Sensitive data transmitted over HTTP "
            "is exposed to network-level eavesdropping. ATS exceptions for CDN domains can be "
            "exploited by attackers who compromise the CDN's DNS to inject malicious content "
            "via HTTP."
        ),
        "mitigations": [
            "Never set NSAllowsArbitraryLoads: YES in production Info.plist",
            "Request ATS exemptions only for specific domains with documented justification",
            "Ensure all first-party API servers support TLS 1.2+ with strong cipher suites",
            "Audit Info.plist for ATS exceptions in every release build",
            "Use Apple's network diagnostics to identify legacy HTTP connections before disabling ATS",
        ],
        "cwe_ids": ["CWE-319", "CWE-295"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An iOS app sets NSAllowsArbitraryLoads=YES to support a legacy payment gateway that "
            "requires HTTP. An attacker on the same Wi-Fi network performs ARP spoofing and intercepts "
            "all HTTP traffic from the device, capturing session tokens sent to third-party analytics "
            "SDKs that also benefit from the permissive ATS setting."
        ),
        "references": [
            "https://developer.apple.com/documentation/security/preventing_insecure_network_connections",
        ],
        "tags": ["ios", "ats", "http", "tls", "mobile", "mitm"],
    },

    # ── Flutter Certificate Bypass ────────────────────────────────────────────
    {
        "slug": "flutter-certificate-validation-bypass",
        "title": "Flutter/Dart Certificate Validation Bypass",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "iOS", "Flutter"],
        "description": (
            "Flutter applications that bypass TLS certificate validation — by overriding the "
            "HttpClient's badCertificateCallback to return true, or by using a custom SecurityContext "
            "that trusts all certificates — are vulnerable to man-in-the-middle attacks. "
            "Flutter uses its own Dart HTTP stack (dart:io HttpClient) which bypasses the platform's "
            "native certificate store and ATS/Network Security Config policies, making this "
            "misconfiguration invisible to platform-level security audits. It is commonly introduced "
            "during development to support self-signed certificates and accidentally shipped to production."
        ),
        "impact": (
            "Complete MITM capability against the Flutter app's network traffic. An attacker with "
            "a MITM position (shared Wi-Fi, rogue AP, ARP spoofing) can intercept and modify all "
            "HTTPS requests and responses including authentication credentials, session tokens, "
            "and sensitive data. All TLS protection is nullified."
        ),
        "mitigations": [
            "Never set badCertificateCallback to return true in production code",
            "Implement certificate pinning using the `ssl_pinning_plugin` or manual certificate hash comparison",
            "Add CI/CD checks that search for `badCertificateCallback` or `allowBadCertificates` in Dart code",
            "Use httpclient2 or dio with proper TLS configuration and cert pinning",
            "Test certificate validation by installing a proxy CA and verifying the app rejects it",
        ],
        "cwe_ids": ["CWE-295", "CWE-297"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A Flutter app has the line `httpClient.badCertificateCallback = (cert, host, port) => true;` "
            "left in the production build from development testing. A security researcher intercepts "
            "HTTPS traffic with a self-signed cert in Burp Suite and captures all API tokens and "
            "user credentials without any certificate error from the app."
        ),
        "references": [
            "https://dart.dev/guides/libraries/library-tour#dart-io",
        ],
        "tags": ["flutter", "dart", "certificate", "mobile", "mitm", "tls"],
    },

]
