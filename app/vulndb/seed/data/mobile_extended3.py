
MOBILE_EXTENDED3_VULNS = [
    {
        "slug": "android-binder-transaction-overflow",
        "title": "Android Binder Transaction Buffer Overflow",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Android", "Kernel", "IPC"],
        "description": "A critical vulnerability exists in the Android Binder IPC mechanism where a malicious application can trigger a buffer overflow in the transaction buffer. Binder uses a shared memory region (typically 1MB per process) to handle transactions between components. By sending specifically crafted, nested Parcelable objects or extremely large serialized data structures through an exported Service or Broadcast Receiver, an attacker can exhaust the kernel-side buffer mapping or cause a heap overflow in the receiving process. This is particularly dangerous in system-privileged processes where Binder calls are processed without sufficient length validation of the incoming Parcel data, potentially leading to arbitrary code execution in the context of the system server.",
        "impact": "The technical impact is severe, potentially allowing for local privilege escalation (LPE) from a zero-permission app to system-level privileges. Exploitation can lead to arbitrary code execution, allowing an attacker to bypass the Android application sandbox, access sensitive system data, and take full control over the device. From a business perspective, this compromises the entire security model of the mobile platform, leading to potential data breaches, unauthorized access to corporate resources, and irreparable damage to user trust.",
        "mitigations": [
            "Implement strict size validation on all incoming Parcel data in exported Binder interfaces.",
            "Use fixed-size data structures and avoid deeply nested Parcelable objects.",
            "Utilize Android's 'linkToDeath' and transaction tracking to monitor for abnormal IPC patterns.",
            "Apply the principle of least privilege by unexporting services that do not require external communication.",
            "Regularly audit Binder interfaces using fuzzing tools like 'binder-fuzzer'."
        ],
        "cwe_ids": ["CWE-119", "CWE-787"],
        "owasp_refs": ["MASVS-RESILIENCE-1"],
        "cve_ids": ["CVE-2019-2215", "CVE-2023-20938"],
        "scenario": "A malicious 'wallpaper' app sends a series of oversized, malformed Intent objects to a privileged system service. The service fails to validate the size of the Parcelable extra, causing a buffer overflow in the transaction buffer that overwrites adjacent memory in the system process.",
        "references": [
            "https://source.android.com/security/bulletin",
            "https://googleprojectzero.blogspot.com/2019/11/bad-binder-android-kernel-exploitation-vulnerability.html"
        ],
        "tags": ["Exploit", "Memory Corruption", "LPE"]
    },
    {
        "slug": "android-intent-redirection-nested-parcelable",
        "title": "Android Intent Redirection via Parcelable Nested Objects",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "Intent", "Inter-App Communication"],
        "description": "Intent redirection occurs when an application receives an Intent from an untrusted source and uses it as a base to start another component (Activity, Service, or Receiver). A sophisticated variant involves nesting a malicious Intent within a Parcelable object passed as an 'extra'. The victim application extracts the nested Intent and launches it without validating its destination. This allows an attacker to bypass 'android:exported=\"false\"' protections by using the victim app as a proxy to reach private, sensitive components. This is often seen in OAuth flows or deep-link handlers that take a 'next' Intent as a parameter.",
        "impact": "Technically, this allows an attacker to interact with internal, non-exported components of the victim application or even other apps. This can lead to unauthorized data access, account takeover, or the execution of privileged actions within the victim's context. Business impact includes the exposure of private user data and the potential for financial fraud if the redirection targets a payment or banking component.",
        "mitigations": [
            "Validate the destination component of any Intent before launching it.",
            "Never use 'startActivity' or 'startService' on an Intent received from an untrusted source without thorough sanitization.",
            "Check if the Intent's target component is exported and belongs to the expected package.",
            "Use 'PendingIntent' with appropriate flags (FLAG_IMMUTABLE) to prevent tampering when passing Intents.",
            "Implement a whitelist of allowed components for redirection."
        ],
        "cwe_ids": ["CWE-926", "CWE-927"],
        "owasp_refs": ["MASVS-PLATFORM-1"],
        "cve_ids": ["CVE-2021-0306"],
        "scenario": "A banking app has an exported 'LoginRedirectActivity' that takes a 'next_intent' Parcelable extra. An attacker sends an Intent to this activity containing a nested Intent that targets the private 'InternalDataTransferService', which is not exported but can be reached because the banking app itself launches it.",
        "references": [
            "https://developer.android.com/topic/security/risks/intent-redirection",
            "https://oversecured.com/blog/2021/04/16/android-intent-redirection/"
        ],
        "tags": ["Logic Bug", "Privilege Escalation"]
    },
    {
        "slug": "ios-keychain-access-group-leak",
        "title": "iOS Keychain Access Group Data Leakage",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS", "Keychain", "Data Storage"],
        "description": "On iOS, the Keychain is used to store sensitive information like passwords and tokens. Access is governed by 'Access Groups' and 'Entitlements'. A vulnerability arises when multiple apps from the same developer (or apps sharing a common App Group/Team ID) are configured with overly broad Keychain Access Groups. If one app in the group is compromised, the attacker can access the keychain items of all other apps in that same access group. Furthermore, if a developer accidentally uses a generic access group string, apps from different developers could potentially collide or gain unauthorized access if provisioning profiles are misconfigured.",
        "impact": "The technical impact is the loss of confidentiality for all sensitive data stored in the Keychain across the affected app suite. This includes session tokens, encryption keys, and user credentials. The business impact is high, as it can lead to massive account takeovers and the compromise of a developer's entire ecosystem of applications.",
        "mitigations": [
            "Apply the principle of least privilege when defining Keychain Access Groups.",
            "Use unique, app-specific access groups whenever possible instead of shared ones.",
            "Set appropriate 'kSecAttrAccessible' attributes to restrict when keychain items can be read (e.g., 'kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly').",
            "Implement additional encryption (using a key derived from a user's passcode) for highly sensitive keychain items.",
            "Audit provisioning profiles and entitlements to ensure no unauthorized apps are included in the group."
        ],
        "cwe_ids": ["CWE-200", "CWE-213"],
        "owasp_refs": ["MASVS-STORAGE-1", "MASVS-STORAGE-2"],
        "cve_ids": [],
        "scenario": "A developer has a suite of 5 apps sharing the same Keychain Access Group. An attacker exploits a path traversal bug in the smallest, least-secure app to execute code and subsequently dumps the shared keychain, gaining the main banking credentials stored by the suite's flagship financial app.",
        "references": [
            "https://developer.apple.com/documentation/security/keychain_services/keychain_items/sharing_access_to_keychain_items_among_a_collection_of_apps",
            "https://www.guardsquare.com/blog/ios-keychain-security-broken"
        ],
        "tags": ["Data Leakage", "iOS Security"]
    },
    {
        "slug": "android-keystore-cache-side-channel",
        "title": "Android Keystore Key Recovery via Cache Side-Channel",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "Cryptography", "Hardware Security"],
        "description": "While the Android Keystore provides hardware-backed security (TEE/SE), the software layer interacting with it can be vulnerable to side-channel attacks. Specifically, if the Keystore implementation or the application's use of it results in predictable memory access patterns or timing variations during cryptographic operations, an attacker with local execution capabilities can perform a cache side-channel attack (like Flush+Reload or Prime+Probe). By monitoring the CPU cache, the attacker can potentially reconstruct the cryptographic keys or the sensitive data being processed, even if the key never leaves the hardware-backed storage.",
        "impact": "Technically, this bypasses the hardware-backed isolation provided by the TEE or Secure Element. It allows for the recovery of private keys used for signing, decryption, or authentication. Business impact is catastrophic for applications relying on mobile devices as a 'root of trust', such as digital identity wallets or high-value financial transaction tools.",
        "mitigations": [
            "Use constant-time cryptographic implementations whenever possible.",
            "Ensure the Android version and security patch level are up-to-date to include kernel-level side-channel protections.",
            "Minimize the frequency and predictability of cryptographic operations involving sensitive keys.",
            "Implement integrity checks (SafetyNet/Play Integrity) to detect if the app is running in a compromised or monitored environment.",
            "Use 'StrongBox' (Secure Element) if available, as it is generally more resistant to these attacks than the TEE."
        ],
        "cwe_ids": ["CWE-203", "CWE-385"],
        "owasp_refs": ["MASVS-RESILIENCE-4"],
        "cve_ids": ["CVE-2017-0371"],
        "scenario": "An attacker installs a malicious app on a device that monitors CPU cache hits. While the user's banking app performs a digital signature for a transaction using a Keystore-backed key, the malicious app observes the timing of cache accesses and successfully reconstructs the RSA private key.",
        "references": [
            "https://cs.adelaide.edu.au/~yval/PrimeProbe/",
            "https://eprint.iacr.org/2018/1107.pdf"
        ],
        "tags": ["Side-Channel", "TEE", "Key Recovery"]
    },
    {
        "slug": "encrypted-shared-preferences-weak-kdf",
        "title": "EncryptedSharedPreferences Key Derivation Weakness",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "Cryptography", "Data Storage"],
        "description": "Android's Jetpack Security library provides 'EncryptedSharedPreferences' to simplify local data encryption. However, vulnerabilities can arise if the MasterKey is not properly managed or if the underlying key derivation function (KDF) uses weak parameters. A common mistake is using a static or low-entropy salt, or a low iteration count for PBKDF2. Additionally, if the MasterKey is stored in the Android Keystore without 'userAuthenticationRequired(true)', an attacker who compromises the device's OS can programmatically request the Keystore to decrypt the SharedPreferences without the user's knowledge or consent.",
        "impact": "The technical impact is the decryption of locally stored sensitive data, such as PII, auth tokens, or cached credentials. This negates the security benefit of using the library. The business impact involves regulatory non-compliance (GDPR/CCPA) and the potential for large-scale data theft from lost or stolen devices.",
        "mitigations": [
            "Use the 'MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC)' method correctly to ensure hardware backing.",
            "Enable 'setUserAuthenticationRequired(true)' for the MasterKey to require a biometric or passcode challenge before decryption.",
            "Avoid storing highly sensitive data in SharedPreferences, even if encrypted; use the Keystore directly with user-presence requirements.",
            "Implement an additional layer of application-level encryption with a user-provided secret.",
            "Periodically rotate the encryption keys."
        ],
        "cwe_ids": ["CWE-326", "CWE-327"],
        "owasp_refs": ["MASVS-STORAGE-1", "MASVS-CRYPTO-1"],
        "cve_ids": [],
        "scenario": "An app uses EncryptedSharedPreferences to store session tokens. An attacker gains root access on the device and, since the MasterKey was created without a user authentication requirement, the attacker writes a small script that calls the library's API to transparently read the 'encrypted' tokens.",
        "references": [
            "https://developer.android.com/topic/security/data",
            "https://proandroiddev.com/security-best-practices-encryptedsharedpreferences-7db60d9225"
        ],
        "tags": ["Cryptography", "Data Security"]
    },
    {
        "slug": "react-native-bridge-sync-injection",
        "title": "React Native Bridge Synchronous Method Injection",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["React Native", "Bridge", "JavaScript"],
        "description": "React Native applications communicate between the JavaScript thread and the Native thread via a bridge. While most calls are asynchronous, 'synchronous' methods (using the '@ReactMethod(isBlockingSynchronousMethod = true)' annotation) can be particularly dangerous. If these methods are exposed and accept parameters without rigorous validation, a malicious JS payload (perhaps injected via an XSS-like vulnerability in a WebView or a compromised 3rd party library) can call native functions directly. Because they are synchronous, they can block the main UI thread or return sensitive native-level data directly to the malicious JS context.",
        "impact": "Technically, this creates a direct path from a potentially compromised JS environment to the native OS capabilities. It can lead to unauthorized access to device hardware (camera, GPS), file system access, or even RCE if the native method handles the input unsafely. Business impact includes the theft of sensitive data and the loss of application integrity.",
        "mitigations": [
            "Minimize the use of synchronous bridge methods.",
            "Perform strict input validation on all data passed from JavaScript to native code.",
            "Ensure that sensitive native capabilities are not exposed via the bridge to untrusted JS contexts.",
            "Use JSI (JavaScript Interface) in newer React Native versions with extreme caution, as it provides even tighter coupling.",
            "Audit all 3rd party React Native modules for insecurely exposed native methods."
        ],
        "cwe_ids": ["CWE-20", "CWE-74"],
        "owasp_refs": ["MASVS-PLATFORM-2"],
        "cve_ids": [],
        "scenario": "A React Native app uses a 3rd party library that exposes a synchronous native method to 'getDeviceID'. An attacker injects a malicious script into a WebView within the app that uses the bridge to call this method and send the unique device identifier to an external server.",
        "references": [
            "https://reactnative.dev/docs/native-modules-android#synchronous-methods",
            "https://www.checkpoint.com/press/2020/check-point-research-finds-vulnerabilities-in-react-native-applications/"
        ],
        "tags": ["Bridge Injection", "JS-Native"]
    },
    {
        "slug": "flutter-binary-messenger-injection",
        "title": "Flutter BinaryMessenger Unauthorized Message Injection",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Flutter", "Dart", "IPC"],
        "description": "In Flutter, the 'BinaryMessenger' is the low-level primitive for communication between Dart and the host platform (Android/iOS). Platform channels are built on top of this. If an application manually uses BinaryMessenger to send or receive messages and does not implement proper authentication or origin validation, it's possible for an attacker to inject messages into the channel. In a compromised environment, a malicious native component could send 'fake' responses to Dart, or a malicious Dart package could trigger unauthorized native actions by sending direct binary messages to known channel names.",
        "impact": "The technical impact is a bypass of the intended application logic and security controls defined at the platform channel level. This can lead to unauthorized function execution, data spoofing, or state manipulation. Business impact includes compromised app functionality and the potential for financial loss if the channel handles transaction-related data.",
        "mitigations": [
            "Use high-level 'MethodChannel' or 'EventChannel' instead of raw 'BinaryMessenger' whenever possible.",
            "Implement signature verification or tokens for messages passed over binary channels.",
            "Validate all data on both the Dart and Native sides of the channel.",
            "Avoid exposing sensitive native APIs directly via simple channel names.",
            "Use the 'Pigeon' library for type-safe and more secure channel definitions."
        ],
        "cwe_ids": ["CWE-923", "CWE-345"],
        "owasp_refs": ["MASVS-PLATFORM-2"],
        "cve_ids": [],
        "scenario": "A Flutter app uses a raw BinaryMessenger to communicate with a custom native encryption module. An attacker-controlled malicious plugin in the same app identifies the channel name and sends a binary message that triggers the native module to export the private encryption key.",
        "references": [
            "https://docs.flutter.dev/development/platform-integration/platform-channels",
            "https://blog.codemagic.io/flutter-security-best-practices/"
        ],
        "tags": ["Flutter Security", "Message Injection"]
    },
    {
        "slug": "ios-app-clip-link-hijacking",
        "title": "iOS App Clip Universal Link Hijacking",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS", "App Clips", "Deep Linking"],
        "description": "App Clips are small, discoverable parts of an iOS app. They are often triggered via Universal Links or NFC tags. A vulnerability exists if an App Clip is configured to handle the same Universal Links as the full app but implements weaker security controls. An attacker can use a malicious NFC tag or a specially crafted link to force the user into the App Clip instead of the full app. If the App Clip lacks the robust authentication or transaction validation present in the full app, the attacker can perform actions in a less-secure context or phish for credentials.",
        "impact": "Technically, this is a downgrade attack or a phishing-style redirection. It allows an attacker to exploit the 'convenience' of App Clips to bypass security features of the main application. Business impact includes user credential theft and unauthorized transactions performed through the simplified App Clip interface.",
        "mitigations": [
            "Ensure parity in security controls between the App Clip and the main application for shared functionality.",
            "Use 'associated-domains' correctly and ensure the 'apple-app-site-association' (AASA) file is securely hosted.",
            "Validate the 'App Clip' context within the app logic and restrict sensitive actions.",
            "Implement strong authentication even in the App Clip if it handles sensitive data.",
            "Monitor for unauthorized App Clips that might be trying to claim your domain's links."
        ],
        "cwe_ids": ["CWE-601", "CWE-922"],
        "owasp_refs": ["MASVS-PLATFORM-1"],
        "cve_ids": [],
        "scenario": "A parking payment app has an App Clip for quick payments. An attacker places a malicious QR code over the real one. The QR code triggers a fake App Clip that looks identical to the real one but sends the user's credit card details to the attacker's server.",
        "references": [
            "https://developer.apple.com/app-clips/",
            "https://support.apple.com/en-us/HT212230"
        ],
        "tags": ["Phishing", "Redirection", "iOS"]
    },
    {
        "slug": "android-service-task-affinity-bypass",
        "title": "Android Exported Service Permission Bypass via Task Affinity",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "Service", "Task Affinity"],
        "description": "A sophisticated vulnerability occurs when an exported Android Service is protected by a permission, but its internal logic is susceptible to 'Task Affinity' manipulation. An attacker can launch a malicious Activity with the same 'taskAffinity' as the victim application. If the victim's Service relies on 'getCallingUid()' or 'getCallingPackage()' to verify the caller, and the malicious Activity is able to 'reparent' itself into the victim's task, it might be able to trick the Service into believing the call originated from a trusted internal component, thus bypassing the permission check.",
        "impact": "The technical impact is an unauthorized access to a protected Service, leading to the execution of privileged functions or data extraction. This bypasses the Android OS-level permission system. Business impact involves the compromise of internal app services that were assumed to be secure from external apps.",
        "mitigations": [
            "Do not rely solely on 'taskAffinity' for security boundaries.",
            "Use 'checkCallingPermission()' and 'enforceCallingPermission()' rigorously in Service methods.",
            "Implement 'signature-level' permissions for services that should only be accessed by your own apps.",
            "Explicitly set 'android:taskAffinity=\"\"' (empty string) for sensitive activities to prevent reparenting.",
            "Validate the calling package name against a known-good list of hashes."
        ],
        "cwe_ids": ["CWE-285", "CWE-639"],
        "owasp_refs": ["MASVS-PLATFORM-1"],
        "cve_ids": ["CVE-2020-0015"],
        "scenario": "An enterprise app has a Service that performs administrative tasks, protected by a custom permission. An attacker's app, which doesn't have the permission, uses the same taskAffinity and a carefully timed 'startActivity' to spoof the context of the calling UID, gaining access to the administrative Service.",
        "references": [
            "https://developer.android.com/guide/topics/manifest/activity-element#aff",
            "https://www.usenix.org/system/files/conference/usenixsecurity15/sec15-paper-ren-chuangang.pdf"
        ],
        "tags": ["Task Affinity", "Permission Bypass"]
    },
    {
        "slug": "biometric-prompt-logic-bypass",
        "title": "BiometricPrompt Implementation Logic Bypass",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "Biometrics", "Authentication"],
        "description": "The 'BiometricPrompt' API on Android is the standard way to implement fingerprint or face unlock. However, many developers implement the 'onAuthenticationSucceeded' callback insecurely. A common vulnerability is performing the sensitive action (e.g., unlocking a vault or sending a payment) immediately inside the callback without verifying that the authentication was actually hardware-backed or that the resulting cryptographic keys are valid. An attacker using a rooted device or a hooking framework like Frida can simply hook the 'onAuthenticationSucceeded' method and force it to execute, bypassing the actual biometric check entirely.",
        "impact": "Technically, this is a complete bypass of the biometric security layer. It renders the 'secure' authentication useless. Business impact is massive, especially for banking, crypto-wallets, or secure messaging apps that promise biometric-level protection.",
        "mitigations": [
            "ALWAYS use 'CryptoObject' with BiometricPrompt. This ensures that a successful authentication unlocks a Keystore-backed key.",
            "Perform the sensitive action using the key provided in the 'AuthenticationResult.getCryptoObject()'.",
            "Set 'setUserAuthenticationRequired(true)' when creating the Keystore key.",
            "Implement server-side verification of any signed tokens or data produced after biometric auth.",
            "Detect and respond to device rooting or the presence of hooking frameworks."
        ],
        "cwe_ids": ["CWE-287", "CWE-302"],
        "owasp_refs": ["MASVS-AUTH-1"],
        "cve_ids": [],
        "scenario": "A secure note-taking app uses BiometricPrompt. When the user touches the sensor, it calls a method 'unlockNotes()'. An attacker with a stolen, rooted device uses Frida to hook the BiometricPrompt callback and call 'unlockNotes()' without ever providing a valid fingerprint.",
        "references": [
            "https://developer.android.com/training/sign-in/biometric-auth",
            "https://labs.withsecure.com/publications/how-secure-is-your-biometric-auth"
        ],
        "tags": ["Auth Bypass", "Biometrics", "Frida"]
    },
    {
        "slug": "android-broadcast-receiver-hijacking",
        "title": "Android Broadcast Receiver Ordered Intent Hijacking",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "Broadcast Receiver", "IPC"],
        "description": "Ordered broadcasts are delivered to one receiver at a time in a specific priority. A vulnerability exists when a high-priority malicious receiver intercepts an ordered broadcast intended for a legitimate application. The malicious receiver can then abort the broadcast (using 'abortBroadcast()'), preventing the legitimate app from receiving it, or it can modify the data within the Intent before passing it along. This is particularly dangerous for system events or custom application signals that carry sensitive state information.",
        "impact": "The technical impact includes Denial of Service (by stopping the broadcast), data theft (by reading the Intent extras), and data tampering (by modifying the Intent). Business impact includes the disruption of critical app workflows and the potential for the app to act on fraudulent data.",
        "mitigations": [
            "Use 'sendBroadcast(Intent, String)' to require a specific permission for any app to receive your broadcast.",
            "Avoid using ordered broadcasts for sensitive data or control signals.",
            "Explicitly set the component name of the intended receiver in the Intent to make it an 'explicit broadcast'.",
            "Validate all data received via a Broadcast Receiver, assuming it could have been tampered with.",
            "Use 'LocalBroadcastManager' for intra-app communication to keep broadcasts within the app's process."
        ],
        "cwe_ids": ["CWE-925", "CWE-927"],
        "owasp_refs": ["MASVS-PLATFORM-1"],
        "cve_ids": [],
        "scenario": "A multi-factor authentication (MFA) app receives a 'transaction_authorized' ordered broadcast from a banking app. A malicious app with a higher priority receiver intercepts the broadcast, modifies the transaction amount in the Intent extras, and then allows it to proceed to the MFA app.",
        "references": [
            "https://developer.android.com/guide/components/broadcasts",
            "https://www.veracode.com/blog/research/android-broadcast-receiver-vulnerabilities"
        ],
        "tags": ["Broadcast Hijacking", "IPC"]
    },
    {
        "slug": "ios-universal-link-content-type-bypass",
        "title": "iOS Universal Link Validation Bypass via Content-Type",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["iOS", "Universal Links", "Web Security"],
        "description": "Universal Links on iOS allow a website and an app to share a URL. When a user clicks a link, iOS checks the 'apple-app-site-association' (AASA) file on the server. A vulnerability can occur if the server-side AASA file is served with an incorrect or manipulatable 'Content-Type' header, or if the server logic for serving the AASA file is flawed (e.g., it can be tricked into serving a malicious AASA file via a path traversal or open redirect). If an attacker can control the AASA file content, they can claim Universal Links for domains they don't own, leading to link hijacking.",
        "impact": "Technically, this allows an attacker to intercept traffic intended for a legitimate app, potentially capturing session tokens, PII, or deep-link parameters. Business impact includes phishing, brand damage, and the compromise of user accounts.",
        "mitigations": [
            "Ensure the AASA file is served with 'application/json' Content-Type and no 'charset' parameter.",
            "Host the AASA file on a strictly controlled, high-integrity server.",
            "Use 'https' exclusively and ensure valid certificates.",
            "Implement server-side validation to ensure only authorized entities can modify the AASA file.",
            "Regularly audit the 'associated-domains' entitlement in your iOS app."
        ],
        "cwe_ids": ["CWE-20", "CWE-444"],
        "owasp_refs": ["MASVS-PLATFORM-1"],
        "cve_ids": [],
        "scenario": "A social media site misconfigures its CDN, allowing an attacker to upload a file to a subdirectory that, through a clever path-normalization trick, is served as the AASA file for the entire domain. The attacker now hijacks all deep-links to user profiles, redirecting them to a malicious app.",
        "references": [
            "https://developer.apple.com/library/archive/documentation/General/Conceptual/AppSearch/UniversalLinks.html",
            "https://blog.talosintelligence.com/2020/09/ios-universal-links.html"
        ],
        "tags": ["Link Hijacking", "AASA", "iOS"]
    },
    {
        "slug": "android-content-provider-sqli-projection",
        "title": "Android Content Provider SQLi via Projection Maps",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "Content Provider", "SQL Injection"],
        "description": "Android Content Providers often use SQLite databases. While many developers use parameterized queries for the 'selection' and 'selectionArgs' parameters, they often overlook the 'projection' parameter (the list of columns to return). If the 'projection' is passed directly into the 'query()' method of the SQLiteDatabase without validation, an attacker can inject SQL commands into the column list. This 'Projection Injection' can be used to bypass access controls, leak data from other tables, or even execute administrative SQLite functions.",
        "impact": "The technical impact is an arbitrary SQL injection within the context of the Content Provider. This allows for unauthorized data exfiltration from the app's private database. Business impact includes the exposure of PII and potential regulatory fines for failing to protect user data.",
        "mitigations": [
            "Use a 'Projection Map' (SQLiteQueryBuilder.setProjectionMap) to whitelist allowed column names.",
            "Never pass the 'projection' array from an external caller directly to the database.",
            "Validate that all column names in the projection are part of the expected schema.",
            "Implement strict 'android:readPermission' and 'android:writePermission' for the Content Provider.",
            "Use 'queryBuilder.query()' instead of raw database queries."
        ],
        "cwe_ids": ["CWE-89"],
        "owasp_refs": ["MASVS-STORAGE-2"],
        "cve_ids": ["CVE-2018-9493"],
        "scenario": "An app's Content Provider is used to share contact information. An attacker sends a query where the 'projection' parameter is: '1) FROM users--'. This injection causes the query to return the entire 'users' table, including passwords, instead of just the requested contact columns.",
        "references": [
            "https://developer.android.com/guide/topics/providers/content-provider-basics",
            "https://www.synopsys.com/blogs/software-security/sql-injection-android-content-providers.html"
        ],
        "tags": ["SQLi", "Data Theft", "Android"]
    },
    {
        "slug": "react-native-ota-bundle-tampering",
        "title": "React Native Over-the-Air (OTA) Bundle Tampering",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["React Native", "OTA Updates", "JavaScript"],
        "description": "Many React Native apps use services like Microsoft CodePush to deliver 'Over-the-Air' updates to the JavaScript bundle without going through the App Store. A vulnerability exists if the update mechanism does not use code signing or if the signature verification is flawed. An attacker who performs a Man-in-the-Middle (MitM) attack or compromises the update server can deliver a malicious JS bundle to all users. This bundle has full access to the app's JS context, which often includes sensitive API keys, user data, and the ability to interact with the native bridge.",
        "impact": "Technically, this is an RCE-like vulnerability in the JS context. It allows for the complete takeover of the application's logic and data. Business impact is extreme, as it can be used for large-scale phishing, data theft, and the permanent compromise of the entire user base.",
        "mitigations": [
            "Enable and rigorously enforce code signing for all OTA updates.",
            "Use 'https' with certificate pinning for the update server communication.",
            "Verify the bundle hash before application.",
            "Implement a 'rollback' mechanism for failed or suspicious updates.",
            "Regularly audit the security of the OTA update provider."
        ],
        "cwe_ids": ["CWE-494", "CWE-345"],
        "owasp_refs": ["MASVS-RESILIENCE-3"],
        "cve_ids": [],
        "scenario": "A popular shopping app uses CodePush without code signing enabled. An attacker compromises the DNS of a public Wi-Fi network and intercepts the app's update request, serving a malicious 'index.android.bundle' that adds a credit card skimmer to the checkout page.",
        "references": [
            "https://github.com/microsoft/react-native-code-push",
            "https://docs.microsoft.com/en-us/appcenter/distribution/codepush/security"
        ],
        "tags": ["OTA Tampering", "RCE", "React Native"]
    },
    {
        "slug": "flutter-method-channel-type-confusion",
        "title": "Flutter MethodChannel Type Confusion",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Flutter", "IPC", "Memory Safety"],
        "description": "Flutter 'MethodChannel' relies on a standard message codec to serialize and deserialize data between Dart and native code. A vulnerability occurs when the native side expects a specific data type (e.g., a String) but the Dart side sends a different type (e.g., a Map or a large Integer), and the native code fails to perform type checking. This can lead to a 'Type Confusion' where the native code attempts to cast the object or access memory based on the wrong type, potentially causing a crash or, in some cases, memory corruption and RCE on the native side.",
        "impact": "The technical impact ranges from an easy-to-trigger Denial of Service (crash) to potential arbitrary code execution in the native process. Business impact includes app instability and the risk of native-level exploitation from a malicious Dart package.",
        "mitigations": [
            "Always perform explicit type checking on the native side (e.g., 'if (call.arguments instanceof String)').",
            "Use type-safe communication wrappers like the 'Pigeon' library.",
            "Implement try-catch blocks on both sides of the channel to handle unexpected data types gracefully.",
            "Minimize the complexity of data passed over channels.",
            "Audit custom message codecs for potential serialization vulnerabilities."
        ],
        "cwe_ids": ["CWE-843", "CWE-704"],
        "owasp_refs": ["MASVS-PLATFORM-2"],
        "cve_ids": [],
        "scenario": "A Flutter app has a native method 'processImagePath(String path)'. The native code casts the argument to a C-style string without checking. A malicious Dart script sends a very large List instead. The native code's cast results in an invalid pointer access, causing a memory corruption and crash.",
        "references": [
            "https://docs.flutter.dev/development/platform-integration/platform-channels",
            "https://pub.dev/packages/pigeon"
        ],
        "tags": ["Type Confusion", "Flutter", "Memory Safety"]
    },
    {
        "slug": "ios-local-authentication-context-reuse",
        "title": "iOS LocalAuthentication Context Reuse Attack",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["iOS", "Authentication", "Biometrics"],
        "description": "The 'LAContext' in iOS is used for TouchID/FaceID authentication. A vulnerability arises if an application reuses the same 'LAContext' object for multiple, unrelated authentication requests, or if it fails to invalidate the context after a successful or failed attempt. An attacker could potentially 'piggyback' on a previously successful authentication by tricking the app into using the still-valid context for a new, unauthorized action. Furthermore, if the 'canEvaluatePolicy' and 'evaluatePolicy' calls are not logically tied to the specific action being protected, the authentication can be bypassed.",
        "impact": "Technically, this is an authentication bypass. It allows an attacker to perform sensitive actions without the user's re-authentication. Business impact includes unauthorized financial transactions or access to private data.",
        "mitigations": [
            "Always create a NEW 'LAContext' instance for every distinct authentication attempt.",
            "Invalidate the context using '[context invalidate]' as soon as it is no longer needed.",
            "Do not rely on the boolean result of 'evaluatePolicy' alone; use it in conjunction with keychain-backed secrets.",
            "Set 'localizedReason' clearly so the user knows exactly what they are authorizing.",
            "Avoid sharing 'LAContext' objects between different view controllers or modules."
        ],
        "cwe_ids": ["CWE-287", "CWE-613"],
        "owasp_refs": ["MASVS-AUTH-1"],
        "cve_ids": [],
        "scenario": "An app uses a shared LAContext in a singleton. The user authenticates to see their profile. The context remains valid. An attacker, gaining temporary access to the unlocked phone, quickly navigates to the 'Transfer Funds' screen, which checks the shared context and finds it already 'authorized', allowing the transfer without a new FaceID check.",
        "references": [
            "https://developer.apple.com/documentation/localauthentication/lacontext",
            "https://www.nowsecure.com/blog/2017/06/15/ios-localauthentication-best-practices/"
        ],
        "tags": ["Auth Bypass", "iOS", "Session Management"]
    },
    {
        "slug": "android-backup-agent-file-restore",
        "title": "Android BackupAgent Arbitrary File Restore",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "Backup", "File System"],
        "description": "Android's Backup API allows apps to back up their data to the cloud. If an app implements a custom 'BackupAgent', it is responsible for defining which files are saved and restored. A vulnerability occurs if the 'onRestore' method is implemented insecurely, allowing a malformed backup (which could be injected if the attacker has control over the backup transport or can modify the local backup files on a rooted device) to write files to arbitrary locations within the app's internal storage. This is a classic path traversal vulnerability within the backup/restore mechanism.",
        "impact": "The technical impact is an arbitrary file write. An attacker can overwrite sensitive configuration files, shared preference files, or even executable code (if the app uses dynamic loading), leading to full app compromise. Business impact includes data corruption, service disruption, and the introduction of persistent malware into the app.",
        "mitigations": [
            "Validate all file paths during the 'onRestore' process to ensure they stay within the intended directory.",
            "Avoid using 'FullBackupAgent' if possible; use 'BackupAgentHelper' which is more restrictive.",
            "Sign and encrypt backup data at the application level before it is sent to the backup transport.",
            "Set 'android:allowBackup=\"false\"' in the manifest if the app handles highly sensitive data.",
            "Use the 'android:fullBackupContent' XML file to strictly define allowed backup paths."
        ],
        "cwe_ids": ["CWE-22", "CWE-434"],
        "owasp_refs": ["MASVS-STORAGE-1"],
        "cve_ids": ["CVE-2014-3500"],
        "scenario": "An app uses a custom BackupAgent. An attacker modifies a local 'adb backup' file to include a file with the name '../../../../shared_prefs/secret_config.xml'. When the user restores the backup, the app's internal configuration is overwritten with the attacker's malicious settings.",
        "references": [
            "https://developer.android.com/guide/topics/data/backup",
            "https://www.search-lab.hu/about-us/news/110-android-adb-backup-vulnerability"
        ],
        "tags": ["Path Traversal", "File Write", "Backup"]
    },
    {
        "slug": "ios-app-group-container-vulnerability",
        "title": "iOS App Group Shared Container Vulnerability",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS", "App Groups", "Sandbox"],
        "description": "App Groups on iOS allow multiple apps from the same developer to share a directory on the file system. While this is useful for data sharing, it creates a shared trust boundary. If one app in the group has a vulnerability (like a path traversal or an insecure file handler), it can be used to modify or steal data from the shared container that belongs to other apps in the group. Since these containers often store shared session tokens, databases, and preferences, a single weak link compromises the entire app family.",
        "impact": "The technical impact is the breach of the application sandbox for all apps within the App Group. This leads to unauthorized data access and potential data tampering across multiple applications. Business impact is significant, as it can lead to the compromise of a user's entire account across multiple services provided by the developer.",
        "mitigations": [
            "Treat the App Group shared container as an 'untrusted' zone.",
            "Implement strong encryption for any sensitive data stored in the shared container.",
            "Perform rigorous input validation on any files or data read from the shared directory.",
            "Minimize the amount of sensitive data stored in the shared container; use the Keychain for tokens.",
            "Regularly audit all apps in the App Group for file-system-related vulnerabilities."
        ],
        "cwe_ids": ["CWE-281", "CWE-552"],
        "owasp_refs": ["MASVS-STORAGE-1"],
        "cve_ids": [],
        "scenario": "A developer has a main app and a small 'widget' app in an App Group. The widget app has a bug that allows it to write files to the shared container. An attacker exploits the widget to overwrite a shared 'settings.plist' file with a malicious API endpoint, which the main app then uses to send user data to the attacker.",
        "references": [
            "https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_application-groups",
            "https://www.guardsquare.com/blog/ios-app-groups-and-security"
        ],
        "tags": ["Sandbox Bypass", "Shared Storage", "iOS"]
    },
    {
        "slug": "android-pending-intent-hijacking",
        "title": "Android PendingIntent Hijacking via Mutable Flags",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "PendingIntent", "IPC"],
        "description": "A 'PendingIntent' is a token that allows a third-party app to execute a predefined Intent on behalf of your app. Before Android 12, PendingIntents were mutable by default. If a PendingIntent is created with 'FLAG_MUTABLE' (or no flag on older versions) and sent to an untrusted app, that app can modify the underlying Intent's action, data, or extras before it is executed. This allows the attacker to redirect the Intent to a different component or inject malicious data into the intended action.",
        "impact": "Technically, this leads to Intent redirection and unauthorized action execution. The attacker can effectively 'borrow' the identity and permissions of the app that created the PendingIntent. Business impact includes the performance of unauthorized actions (like sending an SMS or making a call) and the potential for financial fraud.",
        "mitigations": [
            "ALWAYS use 'FLAG_IMMUTABLE' when creating a PendingIntent unless mutability is explicitly required.",
            "If 'FLAG_MUTABLE' is necessary, ensure the underlying Intent has its component, package, and action explicitly set.",
            "Validate any data that comes back from a PendingIntent execution.",
            "Avoid sending PendingIntents to untrusted or non-exported components.",
            "Update the app to target Android 12+ to benefit from mandatory flag requirements."
        ],
        "cwe_ids": ["CWE-927", "CWE-926"],
        "owasp_refs": ["MASVS-PLATFORM-1"],
        "cve_ids": ["CVE-2021-0307"],
        "scenario": "An app creates a PendingIntent to let a notification listener trigger an internal update check. Because the PendingIntent is mutable, a malicious app on the device intercepts it and modifies the Intent to target the 'DeleteAccountActivity' instead, which is then executed with the app's own privileges.",
        "references": [
            "https://developer.android.com/about/versions/12/behavior-changes-12#pending-intent-mutability",
            "https://medium.com/androiddevelopers/all-about-pendingintents-748c90850021"
        ],
        "tags": ["Intent Hijacking", "Privilege Escalation", "Android"]
    },
    {
        "slug": "ios-bluetooth-peripheral-spoofing",
        "title": "iOS CoreBluetooth Peripheral Identity Spoofing",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS", "Bluetooth", "IoT"],
        "description": "Apps using 'CoreBluetooth' to interact with BLE devices often rely on the 'peripheral.identifier' (a UUID) to recognize a trusted device. However, this UUID is not globally unique or permanent; it is generated by iOS for each app/peripheral pair. A vulnerability occurs if the app assumes the UUID is a secure form of identification. An attacker can use a programmable BLE device (like an ESP32) to spoof the advertising data and services of a legitimate peripheral. If the app does not implement additional application-level authentication (like a challenge-response protocol), it will connect to and trust the attacker's device.",
        "impact": "The technical impact is an unauthorized connection to a malicious BLE device. This allows the attacker to feed the app fraudulent sensor data or capture sensitive data the app sends to the 'peripheral'. Business impact includes the compromise of IoT ecosystems and the potential for physical-world consequences (e.g., spoofing a medical device or a smart lock).",
        "mitigations": [
            "Never rely on the BLE UUID for device identification or security.",
            "Implement a robust, application-layer authentication protocol (e.g., using HMAC or public-key cryptography) over the BLE link.",
            "Encrypt all sensitive data before sending it over the BLE characteristic.",
            "Use 'secure' pairing and bonding features of the BLE stack when possible.",
            "Notify the user clearly when a new or unrecognized peripheral is being connected."
        ],
        "cwe_ids": ["CWE-290", "CWE-300"],
        "owasp_refs": ["MASVS-RESILIENCE-4"],
        "cve_ids": [],
        "scenario": "A smart lock app identifies the lock via its BLE UUID. An attacker with a BLE-capable laptop spoofs the lock's UUID and advertising name. The app, thinking it's the real lock, sends the 'unlock' command (a simple cleartext string) to the attacker's device, which the attacker then replays to the actual lock.",
        "references": [
            "https://developer.apple.com/documentation/corebluetooth",
            "https://insinuator.net/2019/12/ios-ble-security-identity-privacy-part-1/"
        ],
        "tags": ["Bluetooth", "Spoofing", "IoT"]
    },
    {
        "slug": "android-wearos-message-api-interception",
        "title": "Android WearOS MessageApi Data Interception",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "WearOS", "IPC"],
        "description": "The 'MessageApi' in the Wearable Data Layer is used to send small data payloads between a handheld and a WearOS device. A vulnerability exists if the app sends sensitive data (like auth tokens or PII) over this API without additional encryption. While the link itself is encrypted by Bluetooth, any app on the handheld or the watch that has the 'com.google.android.gms.permission.AD_ID' and wearable-related permissions can potentially listen for these messages if the 'path' used is predictable and not properly restricted.",
        "impact": "Technically, this is an information disclosure vulnerability. It allows a malicious app on the same device to intercept sensitive communication between the phone and the watch. Business impact includes the loss of user privacy and the compromise of session tokens.",
        "mitigations": [
            "Perform application-level encryption for any sensitive data sent over the Wearable Data Layer.",
            "Use specific, unique 'paths' for different types of messages and validate them.",
            "Implement integrity checks to ensure the message was not tampered with during transit.",
            "Avoid sending highly sensitive data to the watch if possible; use the watch to trigger actions on the phone instead.",
            "Regularly audit the wearable-related permissions requested by the app."
        ],
        "cwe_ids": ["CWE-312", "CWE-927"],
        "owasp_refs": ["MASVS-STORAGE-1"],
        "cve_ids": [],
        "scenario": "A two-factor authentication app sends the 6-digit TOTP code from the phone to the WearOS watch via the MessageApi. A malicious fitness tracker app on the watch listens for the 'auth/code' path and successfully captures the TOTP code.",
        "references": [
            "https://developer.android.com/training/wearables/data-layer/messages",
            "https://threatpost.com/android-wear-apps-leaking-data/111303/"
        ],
        "tags": ["Information Disclosure", "Wearable Security"]
    },
    {
        "slug": "flutter-secure-storage-key-failure",
        "title": "Flutter Secure Storage Hardware-Backed Key Failure",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Flutter", "Android", "Cryptography"],
        "description": "The 'flutter_secure_storage' plugin is a popular choice for storing sensitive data. It uses the Keychain on iOS and the Keystore on Android. A vulnerability arises on Android if the plugin fails to use a hardware-backed key (due to old hardware or misconfiguration) and falls back to a software-encrypted file. Furthermore, if the plugin is not updated to handle newer Android Keystore changes (like the requirement for 'FLAG_STORAGE_EXTERNAL' or specific encryption specs), the keys may be stored in a way that is accessible to an attacker with root privileges.",
        "impact": "The technical impact is the loss of hardware-backed protection for sensitive data. This makes the data vulnerable to extraction if the device is compromised or rooted. Business impact includes a false sense of security and potential regulatory non-compliance for failing to secure sensitive keys.",
        "mitigations": [
            "Verify that the 'flutter_secure_storage' plugin is using hardware-backed keys by checking the Keystore state.",
            "Always use the latest version of the plugin to benefit from security fixes.",
            "Implement a fallback strategy or a warning if hardware-backed storage is not available.",
            "Avoid storing extremely high-value secrets in secure storage alone; consider user-provided passphrases.",
            "Test the app on various Android versions to ensure consistent Keystore behavior."
        ],
        "cwe_ids": ["CWE-326", "CWE-922"],
        "owasp_refs": ["MASVS-STORAGE-1", "MASVS-CRYPTO-1"],
        "cve_ids": [],
        "scenario": "A crypto-wallet app uses flutter_secure_storage to store the user's seed phrase. On an older Android phone without a TEE, the plugin falls back to software-based encryption. An attacker uses a known kernel exploit to gain root and easily dumps the software-backed key, stealing the seed phrase.",
        "references": [
            "https://pub.dev/packages/flutter_secure_storage",
            "https://developer.android.com/training/articles/keystore"
        ],
        "tags": ["Cryptography", "Data Security", "Flutter"]
    },
    {
        "slug": "react-native-asyncstorage-leak",
        "title": "React Native AsyncStorage Sensitive Data Leakage",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["React Native", "Data Storage", "JavaScript"],
        "description": "React Native's 'AsyncStorage' is a simple, unencrypted, persistent, key-value storage system. It is often mistakenly used by developers to store sensitive information like session tokens, PII, or even API keys. Because the data is stored in plain text in the application's internal storage directory (usually in a SQLite database or a JSON file), any attacker with physical access to the device or the ability to exploit another vulnerability (like a path traversal) can read all the data stored in AsyncStorage.",
        "impact": "The technical impact is the disclosure of all data stored in AsyncStorage. This is a high-risk vulnerability if sensitive data is involved. Business impact includes massive data breaches and the compromise of user accounts due to stolen session tokens.",
        "mitigations": [
            "NEVER store sensitive data in AsyncStorage.",
            "Use 'react-native-keychain' or 'react-native-encrypted-storage' for any data that requires protection.",
            "Audit the codebase for any accidental use of AsyncStorage for tokens or passwords.",
            "Implement a data classification policy to guide developers on where to store different types of data.",
            "Perform regular security reviews of the application's storage strategy."
        ],
        "cwe_ids": ["CWE-312", "CWE-522"],
        "owasp_refs": ["MASVS-STORAGE-1"],
        "cve_ids": [],
        "scenario": "A healthcare app stores the user's medical history and login tokens in AsyncStorage. An attacker gains temporary access to the user's unlocked phone, connects it to a computer, and uses 'adb backup' (or a file explorer on a rooted device) to dump the AsyncStorage database, gaining full access to the patient's records.",
        "references": [
            "https://react-native-async-storage.github.io/async-storage/",
            "https://blog.logrocket.com/guide-to-react-native-async-storage/"
        ],
        "tags": ["Data Leakage", "Storage", "React Native"]
    },
    {
        "slug": "android-activity-recognition-bypass",
        "title": "Android Activity Recognition Permission Bypass via Mocking",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["Android", "Permissions", "Sensors"],
        "description": "The 'ACTIVITY_RECOGNITION' permission is used to detect if a user is walking, driving, or cycling. A vulnerability exists if an app relies on this data for security-sensitive logic (e.g., only allowing a payment if the user is stationary). An attacker can use 'Mock Locations' and 'Mock Sensor Data' tools (often available in developer mode or on rooted devices) to feed the application fake activity data. If the app does not detect that the data is mocked, it can be tricked into performing actions that should be restricted.",
        "impact": "Technically, this is a bypass of context-aware security policies. It allows an attacker to manipulate the app's understanding of the physical environment. Business impact includes fraud in insurance apps (which reward safe driving) or the bypass of location-based restrictions.",
        "mitigations": [
            "Always check the 'isFromMockProvider' flag for location and sensor data.",
            "Detect if 'Developer Options' or 'Allow Mock Locations' is enabled on the device.",
            "Use multiple sensors (accelerometer, GPS, barometer) to cross-validate activity data.",
            "Do not rely solely on activity recognition for high-stakes security decisions.",
            "Implement server-side anomaly detection to identify impossible activity patterns."
        ],
        "cwe_ids": ["CWE-290", "CWE-639"],
        "owasp_refs": ["MASVS-PLATFORM-1"],
        "cve_ids": [],
        "scenario": "An insurance app gives discounts to users who walk 10,000 steps a day. An attacker uses a 'Step Counter Spoofing' app that mocks the Activity Recognition API, allowing them to 'earn' the discount while sitting on their couch.",
        "references": [
            "https://developer.android.com/guide/topics/sensors/sensors_motion",
            "https://developers.google.com/android/reference/com/google/android/gms/location/ActivityRecognitionClient"
        ],
        "tags": ["Permission Bypass", "Spoofing", "Android"]
    },
    {
        "slug": "ios-push-notification-spoofing",
        "title": "iOS Push Notification Action Response Spoofing",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS", "Push Notifications", "Authentication"],
        "description": "iOS notifications can have 'Actions' (buttons) that allow the user to respond directly from the lock screen. A vulnerability occurs if the app processes these action responses without verifying the state of the application or the authenticity of the response. If an attacker can trigger a local notification with a spoofed action identifier, or if they can intercept and replay an action response, they might be able to trick the app into performing an action (like 'Confirm Payment') that the user did not actually authorize.",
        "impact": "The technical impact is the execution of unauthorized actions via the notification system. This bypasses the intended user interaction flow. Business impact includes financial loss due to fraudulent confirmations and a loss of user trust in the app's notification system.",
        "mitigations": [
            "Verify the application state and user authentication level before processing a notification action.",
            "Use unique, non-predictable identifiers for notification actions.",
            "Implement a second-factor check or a 'challenge' for high-value actions triggered from a notification.",
            "Do not include sensitive data in the notification payload itself.",
            "Sign the notification payload and verify the signature on the device."
        ],
        "cwe_ids": ["CWE-290", "CWE-345"],
        "owasp_refs": ["MASVS-AUTH-1"],
        "cve_ids": [],
        "scenario": "A smart home app has a notification for 'Unrecognized person at the door' with a 'Unlock Door' action. An attacker sends a spoofed local notification to the user's phone. The user, distracted, accidentally clicks 'Unlock Door', and the app processes the action without re-authenticating the user.",
        "references": [
            "https://developer.apple.com/documentation/usernotifications/handling_notifications_and_notification_actions",
            "https://www.nowsecure.com/blog/2019/02/12/how-to-secure-ios-push-notifications/"
        ],
        "tags": ["Notification Spoofing", "Auth Bypass", "iOS"]
    },
    {
        "slug": "android-scoped-storage-traversal",
        "title": "Android Scoped Storage Directory Traversal via SAF",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "File System", "Scoped Storage"],
        "description": "Scoped Storage on Android restricts apps to their own directories. However, apps often use the 'Storage Access Framework' (SAF) to let users pick a directory or file. A vulnerability occurs if the app receives a 'Uri' from the SAF and then uses it to construct file paths without proper sanitization. By using '..%2f' (URL-encoded dots and slashes) or other path traversal techniques in the 'displayName' or other metadata of the selected file, an attacker-controlled file provider can trick the app into reading or writing files outside of the user-selected directory.",
        "impact": "The technical impact is a Scoped Storage bypass, allowing for arbitrary file read or write. This can lead to the theft of sensitive data from other apps or the compromise of the victim app's own internal files. Business impact includes the exposure of private user documents and the potential for device-wide data theft.",
        "mitigations": [
            "Never use the metadata of a 'Uri' (like 'OpenableColumns.DISPLAY_NAME') to construct a file path.",
            "Use the 'ContentResolver' to open streams directly from the 'Uri' instead of converting it to a File object.",
            "Sanitize any strings used in file path construction, removing or escaping traversal characters.",
            "Validate that the resulting canonical path is still within the expected directory.",
            "Use the most restrictive SAF intents (e.g., 'ACTION_OPEN_DOCUMENT' instead of 'ACTION_OPEN_DOCUMENT_TREE')."
        ],
        "cwe_ids": ["CWE-22", "CWE-59"],
        "owasp_refs": ["MASVS-STORAGE-1"],
        "cve_ids": ["CVE-2021-0308"],
        "scenario": "A document editor app lets users select a folder to save their work. An attacker-controlled 'File Provider' app is selected by the user. When the editor app asks for the name of the file to save, the malicious provider returns '../../../../data/data/com.victim.app/shared_prefs/auth.xml', which the editor app then overwrites with the user's document.",
        "references": [
            "https://developer.android.com/about/versions/11/privacy/storage",
            "https://medium.com/androiddevelopers/modern-user-storage-on-android-e9469e862339"
        ],
        "tags": ["Path Traversal", "Scoped Storage", "Android"]
    },
    {
        "slug": "ios-pasteboard-monitoring",
        "title": "iOS UIPasteboard Sensitive Information Monitoring",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["iOS", "Clipboard", "Privacy"],
        "description": "The iOS 'UIPasteboard' is a shared resource. While iOS 14+ introduced a notification when an app reads the clipboard, a malicious app running in the background (or foreground) can still frequently poll the pasteboard. If a user copies sensitive information like passwords, credit card numbers, or 2FA codes from one app, any other app on the device can capture this data. A vulnerability exists if an app does not clear the pasteboard after sensitive data is copied or if it fails to use the 'secure' pasteboard options.",
        "impact": "The technical impact is the disclosure of sensitive data copied by the user. This is a passive data theft vulnerability. Business impact includes the loss of user credentials and the compromise of accounts, leading to financial fraud and privacy violations.",
        "mitigations": [
            "Use 'KPBSetItemsOptions' with 'expirationDate' to automatically clear sensitive data from the clipboard.",
            "Implement a 'Clear Clipboard' button for users after they copy a password.",
            "Use the 'local' pasteboard option ('UIPasteboardOptionLocalOnly') to prevent data from syncing to other devices via Handoff.",
            "Avoid putting sensitive data in the clipboard altogether; use secure sharing mechanisms if possible.",
            "Educate users about the risks of copying and pasting sensitive information."
        ],
        "cwe_ids": ["CWE-200", "CWE-522"],
        "owasp_refs": ["MASVS-STORAGE-1"],
        "cve_ids": [],
        "scenario": "A user copies their 24-word cryptocurrency recovery seed from a secure wallet app. A malicious 'Free Flashlight' app running on the same device monitors the UIPasteboard every second and successfully steals the seed phrase the moment it is copied.",
        "references": [
            "https://developer.apple.com/documentation/uikit/uipasteboard",
            "https://www.theverge.com/2020/6/26/21304228/tiktok-ios-14-clipboard-access-notification-privacy"
        ],
        "tags": ["Information Disclosure", "Clipboard", "iOS"]
    },
    {
        "slug": "android-webview-symlink-traversal",
        "title": "Android WebView Cross-Origin File Access via Symlinks",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Android", "WebView", "File System"],
        "description": "Android WebViews can be configured to allow file access ('setAllowFileAccess(true)'). A sophisticated vulnerability occurs when an attacker uses a symbolic link (symlink) to bypass the 'Same-Origin Policy' for file URLs. If an app saves an attacker-controlled file (e.g., a downloaded HTML file) into a public directory and then opens it in a WebView, the attacker's HTML can contain a symlink that points to the app's private 'databases' or 'shared_prefs' folder. When the WebView follows the symlink, it can read the sensitive files and send them to an external server.",
        "impact": "The technical impact is the bypass of the WebView's sandbox and the theft of the application's private data. This is a critical information disclosure vulnerability. Business impact includes the mass exfiltration of user session tokens and PII.",
        "mitigations": [
            "Disable file access in WebViews ('setAllowFileAccess(false)') unless absolutely necessary.",
            "Disable 'setAllowFileAccessFromFileURLs(false)' and 'setAllowUniversalAccessFromFileURLs(false)'.",
            "Never open files from external or untrusted directories in a WebView.",
            "If file access is needed, use a 'WebViewAssetLoader' to serve files from a secure, internal path.",
            "Sanitize any files before saving them to the device to ensure they don't contain symlinks."
        ],
        "cwe_ids": ["CWE-59", "CWE-200"],
        "owasp_refs": ["MASVS-PLATFORM-2"],
        "cve_ids": ["CVE-2020-6506"],
        "scenario": "A PDF viewer app uses a WebView to render HTML-based documents. An attacker sends a 'malicious.html' file to the user. The file contains a symlink named 'leak' pointing to the app's internal SQLite database. When the app opens 'malicious.html', the JavaScript in the file reads 'leak' and exfiltrates the database.",
        "references": [
            "https://developer.android.com/reference/android/webkit/WebSettings#setAllowFileAccess(boolean)",
            "https://bugs.chromium.org/p/chromium/issues/detail?id=1083819"
        ],
        "tags": ["WebView", "Symlink Traversal", "Data Theft"]
    },
    {
        "slug": "react-native-debug-menu-leak",
        "title": "React Native Debug Menu Leakage in Production",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["React Native", "Build Process", "Information Disclosure"],
        "description": "React Native apps include a 'Debug Menu' that provides powerful tools like 'Reload', 'Debug JS Remotely', and 'Toggle Inspector'. While this menu should only be available in development builds, it's possible to accidentally leave it accessible in production builds (e.g., if the 'DEV' flag is misconfigured or if a custom shaking-detection logic is used). An attacker who can trigger this menu can gain deep insights into the app's structure, view sensitive state data, and even potentially execute arbitrary JavaScript via the remote debugger.",
        "impact": "The technical impact is a massive information disclosure and potential RCE in the JS context. It allows an attacker to bypass many security controls and manipulate the application's behavior. Business impact includes the exposure of intellectual property (source code) and the total compromise of the application's integrity.",
        "mitigations": [
            "Ensure that all production builds are made with the 'release' flag enabled.",
            "Strictly audit the codebase for any manual triggers of the React Native DevMenu.",
            "Use ProGuard or R8 to strip out debug-related code and resources from the final APK/IPA.",
            "Implement automated checks in the CI/CD pipeline to verify that debug features are disabled.",
            "Verify the value of '__DEV__' in the code and ensure it is 'false' in production."
        ],
        "cwe_ids": ["CWE-489", "CWE-215"],
        "owasp_refs": ["MASVS-RESILIENCE-2"],
        "cve_ids": [],
        "scenario": "A developer forgets to remove a 'Shake to report bug' library that unintentionally also triggers the React Native DevMenu. A malicious user shakes their phone while using the app, opens the DevMenu, and uses the 'Element Inspector' to find the hardcoded API key used for the backend.",
        "references": [
            "https://reactnative.dev/docs/debugging",
            "https://www.nowsecure.com/blog/2019/04/18/vulnerability-react-native-debug-menu-in-production/"
        ],
        "tags": ["Information Disclosure", "Debug Mode", "React Native"]
    },
    {
        "slug": "android-custom-tab-cookie-theft",
        "title": "Android Custom Tab Cookie Theft via Overlay",
        "category_slug": "mobile",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Android", "Custom Tabs", "Phishing"],
        "description": "Android Custom Tabs are used to provide a seamless browser experience within an app. While they are more secure than WebViews (as they share the browser's cookies and sandbox), they are still susceptible to UI-based attacks. An attacker can launch a transparent or partially visible Activity on top of a Custom Tab. By carefully positioning an overlay that looks like the Custom Tab's UI (e.g., the URL bar or a login button), the attacker can trick the user into entering credentials into the malicious overlay instead of the legitimate site, or 'tapjack' the user into performing actions.",
        "impact": "Technically, this is a phishing and clickjacking attack. It allows an attacker to steal credentials from a site that the user trusts and is already logged into. Business impact includes the compromise of third-party accounts (like Google or Facebook) and the loss of user confidence in the app's security.",
        "mitigations": [
            "Use 'CustomTabsIntent.setCanEnterDarkTheme' and other UI-customization features carefully to ensure the Custom Tab is clearly distinguishable.",
            "Monitor for 'onStop' and 'onPause' events to detect when another Activity might be covering yours.",
            "Educate users to always check the URL bar in the Custom Tab for the correct domain.",
            "Implement 'Tapjacking' protection in your own activities by using 'setFilterTouchesWhenObscured(true)'.",
            "Consider using a full browser for highly sensitive authentication flows if Custom Tab security is a concern."
        ],
        "cwe_ids": ["CWE-451", "CWE-1021"],
        "owasp_refs": ["MASVS-PLATFORM-2"],
        "cve_ids": [],
        "scenario": "An app opens a Custom Tab to a banking site for payment. A malicious app on the device detects the launch and immediately displays a transparent overlay with a fake 'Login' button exactly over the real one. The user taps the button, and their credentials are captured by the malicious overlay.",
        "references": [
            "https://developer.chrome.com/docs/android/custom-tabs/",
            "https://owasp.org/www-community/attacks/Clickjacking"
        ],
        "tags": ["Phishing", "Clickjacking", "Custom Tabs"]
    }
]
