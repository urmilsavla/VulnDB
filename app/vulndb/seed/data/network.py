VULNERABILITIES = [

    {
        "slug": "ssl-tls-misconfiguration",
        "title": "SSL/TLS Misconfiguration",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "High",
        "platform_tags": ["network", "web"],
        "tags": ["pentest", "network", "tls", "ssl", "misconfiguration"],
        "description": (
            "SSL/TLS misconfigurations encompass a range of weaknesses in the configuration of encrypted transport "
            "layer protocols. Common issues include support for deprecated protocol versions (SSLv2, SSLv3, TLS 1.0, "
            "TLS 1.1), weak cipher suites (RC4, DES, 3DES, NULL ciphers, EXPORT ciphers), self-signed or expired "
            "certificates, certificates with weak key sizes (RSA < 2048 bits), missing certificate revocation "
            "checking, absence of HSTS, and incorrect certificate chain ordering. These weaknesses expose encrypted "
            "communications to decryption and interception attacks."
        ),
        "impact": (
            "Depending on the specific misconfiguration: decryption of communications via BEAST, POODLE, DROWN, "
            "SWEET32, and LUCKY13 attacks; SSL stripping via absent HSTS; man-in-the-middle attacks via certificate "
            "validation failures; and session hijacking via RC4 stream cipher weaknesses."
        ),
        "mitigations": [
            "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1 — support only TLS 1.2 and TLS 1.3.",
            "Configure a strong cipher suite order prioritising ECDHE and AES-GCM — disable RC4, DES, 3DES, and NULL ciphers.",
            "Implement HSTS with a minimum max-age of 1 year, includeSubDomains, and submit to the preload list.",
            "Use RSA 2048+ or ECDSA 256+ key sizes for all certificates.",
            "Enable OCSP Stapling for efficient certificate revocation checking without client privacy leakage.",
        ],
        "cwe_ids": ["CWE-326", "CWE-327"],
        "owasp_refs": ["OWASP A02:2021 - Cryptographic Failures"],
        "cve_ids": ["CVE-2014-3566"],
        "scenario": None,
        "references": ["https://testssl.sh/", "https://ssllabs.com/ssltest/"],
    },
    {
        "slug": "default-credentials",
        "title": "Default Credentials",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "Critical",
        "platform_tags": ["network", "web"],
        "tags": ["pentest", "network", "credentials", "misconfiguration"],
        "description": (
            "Network devices, management interfaces, databases, and application frameworks ship with default "
            "credentials that are publicly documented and must be changed before deployment. When administrators "
            "fail to change default credentials, any attacker who identifies the device or service type can "
            "immediately authenticate with vendor-published defaults. Common targets include routers, switches, "
            "firewalls, IP cameras, printers, network management systems, database servers, CI/CD platforms, "
            "and application management consoles."
        ),
        "impact": (
            "Immediate administrative access to the device or service, enabling configuration changes, network "
            "traffic interception, lateral movement, data exfiltration, credential harvesting, and use of the "
            "device as a pivot point into internal network segments."
        ),
        "mitigations": [
            "Change all default credentials before deploying any network device, service, or application to production.",
            "Implement a hardening checklist for every device and service type that explicitly includes credential rotation.",
            "Use a password manager or secrets management system to track and rotate service credentials.",
            "Scan the network periodically with tools like Shodan (external) and Nessus/OpenVAS (internal) for default credential exposure.",
            "Enforce network segmentation so management interfaces are not accessible from general network segments.",
        ],
        "cwe_ids": ["CWE-1392", "CWE-255"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "An internal network scan discovers a Cisco router management interface at 192.168.1.1. "
            "Attempting the default credentials admin/admin immediately grants full administrative access. "
            "The router's configuration is dumped, revealing VPN credentials and network topology."
        ),
        "references": ["https://www.cisa.gov/news-events/alerts/2024/09/17/cisa-releases-advisory-default-credentials"],
    },
    {
        "slug": "subdomain-takeover",
        "title": "Subdomain Takeover",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "High",
        "platform_tags": ["network", "web"],
        "tags": ["pentest", "bugbounty", "dns", "subdomain"],
        "description": (
            "Subdomain takeover occurs when a DNS record (CNAME, A, AAAA) points to an external service "
            "(GitHub Pages, S3 bucket, Heroku, Azure, Netlify, Shopify) that has been decommissioned or whose "
            "resource has been deleted. An attacker can claim the underlying external resource, configure it "
            "to serve content, and then serve arbitrary responses from the organisation's subdomain. The attack "
            "is particularly dangerous because the malicious content appears to be hosted by the legitimate "
            "organisation's domain."
        ),
        "impact": (
            "Serving malicious content under a trusted subdomain enables phishing with legitimate-looking URLs, "
            "cookie theft scoped to the parent domain, and bypassing same-origin policy restrictions. "
            "A subdomain of victim.com can read cookies set for .victim.com, enabling session hijacking "
            "across the entire domain."
        ),
        "mitigations": [
            "Remove CNAME records pointing to decommissioned external services before or immediately after service termination.",
            "Implement DNS record auditing processes — regularly scan for dangling DNS records pointing to unregistered resources.",
            "Use tools like Subjack, SubOver, or nuclei to continuously monitor for takeable subdomains.",
            "When decommissioning services, follow a checklist that includes DNS record removal.",
            "Monitor for unexpected content changes on all subdomain endpoints.",
        ],
        "cwe_ids": ["CWE-350"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "staging.company.com has a CNAME pointing to company-staging.github.io. "
            "The GitHub Pages site was deleted months ago. An attacker creates a GitHub account and registers "
            "company-staging.github.io, hosts a credential phishing page, and sends phishing emails — "
            "the link shows staging.company.com and passes reputation filters."
        ),
        "references": ["https://hackerone.com/reports/beginner-subdomain-takeover"],
    },
    {
        "slug": "dns-zone-transfer",
        "title": "DNS Zone Transfer (AXFR)",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "Medium",
        "platform_tags": ["network"],
        "tags": ["pentest", "network", "dns", "reconnaissance"],
        "description": (
            "DNS zone transfer (AXFR query) is a mechanism for replicating DNS zone data between primary and "
            "secondary name servers. When a DNS server is misconfigured to allow zone transfers from any source "
            "(not just authorised secondary servers), an attacker can retrieve the complete DNS zone file, which "
            "includes all hostnames, IP addresses, subdomains, MX records, and internal naming conventions. This "
            "provides a comprehensive map of the organisation's infrastructure and significantly accelerates "
            "reconnaissance."
        ),
        "impact": (
            "Complete enumeration of all DNS records including internal hostnames, mail servers, VPN gateways, "
            "development servers, and infrastructure components. This intelligence accelerates targeted attacks "
            "against discovered internal systems and reveals network architecture."
        ),
        "mitigations": [
            "Restrict zone transfers to explicitly authorised secondary DNS server IP addresses only.",
            "Configure TSIG (Transaction SIGnature) authentication for zone transfers between authorised servers.",
            "Use split-horizon DNS to prevent internal DNS records from being accessible externally.",
            "Regularly audit DNS server configurations and test for zone transfer exposure.",
            "Monitor for AXFR queries in DNS server logs and alert on requests from unexpected sources.",
        ],
        "cwe_ids": ["CWE-200"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "dig AXFR @ns1.company.com company.com returns the full zone file containing "
            "dev.company.com, internal-vpn.company.com, hr-portal.company.com, db-primary.company.com — "
            "revealing the entire internal infrastructure map to an unauthenticated attacker."
        ),
        "references": ["https://www.netsparker.com/blog/web-security/zone-transfer-attack-prevent/"],
    },
    {
        "slug": "smb-relay-attack",
        "title": "SMB Relay / NTLM Relay Attack",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "Critical",
        "platform_tags": ["network"],
        "tags": ["pentest", "network", "windows", "smb", "ntlm", "lateral-movement"],
        "description": (
            "SMB relay attacks exploit the NTLM authentication protocol by intercepting authentication attempts "
            "and relaying them to other hosts on the network. When a victim machine is induced to authenticate "
            "to the attacker's machine (via LLMNR/NBT-NS poisoning, malicious file shares, or phishing), the "
            "attacker captures the NTLM challenge/response and immediately relays it to another target host, "
            "authenticating as the victim without cracking the password. If the victim has administrative "
            "privileges on the target, this grants full administrative access."
        ),
        "impact": (
            "Lateral movement and privilege escalation across Windows networks — the attacker can authenticate "
            "as the victim user to any service accepting NTLM. With administrator-level victims, this typically "
            "leads to domain controller compromise and complete Active Directory takeover."
        ),
        "mitigations": [
            "Enable SMB Signing on all Windows hosts — this prevents relay attacks by requiring signed SMB messages.",
            "Disable NTLMv1 and configure systems to use NTLMv2 at minimum — prefer Kerberos.",
            "Disable LLMNR and NBT-NS to prevent NTLM authentication coercion via poisoning.",
            "Implement network segmentation to limit lateral movement paths between host segments.",
            "Apply Protected Users group membership to privileged accounts — this prevents NTLM authentication for those accounts.",
        ],
        "cwe_ids": ["CWE-294", "CWE-300"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2017-0144"],
        "scenario": (
            "An attacker runs Responder on the corporate network to poison LLMNR responses. "
            "When a user's machine tries to access a non-existent share and broadcasts an LLMNR query, "
            "the attacker intercepts the NTLM authentication and relays it to the domain controller using ntlmrelayx. "
            "If SMB signing is disabled, a new domain admin account is created."
        ),
        "references": ["https://byt3bl33d3r.github.io/practical-guide-to-ntlm-relaying-in-2017-aka-getting-a-foothold-in-under-5-minutes.html"],
    },
    {
        "slug": "cloud-metadata-imds",
        "title": "Cloud Instance Metadata Service (IMDS) Exposure",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "Critical",
        "platform_tags": ["network", "cloud", "web"],
        "tags": ["pentest", "cloud", "aws", "gcp", "azure", "imds"],
        "description": (
            "Cloud providers expose instance metadata via a link-local HTTP endpoint (169.254.169.254 on AWS, "
            "GCP, and Azure) accessible only from within the instance. This endpoint provides IAM role credentials, "
            "instance identity documents, network configuration, and user data scripts that may contain secrets. "
            "The IMDSv1 (AWS) requires no authentication — any process or SSRF vulnerability with network access "
            "can query it. Unrestricted access to the IMDS from within an application enables credential theft "
            "leading to cloud environment compromise."
        ),
        "impact": (
            "Retrieval of temporary IAM credentials attached to the instance role, enabling API-level access "
            "to all cloud services the role can access — S3 data, RDS databases, Secrets Manager, EC2 management, "
            "and potentially other accounts in AWS Organizations. This was the root cause of the Capital One breach."
        ),
        "mitigations": [
            "Enforce IMDSv2 on all AWS EC2 instances — it requires a PUT request to obtain a session token first, preventing SSRF-based access.",
            "Apply the principle of least privilege to instance IAM roles — attach only required permissions.",
            "Block application processes from accessing 169.254.169.254 using iptables or security group rules where IMDS is not needed.",
            "Audit instance IAM role permissions regularly and remove overpermissioned policies.",
            "Monitor CloudTrail for credentials usage from unexpected IPs or services.",
        ],
        "cwe_ids": ["CWE-918", "CWE-200"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "An SSRF vulnerability allows an attacker to force the application server to fetch: "
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/AppRole. "
            "The response contains AccessKeyId, SecretAccessKey, and Token. "
            "The attacker uses these credentials to list and download all S3 buckets."
        ),
        "references": ["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"],
    },
    {
        "slug": "s3-bucket-misconfiguration-network",
        "title": "S3 Bucket Public Access / Misconfiguration",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "High",
        "platform_tags": ["network", "cloud"],
        "tags": ["pentest", "cloud", "aws", "s3", "misconfiguration"],
        "description": (
            "AWS S3 buckets that are configured with public access permissions expose their contents to the "
            "internet. Misconfigurations include public bucket ACLs (public-read, public-read-write), overly "
            "permissive bucket policies granting s3:GetObject to principal *, disabled Block Public Access "
            "settings, and world-writable buckets allowing content injection. S3 misconfigurations have been "
            "responsible for some of the largest data breaches in history, exposing billions of records."
        ),
        "impact": (
            "Public read access exposes all stored data — PII, backups, credentials, application code, logs, "
            "and business documents — to unauthenticated download. Public write access enables malicious file "
            "injection, website defacement (for static website hosting), and using the bucket as malware distribution infrastructure."
        ),
        "mitigations": [
            "Enable S3 Block Public Access at both the account and bucket level for all buckets not requiring public access.",
            "Audit bucket policies and ACLs — remove any statements granting access to principal * or AllUsers.",
            "Enable S3 server access logging and CloudTrail data events to detect unauthorised access.",
            "Use S3 Object Ownership with BucketOwnerEnforced to disable ACLs entirely.",
            "Run regular automated scans using tools like ScoutSuite, Prowler, or AWS Trusted Advisor for misconfigured buckets.",
        ],
        "cwe_ids": ["CWE-732", "CWE-284"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "A company stores customer backups in s3://company-backups. The bucket policy contains: "
            "{'Principal': '*', 'Action': 's3:GetObject', 'Effect': 'Allow'}. "
            "Any unauthenticated user can enumerate and download all backup files containing customer PII and credentials."
        ),
        "references": ["https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"],
    },
    {
        "slug": "weak-ssh-configuration",
        "title": "Weak SSH Configuration",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "High",
        "platform_tags": ["network"],
        "tags": ["pentest", "network", "ssh", "misconfiguration"],
        "description": (
            "SSH servers with weak configurations present multiple attack surfaces. Common issues include: "
            "permitting root login directly over SSH, allowing password authentication instead of key-based "
            "authentication (enabling brute force), using weak host key algorithms, permitting deprecated "
            "key exchange algorithms, SSH version 1 support, no login attempt rate limiting, and running on "
            "the default port 22 (trivially scanned). Compromising SSH access typically yields complete server control."
        ),
        "impact": (
            "Successful SSH compromise yields full command-line access to the server with the authenticated user's "
            "privileges. Root SSH access provides complete server ownership — file access, process control, "
            "network access, and persistence capability."
        ),
        "mitigations": [
            "Disable password authentication — require public key authentication only (PasswordAuthentication no).",
            "Disable direct root login (PermitRootLogin no) — use sudo for privilege escalation.",
            "Implement fail2ban or equivalent to rate-limit and block repeated authentication failures.",
            "Restrict SSH access using AllowUsers/AllowGroups and firewall rules to permitted source IPs.",
            "Use Ed25519 or RSA-4096 keys; disable DSA and ECDSA with weak curves.",
        ],
        "cwe_ids": ["CWE-287", "CWE-521"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "An internet-facing server accepts SSH with password authentication on port 22. "
            "A brute force attack using a credential list against common usernames succeeds with: "
            "username=ubuntu, password=ubuntu123. Full server access is obtained."
        ),
        "references": ["https://www.ssh.com/academy/ssh/sshd_config"],
    },
    {
        "slug": "exposed-admin-interfaces",
        "title": "Exposed Administrative Interfaces",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "High",
        "platform_tags": ["network", "web"],
        "tags": ["pentest", "network", "misconfiguration", "admin"],
        "description": (
            "Administrative and management interfaces (database admin panels, Kubernetes dashboards, CI/CD consoles, "
            "monitoring systems, network device web UIs) that are exposed to the internet or broad internal networks "
            "without adequate authentication represent a critical attack surface. Common examples include exposed "
            "phpMyAdmin, Kubernetes API server, Jenkins, Grafana, Consul, Redis, MongoDB, and Elasticsearch "
            "instances reachable from the internet or any internal network client without authentication."
        ),
        "impact": (
            "Direct access to exposed admin interfaces grants control over the managed system — database access and "
            "exfiltration, infrastructure control, CI/CD pipeline manipulation (supply chain attack vector), "
            "and pivoting to connected systems."
        ),
        "mitigations": [
            "Place all administrative interfaces behind a VPN — never expose them directly to the internet.",
            "Require strong authentication with MFA for all administrative interfaces.",
            "Apply network-level access controls restricting admin interface access to specific management IPs.",
            "Regularly scan internet-exposed services with Shodan and external scanners to detect inadvertent exposure.",
            "Disable or remove administrative interfaces that are not actively required.",
        ],
        "cwe_ids": ["CWE-284", "CWE-306"],
        "owasp_refs": ["OWASP A05:2021 - Security Misconfiguration"],
        "cve_ids": [],
        "scenario": (
            "A Kubernetes API server is accessible from the internet on port 6443. "
            "The RBAC policy grants unauthenticated access to the /api endpoint (anonymous auth enabled). "
            "An attacker enumerates all pods, deploys a privileged container, and mounts the host filesystem."
        ),
        "references": ["https://kubernetes.io/docs/reference/access-authn-authz/authentication/"],
    },
    {
        "slug": "snmp-misconfiguration",
        "title": "SNMP Default Community String",
        "parent_slug": None,
        "category_slug": "network",
        "severity": "Medium",
        "platform_tags": ["network"],
        "tags": ["pentest", "network", "snmp", "misconfiguration"],
        "description": (
            "SNMP (Simple Network Management Protocol) uses community strings as shared secrets for authentication. "
            "Devices using default community strings (public for read, private for write) are widely documented and "
            "trivially guessable. SNMPv1 and SNMPv2c transmit community strings in plaintext, enabling interception "
            "on shared network segments. The write community string allows modification of network device "
            "configurations, routing tables, and interface settings."
        ),
        "impact": (
            "Read access via SNMP exposes network device configuration, routing tables, ARP tables, interface "
            "statistics, and system information useful for network mapping. Write access via the write community "
            "string enables modification of routing configurations, potentially redirecting traffic or causing "
            "network disruptions."
        ),
        "mitigations": [
            "Change all SNMP community strings from defaults — use long, random strings for required read/write access.",
            "Migrate to SNMPv3 which provides authentication (MD5/SHA) and encryption (DES/AES) rather than plaintext community strings.",
            "Restrict SNMP access using ACLs to only authorised management hosts.",
            "Disable SNMP entirely on devices where it is not required for management.",
            "Firewall SNMP ports (161/UDP, 162/UDP) from all external network access.",
        ],
        "cwe_ids": ["CWE-255", "CWE-321"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A network scan discovers a Cisco switch responding on UDP 161. "
            "snmpwalk -c public -v2c 10.0.0.1 returns the full MIB tree including interface configurations, "
            "routing table, and connected device ARP cache — mapping the entire internal network segment."
        ),
        "references": ["https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/xe-16/snmp-xe-16-book/nm-snmp-cfg-snmp-support.html"],
    },
]
