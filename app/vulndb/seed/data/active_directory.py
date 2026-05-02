AD_VULNS = [
    {
        "slug": "kerberoasting",
        "title": "Kerberoasting",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Kerberoasting is an offline credential attack targeting Active Directory service accounts. "
            "Any authenticated domain user can request Kerberos TGS (Ticket Granting Service) tickets "
            "for accounts with ServicePrincipalNames (SPNs). These tickets are encrypted with the "
            "service account's NTLM hash and can be requested without triggering alerts. The attacker "
            "exports the encrypted ticket and performs offline dictionary or brute-force attacks "
            "to recover the plaintext password."
        ),
        "impact": (
            "Service accounts used for SQL Server, IIS, SharePoint, and other enterprise applications "
            "often have high privileges and use weak, rarely-rotated passwords. Cracked credentials "
            "can provide direct access to critical systems, database servers, or pathways to Domain "
            "Admin. The attack is entirely passive once the ticket is obtained, generating minimal logs."
        ),
        "mitigations": [
            "Use Group Managed Service Accounts (gMSA) which have 240-character auto-rotating passwords",
            "Enforce strong, complex passwords (25+ characters) for all accounts with SPNs",
            "Audit SPN assignments and remove SPNs from accounts that don't require them",
            "Enable AES encryption for Kerberos and deprecate RC4 (which is faster to crack offline)",
            "Monitor for anomalous TGS-REQ requests using SIEM rules on Event ID 4769",
        ],
        "cwe_ids": ["CWE-522", "CWE-916"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A penetration tester runs Rubeus kerberoast against a domain and obtains TGS tickets for "
            "svc-sql, svc-backup, and svc-iis. The svc-sql account hash cracks in 4 hours using hashcat "
            "with a wordlist, revealing 'Summer2022!'. The account has local admin on all SQL servers."
        ),
        "references": [
            "https://attack.mitre.org/techniques/T1558/003/",
            "https://adsecurity.org/?p=2293",
        ],
        "tags": ["kerberos", "active-directory", "credential-attack", "windows", "privilege-escalation"],
    },
    {
        "slug": "asrep-roasting",
        "title": "AS-REP Roasting",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "AS-REP Roasting targets Active Directory accounts that have Kerberos pre-authentication "
            "disabled (the 'Do not require Kerberos preauthentication' flag). Without pre-authentication, "
            "an attacker can send an AS-REQ for any such account without knowing the password, and the "
            "KDC will respond with an AS-REP message containing encrypted data using the account's "
            "NTLM hash. This response can be cracked offline without ever authenticating to the domain."
        ),
        "impact": (
            "Unlike Kerberoasting, AS-REP Roasting requires no domain credentials — it can be executed "
            "unauthenticated with only a username list. If any targeted account has a weak password, "
            "the attacker gains valid domain credentials from outside the network perimeter. "
            "These accounts are frequently service or legacy accounts with elevated privileges."
        ),
        "mitigations": [
            "Require Kerberos pre-authentication for all accounts; audit accounts with this flag disabled",
            "Run Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} regularly to detect violations",
            "Enforce strong passwords on any accounts where pre-auth must remain disabled",
            "Enable AES encryption to make offline cracking significantly slower",
            "Alert on AS-REQ messages without pre-authentication using Event ID 4768 with Failure Code 0x0",
        ],
        "cwe_ids": ["CWE-522", "CWE-308"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker enumerates usernames via LDAP anonymously and finds 'helpdesk_svc' has "
            "pre-auth disabled. Using GetNPUsers.py they retrieve the AS-REP hash and crack it offline "
            "in 2 hours to 'Helpdesk1'. The account has access to the IT helpdesk ticketing system "
            "containing employee personal data."
        ),
        "references": [
            "https://attack.mitre.org/techniques/T1558/004/",
        ],
        "tags": ["kerberos", "active-directory", "credential-attack", "windows", "preauthentication"],
    },
    {
        "slug": "pass-the-hash",
        "title": "Pass the Hash (PtH)",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Pass the Hash is a lateral movement technique that allows an attacker to authenticate to "
            "Windows services using a captured NTLM password hash without knowing the actual plaintext "
            "password. NTLM hashes can be extracted from LSASS memory using Mimikatz, from SAM database "
            "dumps, or from NTDS.dit. The extracted hash is then used directly with tools like "
            "Impacket's psexec.py, crackmapexec, or Mimikatz's sekurlsa::pth to authenticate to "
            "SMB shares, WMI, RDP (NLA disabled), and other NTLM-authenticated services."
        ),
        "impact": (
            "Pass the Hash enables rapid lateral movement across Windows environments, especially when "
            "administrator accounts share common passwords. A single hash from a helpdesk machine with "
            "a local admin account may authenticate against hundreds of workstations if local admin "
            "password reuse is prevalent. Domain admin hash capture leads to complete domain compromise."
        ),
        "mitigations": [
            "Deploy LAPS (Local Administrator Password Solution) to randomize local admin passwords per machine",
            "Enable Credential Guard to protect LSASS and prevent hash extraction",
            "Disable NTLM authentication where Kerberos is available; block NTLMv1 entirely",
            "Implement privileged access workstations (PAWs) and tiered admin models",
            "Monitor for Event ID 4624 (Logon Type 3) with NtLmSsp authentication from unexpected sources",
        ],
        "cwe_ids": ["CWE-294", "CWE-522"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "After compromising a developer's workstation, an attacker dumps LSASS memory and extracts "
            "the local Administrator hash. Using crackmapexec they spray the hash across the /24 subnet "
            "and authenticate successfully to 47 machines sharing the same local admin password. "
            "One of these machines has a Domain Admin logged in, yielding their credentials."
        ),
        "references": [
            "https://attack.mitre.org/techniques/T1550/002/",
            "https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/credential-guard",
        ],
        "tags": ["lateral-movement", "ntlm", "active-directory", "windows", "mimikatz"],
    },
    {
        "slug": "pass-the-ticket",
        "title": "Pass the Ticket (PtT)",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Pass the Ticket abuses Kerberos by injecting stolen or forged Kerberos tickets into the "
            "current logon session. TGT (Ticket Granting Tickets) and TGS (Service Tickets) can be "
            "extracted from LSASS memory using tools like Mimikatz (sekurlsa::tickets) or Rubeus. "
            "The stolen tickets are then injected into a new session, granting the attacker the "
            "Kerberos identity of the ticket owner without needing their password or NTLM hash."
        ),
        "impact": (
            "Pass the Ticket enables impersonation of any domain user whose Kerberos tickets are "
            "available in memory. TGTs valid for up to 10 hours allow full impersonation across the "
            "Kerberos realm. When combined with overpass-the-hash (requesting a TGT using an NTLM hash), "
            "attackers can achieve persistent identity without the original credentials."
        ),
        "mitigations": [
            "Enable Credential Guard to prevent ticket extraction from LSASS",
            "Reduce Kerberos ticket lifetime to 4 hours and set renewable lifetime to 8 hours",
            "Monitor for anomalous Kerberos TGT requests (Event ID 4768) from unusual source machines",
            "Deploy privileged access workstations to isolate admin Kerberos tickets",
            "Implement CrowdStrike Falcon or similar EDR to detect LSASS memory access",
        ],
        "cwe_ids": ["CWE-294"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker with local admin on a compromised server extracts all Kerberos tickets from "
            "LSASS using Rubeus dump. They find a TGT for a Domain Admin who recently logged in remotely. "
            "Injecting the TGT into their session, they use it to access the SYSVOL share and extract "
            "Group Policy files containing scheduled task credentials."
        ),
        "references": [
            "https://attack.mitre.org/techniques/T1550/003/",
        ],
        "tags": ["kerberos", "active-directory", "lateral-movement", "windows", "ticket-abuse"],
    },
    {
        "slug": "golden-ticket",
        "title": "Golden Ticket Attack",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "A Golden Ticket is a forged Kerberos TGT created using the NTLM hash of the KRBTGT account — "
            "the account responsible for signing all Kerberos tickets in an Active Directory domain. "
            "Once the KRBTGT hash is extracted (typically via DCSync or NTDS.dit extraction), an attacker "
            "can forge TGTs for any user, with any group memberships, valid for any duration (up to the "
            "maximum Kerberos policy). These tickets are valid regardless of the actual account's status."
        ),
        "impact": (
            "Golden Tickets represent the most severe persistence mechanism in Active Directory. A ticket "
            "forged with domain SID and KRBTGT hash can impersonate any domain or enterprise admin, "
            "including disabled or non-existent accounts. The only remediation is resetting KRBTGT "
            "password twice, which causes service interruptions. Attackers have maintained Golden Ticket "
            "access for years in breached environments."
        ),
        "mitigations": [
            "Reset the KRBTGT account password twice (with a delay) if compromise is suspected",
            "Rotate KRBTGT password proactively every 180 days using the Microsoft KRBTGT Reset Script",
            "Monitor for Kerberos tickets with lifetimes exceeding domain policy (Event ID 4769)",
            "Detect Golden Tickets by looking for tickets with anomalous PAC data or group membership",
            "Implement Microsoft Defender for Identity (formerly ATA) to detect Golden Ticket usage",
        ],
        "cwe_ids": ["CWE-294", "CWE-287"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "After performing DCSync to extract all domain hashes, an attacker uses the KRBTGT hash "
            "to forge a Golden Ticket for a non-existent user 'backdooradmin' with Domain Admin "
            "group membership. Six months after the incident is 'resolved', they reuse the ticket "
            "to re-enter the environment — the KRBTGT was never reset."
        ),
        "references": [
            "https://adsecurity.org/?p=1515",
            "https://attack.mitre.org/techniques/T1558/001/",
        ],
        "tags": ["kerberos", "active-directory", "persistence", "windows", "krbtgt", "golden-ticket"],
    },
    {
        "slug": "dcsync",
        "title": "DCSync Attack",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "DCSync is a credential dumping technique that impersonates a Domain Controller by using "
            "Active Directory replication APIs (MS-DRSR). Any account with the DS-Replication-Get-Changes-All "
            "privilege (typically Domain Admins, Enterprise Admins, and Domain Controllers) can request "
            "password hashes for any account, including KRBTGT, directly from the DC over the network "
            "using tools like Mimikatz's lsadump::dcsync or Impacket's secretsdump.py."
        ),
        "impact": (
            "DCSync allows mass extraction of all domain account hashes without ever logging into a "
            "Domain Controller or accessing NTDS.dit on disk. The extracted hashes can be used for "
            "Pass the Hash, cracked offline, or used to create Golden Tickets. Obtaining the KRBTGT "
            "hash via DCSync is the prerequisite for creating Golden Tickets."
        ),
        "mitigations": [
            "Restrict DS-Replication-Get-Changes-All to only actual Domain Controllers (not user accounts)",
            "Audit DACL on domain NC head for unexpected accounts with replication rights using ADACLScanner",
            "Monitor for replication requests from non-DC machines using Event IDs 4662 (operation 1131f968)",
            "Implement tiered administration to prevent DA accounts from being used on workstations",
            "Use Microsoft Defender for Identity to detect DCSync patterns",
        ],
        "cwe_ids": ["CWE-284", "CWE-522"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A compromised Exchange server has an account with WriteDACL on the domain object due to "
            "Exchange's excessive AD permissions. An attacker grants their compromised account "
            "replication rights via PowerShell, then runs secretsdump.py to DCSync and dump all "
            "39,000 domain account hashes in under two minutes."
        ),
        "references": [
            "https://attack.mitre.org/techniques/T1003/006/",
            "https://adsecurity.org/?p=1729",
        ],
        "tags": ["dcsync", "active-directory", "credential-dumping", "windows", "replication"],
    },
    {
        "slug": "bloodhound-acl-abuse",
        "title": "Active Directory ACL/ACE Abuse",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Active Directory objects (users, groups, computers, GPOs) have Access Control Entries (ACEs) "
            "that define which principals can perform actions on them. Misconfigured ACEs — often "
            "accumulated through years of IT operations and automated provisioning — grant non-admin "
            "users GenericAll, WriteDACL, GenericWrite, or ForceChangePassword rights on sensitive "
            "objects. BloodHound visualizes these attack paths, revealing chains from a standard user "
            "account to Domain Admin through ACL abuse."
        ),
        "impact": (
            "An attacker who discovers an ACL path from their compromised account to a privileged object "
            "can escalate privileges silently. GenericAll on a group allows self-addition; WriteDACL "
            "allows granting yourself any right; ForceChangePassword allows resetting a password without "
            "knowing the current one. These actions leave minimal audit trails and can be executed "
            "entirely via LDAP without touching disk."
        ),
        "mitigations": [
            "Run BloodHound regularly to identify and remediate attack paths to Domain Admin",
            "Use PowerView's Find-InterestingDomainAcl to enumerate dangerous ACEs",
            "Remove unnecessary ACEs, especially those inherited from broken inheritance chains",
            "Implement Protected Users security group for all privileged accounts",
            "Enable enhanced AD auditing (Event IDs 4738, 4728, 5136) and alert on privilege group changes",
        ],
        "cwe_ids": ["CWE-284", "CWE-269"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "BloodHound reveals: compromised user 'jsmith' has GenericWrite on computer 'WS-HELPDESK01', "
            "which has an active session from Domain Admin 'admin_dave'. The attacker sets an SPN on "
            "WS-HELPDESK01, kerberoasts admin_dave's session, and pivots to Domain Admin."
        ),
        "references": [
            "https://bloodhound.readthedocs.io/en/latest/",
            "https://attack.mitre.org/techniques/T1222/",
        ],
        "tags": ["active-directory", "acl", "bloodhound", "privilege-escalation", "windows"],
    },
    {
        "slug": "printnightmare",
        "title": "PrintNightmare (Windows Print Spooler RCE/LPE)",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "PrintNightmare (CVE-2021-1675 / CVE-2021-34527) is a family of vulnerabilities in the "
            "Windows Print Spooler service affecting all Windows versions. The remote code execution "
            "variant allows any authenticated domain user to install printer drivers by calling "
            "RpcAddPrinterDriverEx with a UNC path to an attacker-controlled SMB share containing a "
            "malicious DLL. The local privilege escalation variant allows a standard user to achieve "
            "SYSTEM on a local machine."
        ),
        "impact": (
            "PrintNightmare RCE on a Domain Controller allows any authenticated domain user to achieve "
            "SYSTEM-level code execution on the DC, instantly granting full domain compromise without "
            "any prior privilege. The vulnerability affected all Windows Server versions with Print "
            "Spooler enabled (which is the default) and had a CVSS score of 8.8."
        ),
        "mitigations": [
            "Apply Microsoft security patches KB5004945 and subsequent cumulative updates",
            "Disable the Print Spooler service on Domain Controllers and systems that don't need printing",
            "If disabling is not possible, restrict Point and Print to specific print servers via Group Policy",
            "Block outbound SMB from workstations to prevent driver installation from external UNC paths",
            "Monitor for anomalous Print Spooler activity and DLL loading events",
        ],
        "cwe_ids": ["CWE-269", "CWE-284"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2021-1675", "CVE-2021-34527"],
        "scenario": (
            "A junior helpdesk employee's account is phished. The attacker uses their domain credentials "
            "with a PrintNightmare exploit to call AddPrinterDriverEx on the primary Domain Controller, "
            "loading a malicious DLL from an SMB share and achieving SYSTEM. The entire domain is "
            "compromised within 15 minutes of initial access."
        ),
        "references": [
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527",
            "https://www.kb.cert.org/vuls/id/383432",
        ],
        "tags": ["windows", "active-directory", "rce", "print-spooler", "cve", "domain-compromise"],
    },
    {
        "slug": "zerologon",
        "title": "Zerologon (CVE-2020-1472)",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Zerologon (CVE-2020-1472) is a cryptographic vulnerability in the Netlogon Remote Protocol "
            "(MS-NRPC). Due to insecure use of AES-CFB8 with all-zero IV, an attacker can set a Domain "
            "Controller's computer account password to an empty string in approximately 256 attempts "
            "(taking ~3 seconds) without any credentials. This allows the attacker to impersonate any "
            "domain computer, including the DC, and perform DCSync to extract all domain hashes."
        ),
        "impact": (
            "Zerologon has a CVSS score of 10.0 and requires zero authentication. From network access "
            "to full domain compromise takes under 10 seconds. An attacker can reset the DC machine "
            "account password, DCSync to extract all credentials including KRBTGT, and achieve "
            "persistence before any detection occurs. Unpatched DCs exposed to untrusted networks "
            "are trivially compromised."
        ),
        "mitigations": [
            "Apply Microsoft patch MS20-049 (August 2020) and subsequent cumulative updates immediately",
            "Enable Enforcement Mode for Netlogon after patching all domain clients",
            "Monitor for Event ID 5805 (Netlogon secure channel failed) as an indicator of exploitation",
            "Segment Domain Controllers from workstation VLANs to limit network access",
            "Implement Microsoft Defender for Identity detection rules for Zerologon exploitation",
        ],
        "cwe_ids": ["CWE-330", "CWE-338"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2020-1472"],
        "scenario": (
            "An attacker gains access to the corporate network via a compromised IoT device. With only "
            "network connectivity to the Domain Controller, they run the Zerologon exploit, reset the "
            "DC computer account password in 3 seconds, perform DCSync over the null session, extract "
            "all domain hashes, and create a Domain Admin account — all before the next AV scan cycle."
        ),
        "references": [
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1472",
            "https://www.secura.com/blog/zero-logon",
        ],
        "tags": ["windows", "active-directory", "netlogon", "cve", "domain-compromise", "unauthenticated"],
    },
    {
        "slug": "adcs-esc1",
        "title": "ADCS ESC1 — Misconfigured Certificate Templates",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Active Directory Certificate Services (ADCS) ESC1 exploits misconfigured certificate "
            "templates that allow low-privileged users to request certificates with arbitrary Subject "
            "Alternative Names (SANs). When a template has 'Enrollee Supplies Subject' enabled and is "
            "enrollable by Domain Users, an attacker can request a certificate for any domain account — "
            "including Domain Admin or KRBTGT — and use it for Kerberos authentication (PKINIT) to "
            "obtain a TGT as that account."
        ),
        "impact": (
            "ESC1 allows full domain compromise from any domain user account. An attacker can obtain "
            "a certificate for a Domain Admin account, use it to request a Kerberos TGT, perform "
            "UnPAC-the-Hash to extract the NTLM hash, and achieve Pass the Hash or DCSync. "
            "ADCS is present in a large majority of enterprise Active Directory environments, and "
            "ESC1 misconfigurations are extremely common due to template inheritance from built-in templates."
        ),
        "mitigations": [
            "Run Certify.exe or Certipy to enumerate vulnerable certificate templates in your environment",
            "Remove 'CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT' from templates enrollable by standard users",
            "Require CA manager approval for templates that must allow custom SANs",
            "Enable LDAP signing and channel binding to prevent relay attacks on certificate enrollment",
            "Monitor for unusual certificate enrollment requests using Event ID 4886 on the CA",
        ],
        "cwe_ids": ["CWE-295", "CWE-269"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "Certipy reveals a certificate template 'UserTemplate' enrollable by Domain Users with "
            "CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT. An attacker runs: "
            "certipy req -target CA01 -template UserTemplate -upn administrator@corp.local "
            "and uses the resulting certificate to obtain a TGT for the domain administrator, "
            "completing domain compromise in under 5 minutes."
        ),
        "references": [
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
            "https://github.com/GhostPack/Certify",
        ],
        "tags": ["adcs", "active-directory", "certificate", "privilege-escalation", "windows", "pki"],
    },
    {
        "slug": "adcs-esc8",
        "title": "ADCS ESC8 — NTLM Relay to AD CS HTTP Enrollment",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "ADCS ESC8 exploits the lack of extended protection for authentication (EPA) and HTTPS "
            "enforcement on Active Directory Certificate Services web enrollment endpoints (/certsrv). "
            "An attacker can perform NTLM relay attacks — coercing a target machine (e.g., DC$) to "
            "authenticate via NTLM using techniques like PetitPotam or Printer Bug — and relay those "
            "credentials to the ADCS enrollment endpoint to request a machine certificate for the DC, "
            "enabling full domain compromise."
        ),
        "impact": (
            "ESC8 combined with PetitPotam coercion allows domain compromise with no initial privileges "
            "beyond network access. An attacker relays DC$ credentials to obtain a Domain Controller "
            "certificate, uses it to retrieve the DC's NTLM hash via PKINIT (UnPAC-the-Hash), "
            "and performs DCSync for full domain credential extraction."
        ),
        "mitigations": [
            "Enable Extended Protection for Authentication (EPA) on all IIS-based ADCS enrollment endpoints",
            "Enforce HTTPS with HSTS on ADCS web enrollment to prevent NTLM relay",
            "Disable NTLM authentication on ADCS endpoints where Kerberos can be used",
            "Block EFSRPC and MS-RPRN coercion using firewall rules or Defender for Identity",
            "Apply KB5005413 and configure LDAP signing/channel binding on Domain Controllers",
        ],
        "cwe_ids": ["CWE-295", "CWE-319"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker with no credentials uses PetitPotam to coerce the Domain Controller to "
            "authenticate to their ntlmrelayx listener, which relays the DC$ NTLM authentication to "
            "/certsrv, obtaining a certificate for DC$. Using the certificate with Rubeus, they retrieve "
            "the DC's NTLM hash and DCSync the entire domain."
        ),
        "references": [
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
        ],
        "tags": ["adcs", "active-directory", "ntlm-relay", "petitpotam", "windows", "esc8"],
    },
    {
        "slug": "petitpotam",
        "title": "PetitPotam — NTLM Coercion via MS-EFSRPC",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "PetitPotam exploits the MS-EFSRPC (Encrypting File System Remote Protocol) interface to "
            "force a target Windows machine — including Domain Controllers — to authenticate to an "
            "attacker-controlled server using NTLM. By calling EfsRpcOpenFileRaw or other EFSRPC "
            "methods with a UNC path pointing to the attacker's machine, the target is forced to "
            "initiate NTLM authentication. This coercion is a prerequisite for NTLM relay attacks "
            "against LDAP, ADCS, and SMB."
        ),
        "impact": (
            "PetitPotam coercion combined with NTLM relay to ADCS enables zero-credential domain "
            "compromise. The attack is unauthenticated in its original form against older Windows versions. "
            "Even in authenticated variants, any domain user can trigger DC authentication, enabling "
            "relay to LDAP with RBCD (Resource-Based Constrained Delegation) or ADCS enrollment."
        ),
        "mitigations": [
            "Disable the EFS service (Encrypting File System) on Domain Controllers if not required",
            "Enable LDAP signing and LDAP channel binding to prevent relay to LDAP",
            "Enable EPA on ADCS to prevent relay to certificate enrollment",
            "Apply the Microsoft patch for CVE-2021-36942 to restrict unauthenticated EFS calls",
            "Block inbound NTLM with NetLogon by enabling the 'Refuse all' NTLM policy on DCs",
        ],
        "cwe_ids": ["CWE-319", "CWE-294"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2021-36942"],
        "scenario": (
            "An attacker runs petitpotam.py targeting DC01, forcing it to authenticate via NTLM to "
            "their ntlmrelayx instance. The relay forwards DC01$ authentication to the ADCS enrollment "
            "endpoint, issuing a machine certificate. The attacker uses it to perform UnPAC-the-Hash "
            "and extract the Domain Controller's NTLM hash."
        ),
        "references": [
            "https://github.com/topotam/PetitPotam",
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36942",
        ],
        "tags": ["active-directory", "ntlm-coercion", "petitpotam", "windows", "relay"],
    },
    {
        "slug": "rbcd-attack",
        "title": "Resource-Based Constrained Delegation (RBCD) Abuse",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Resource-Based Constrained Delegation (RBCD) abuse allows privilege escalation by modifying "
            "the msDS-AllowedToActOnBehalfOfOtherIdentity attribute on a target computer account. Any "
            "principal with GenericWrite, GenericAll, or WriteDACL on a machine can configure RBCD, "
            "then use S4U2Self and S4U2Proxy extensions to impersonate any domain user (including "
            "Domain Admins) and request service tickets to the target machine."
        ),
        "impact": (
            "RBCD abuse enables privilege escalation to local administrator on target machines without "
            "any knowledge of credentials. Combined with a computer account (which any domain user can "
            "create by default up to 10 times), an attacker can escalate from domain user to local "
            "admin on any machine where they have write access to the computer object."
        ),
        "mitigations": [
            "Set the ms-DS-MachineAccountQuota to 0 to prevent standard users from creating computer accounts",
            "Remove unnecessary GenericWrite/GenericAll ACEs from computer objects",
            "Monitor for changes to msDS-AllowedToActOnBehalfOfOtherIdentity attribute (Event ID 5136)",
            "Restrict who can join machines to the domain using GPO settings",
            "Use Protected Users group and tiered administration to protect privileged accounts",
        ],
        "cwe_ids": ["CWE-269", "CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker with a compromised domain user account that has GenericWrite on WS-FINANCE01 "
            "creates a new computer account 'FakeComputer$', configures RBCD on WS-FINANCE01 to trust "
            "FakeComputer$, then uses S4U2Proxy to impersonate Administrator and obtains a service "
            "ticket to the CIFS service on WS-FINANCE01, gaining local admin access."
        ),
        "references": [
            "https://eladshamir.com/2019/01/28/Wagging-the-Dog.html",
            "https://attack.mitre.org/techniques/T1134/001/",
        ],
        "tags": ["active-directory", "delegation", "kerberos", "rbcd", "windows", "privilege-escalation"],
    },
    {
        "slug": "ldap-signing-bypass",
        "title": "LDAP Signing and Channel Binding Not Enforced",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "LDAP signing prevents NTLM relay attacks against Active Directory LDAP by requiring that "
            "all LDAP traffic be signed (integrity-protected). LDAP channel binding prevents relay "
            "attacks that bypass signing by binding the LDAP authentication to the TLS channel. "
            "When neither is enforced (the Windows Server default until recently), attackers can relay "
            "captured NTLM authentication from other protocols directly to LDAP to create computer "
            "accounts, modify ACLs, or add accounts to privileged groups."
        ),
        "impact": (
            "Without LDAP signing and channel binding, any successful NTLM coercion (PetitPotam, "
            "Printer Bug, PrivExchange) can be relayed to LDAP to make persistent and privileged "
            "changes to the Active Directory database. This includes adding Domain Admin accounts, "
            "configuring RBCD, or granting DCSync rights — all without cracking any passwords."
        ),
        "mitigations": [
            "Enable LDAP server signing (Domain Controller: LDAP server signing requirements = Require signing)",
            "Enable LDAP channel binding via the LdapEnforceChannelBinding registry key",
            "Apply Microsoft's ADV190023 advisory and subsequent patches",
            "Monitor for LDAP connections without signing using network detection tools",
            "Enable LDAPS (LDAP over TLS) and enforce it for all directory queries",
        ],
        "cwe_ids": ["CWE-319", "CWE-294"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker triggers PetitPotam coercion against a Domain Controller and relays its "
            "NTLM authentication to LDAP using ntlmrelayx with --delegate-access. Without LDAP signing "
            "enforcement, they successfully configure RBCD on the DC and gain local admin on the Domain Controller."
        ),
        "references": [
            "https://docs.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-signing-channel-binding-requirements",
        ],
        "tags": ["active-directory", "ldap", "ntlm-relay", "windows", "signing"],
    },
    {
        "slug": "ntds-dit-extraction",
        "title": "NTDS.dit Extraction",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "NTDS.dit is the Active Directory database file stored on all Domain Controllers at "
            "C:\\Windows\\NTDS\\NTDS.dit. It contains the password hashes for all domain accounts. "
            "An attacker with Domain Admin access can extract it using ntdsutil, Windows VSS shadow "
            "copies, or direct file copy after taking the DC offline. Combined with the SYSTEM registry "
            "hive (which contains the boot key needed to decrypt the hashes), the entire domain "
            "credential database can be extracted and cracked offline."
        ),
        "impact": (
            "NTDS.dit extraction provides all current and historical NTLM hashes for every domain "
            "account, including KRBTGT, all admin accounts, and all service accounts. These hashes "
            "can be used directly for Pass the Hash attacks, cracked offline for plaintext passwords, "
            "or used to create Golden and Silver Tickets. It represents total and persistent domain compromise."
        ),
        "mitigations": [
            "Restrict Domain Controller access to only authorized administrators using tiered access model",
            "Enable enhanced file auditing on NTDS.dit and SYSTEM registry hive access (Event IDs 4656, 4663)",
            "Deploy CrowdStrike or similar EDR that detects ntdsutil and VSS-based hash extraction",
            "Implement just-in-time domain admin access with approval workflows",
            "Regularly check for unauthorized volume shadow copies on Domain Controllers",
        ],
        "cwe_ids": ["CWE-522", "CWE-312"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "After gaining Domain Admin via Kerberoasting, an attacker runs: "
            "ntdsutil 'ac i ntds' 'ifm' 'create full c:\\temp\\dump' q q, "
            "copies the dump off the DC via SMB, and extracts all 12,000 NTLM hashes using secretsdump.py. "
            "Within 48 hours, 3,000 hashes are cracked, including the CFO and CEO accounts."
        ),
        "references": [
            "https://attack.mitre.org/techniques/T1003/003/",
        ],
        "tags": ["active-directory", "ntds-dit", "credential-dumping", "windows", "domain-controller"],
    },
    {
        "slug": "gpp-password-exposure",
        "title": "Group Policy Preferences (GPP) Password Exposure",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Group Policy Preferences (GPP) allowed administrators to set local account passwords, "
            "drive mappings, and service configurations via XML files stored in SYSVOL. These XML "
            "files encrypted passwords using AES-256, but Microsoft published the static encryption "
            "key in documentation (MS-GPPREF). Any authenticated domain user can read SYSVOL, "
            "find Groups.xml or Services.xml files containing cpassword attributes, and decrypt "
            "them using the published key or tools like Get-GPPPassword."
        ),
        "impact": (
            "GPP-stored passwords frequently belong to local administrator accounts pushed via GPO "
            "to thousands of workstations simultaneously. Decrypting one cpassword entry may yield "
            "a password valid on every machine in an OU, enabling mass lateral movement. "
            "Although Microsoft released MS14-025 to prevent new GPP password creation, existing "
            "entries in legacy environments remain exploitable."
        ),
        "mitigations": [
            "Run Get-GPPPassword or PowerSploit to identify and remove all existing cpassword entries from SYSVOL",
            "Apply MS14-025 to prevent new GPP passwords from being created",
            "Replace GPP-based password management with LAPS for local administrator accounts",
            "Audit SYSVOL for all XML files containing 'cpassword' attributes",
            "Monitor SYSVOL read operations for non-domain-controller machines using file access auditing",
        ],
        "cwe_ids": ["CWE-321", "CWE-312"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2014-1812"],
        "scenario": (
            "A penetration tester runs Get-GPPPassword against SYSVOL and finds a Groups.xml file "
            "from 2016 with a cpassword for local Administrator. Decrypting it yields 'LocalAdmin2016!'. "
            "Testing across the environment, this password authenticates to 847 out of 900 workstations."
        ),
        "references": [
            "https://adsecurity.org/?p=2288",
            "https://support.microsoft.com/en-us/topic/ms14-025-vulnerability-in-group-policy-preferences",
        ],
        "tags": ["active-directory", "gpp", "sysvol", "credential-exposure", "windows", "lateral-movement"],
    },
    {
        "slug": "domain-trust-abuse",
        "title": "Active Directory Domain Trust Abuse",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "Active Directory domain and forest trusts create authenticated relationships between "
            "security boundaries. Misconfigured trusts — such as bidirectional trusts where one "
            "should be one-way, or SID History enabled trusts — allow attackers who have compromised "
            "a child domain to escalate to the parent domain (or forest root) using SID history "
            "injection, forged inter-realm Kerberos tickets, or trust key extraction."
        ),
        "impact": (
            "Trust abuse enables forest-level compromise from a single child domain takeover. "
            "An attacker with Enterprise Admin in a child domain can forge a Kerberos ticket with "
            "the Enterprise Admin SID in the SID History field, achieving Enterprise Admin access "
            "to the forest root domain. In organizations with multiple trusted forests, a single "
            "compromised domain can cascade to partner organizations."
        ),
        "mitigations": [
            "Enable SID filtering (Quarantine) on all external trusts to prevent SID History abuse",
            "Audit all domain trusts with nltest /domain_trusts and review necessity",
            "Disable SID History attribute on all trusts that don't explicitly require it",
            "Implement selective authentication on trusts to limit which users can authenticate across trust boundaries",
            "Monitor for inter-realm TGTs with unusual SID values in the PAC",
        ],
        "cwe_ids": ["CWE-284", "CWE-269"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "After compromising the 'dev.corp.local' child domain, an attacker extracts the inter-realm "
            "trust key using Mimikatz lsadump::trust. They forge a Kerberos ticket with the Enterprise "
            "Admin SID (S-1-5-21-root-519) in the extra SIDs field and use it to access the forest "
            "root domain controller with Enterprise Admin privileges."
        ),
        "references": [
            "https://adsecurity.org/?p=1640",
            "https://attack.mitre.org/techniques/T1484/002/",
        ],
        "tags": ["active-directory", "domain-trust", "kerberos", "windows", "privilege-escalation"],
    },
    {
        "slug": "lsass-credential-dumping",
        "title": "LSASS Memory Credential Dumping",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "The Windows Local Security Authority Subsystem Service (LSASS) manages authentication "
            "and caches credential material including NTLM hashes, Kerberos tickets, and in older "
            "configurations plaintext passwords (WDigest). Attackers with local admin or SYSTEM "
            "privileges can dump LSASS memory using Mimikatz (sekurlsa::logonpasswords), Task Manager, "
            "ProcDump, comsvcs.dll MiniDump, or direct syscall-based techniques to extract cached credentials."
        ),
        "impact": (
            "LSASS dumping yields credentials for all users with active or cached logon sessions on "
            "the machine. On frequently used machines (jump boxes, RDP servers, file servers), this "
            "commonly includes domain admin or service account credentials. These credentials enable "
            "lateral movement, persistence, and direct access to sensitive systems without triggering "
            "additional authentication events."
        ),
        "mitigations": [
            "Enable Credential Guard (requires Secure Boot and UEFI) to protect LSASS in a VSM",
            "Enable RunAsPPL (Protected Process Light) for LSASS via registry: RunAsPPL = dword:1",
            "Ensure WDigest authentication is disabled (UseLogonCredential = 0)",
            "Deploy EDR with LSASS access tamper detection and response capability",
            "Enable Windows Defender Attack Surface Reduction rule: Block credential stealing from LSASS",
        ],
        "cwe_ids": ["CWE-522", "CWE-312"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "After obtaining local admin on a DevOps build server via a vulnerable Jenkins instance, "
            "an attacker dumps LSASS with: rundll32.exe comsvcs.dll MiniDump <lsass_pid> lsass.dmp full. "
            "The dump contains NTLM hashes and Kerberos tickets for 8 developers and 2 DevOps service "
            "accounts with access to production deployment pipelines."
        ),
        "references": [
            "https://attack.mitre.org/techniques/T1003/001/",
            "https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/credential-guard",
        ],
        "tags": ["active-directory", "lsass", "credential-dumping", "windows", "mimikatz"],
    },
    {
        "slug": "silver-ticket",
        "title": "Silver Ticket Attack",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "A Silver Ticket is a forged Kerberos Service Ticket (TGS) created using the NTLM hash of "
            "a service account or computer account. Unlike Golden Tickets, Silver Tickets do not require "
            "the KRBTGT hash — only the hash of the account running the target service (e.g., CIFS, "
            "HOST, HTTP, MSSQL). Silver Tickets are forged locally and never touch a Domain Controller, "
            "making them extremely difficult to detect with standard logging."
        ),
        "impact": (
            "Silver Tickets provide persistent, stealthy access to specific services on target machines. "
            "A Silver Ticket for CIFS grants file share access; for HOST it enables WMI and remote "
            "scheduled task creation; for MSSQL it grants database access. Since they never contact "
            "the DC, event logs on the DC show no authentication events, and detection relies entirely "
            "on endpoint visibility."
        ),
        "mitigations": [
            "Enable PAC validation so services verify tickets with the Domain Controller",
            "Rotate computer account passwords regularly (default is 30 days, can be enforced via GPO)",
            "Use gMSA for service accounts to ensure automatic 30-day password rotation",
            "Enable Defender for Identity and configure Silver Ticket detection rules",
            "Deploy honeypot SPNs with monitoring to detect anomalous ticket requests",
        ],
        "cwe_ids": ["CWE-294", "CWE-287"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a SQL Server service account (svc-sql) via Kerberoasting. "
            "Using the cracked password, they create a Silver Ticket for the MSSQL SPN and authenticate "
            "to all SQL Server instances in the environment as sysadmin — without triggering any "
            "Domain Controller authentication events."
        ),
        "references": [
            "https://adsecurity.org/?p=2011",
            "https://attack.mitre.org/techniques/T1558/002/",
        ],
        "tags": ["kerberos", "active-directory", "silver-ticket", "windows", "persistence"],
    },
    {
        "slug": "ad-recycle-bin-data-recovery",
        "title": "Active Directory Deleted Object Recovery for Reconnaissance",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Windows", "Active Directory"],
        "description": (
            "When the Active Directory Recycle Bin feature is enabled, deleted objects including user "
            "accounts, computer accounts, and groups are preserved in a tombstoned state for a "
            "configurable period. Any authenticated domain user can query the Recycle Bin container "
            "using LDAP and enumerate deleted accounts, including historical service accounts with "
            "SPNs, historical admin accounts, and former group memberships. This provides attackers "
            "with valuable reconnaissance data about the environment's history and configuration."
        ),
        "impact": (
            "Deleted service accounts may have their SPNs preserved and their last-set passwords still "
            "valid if the password was not changed before deletion. An attacker can use deleted SPN "
            "data for Kerberoasting or identify historically privileged accounts that may still have "
            "active credentials in third-party systems or password managers."
        ),
        "mitigations": [
            "Restrict read access to the Deleted Objects container to Domain Admins only",
            "Ensure all service account passwords are rotated before account deletion",
            "Audit access to the CN=Deleted Objects container using enhanced AD auditing",
            "Review and clean up the Recycle Bin container periodically",
        ],
        "cwe_ids": ["CWE-284", "CWE-200"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker queries the AD Recycle Bin and discovers 'svc-payroll' was deleted last month "
            "with an SPN of MSSQLSvc/payroll-db:1433 still attached. The account's password hadn't "
            "been changed before deletion, and the hash (retrieved from an old NTDS backup found on a "
            "file share) is still valid on the payroll database server."
        ),
        "references": [
            "https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-",
        ],
        "tags": ["active-directory", "reconnaissance", "windows", "recycle-bin", "deleted-objects"],
    },
    {
        "slug": "exchange-privexchange",
        "title": "PrivExchange — Exchange Server Privilege Escalation",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Windows", "Active Directory", "Exchange"],
        "description": (
            "PrivExchange exploits two issues: Exchange servers have excessive Active Directory privileges "
            "(WriteDACL on the domain object) inherited from historical design decisions, and Exchange's "
            "EWS PushSubscription API can be abused to force Exchange to authenticate to an attacker-controlled "
            "host. By relaying Exchange's NTLM authentication to LDAP and using the WriteDACL right, an "
            "attacker can grant themselves DCSync privileges and dump all domain hashes."
        ),
        "impact": (
            "Any authenticated Exchange user can trigger the server-side NTLM authentication. Relaying "
            "it to LDAP with Exchange's high-privileged machine account grants the attacker DCSync "
            "rights on the domain, enabling full domain credential extraction. This converts email "
            "access into domain admin in environments running Exchange on-premises."
        ),
        "mitigations": [
            "Apply Exchange Cumulative Updates that remove excessive AD permissions",
            "Run the Exchange HealthChecker script to identify and remediate ACL issues",
            "Enable LDAP signing and channel binding to prevent relay to LDAP",
            "Disable EWS PushSubscription for non-admin users via Exchange RBAC",
            "Monitor for NTLM authentication from Exchange server machine accounts to unexpected hosts",
        ],
        "cwe_ids": ["CWE-284", "CWE-269"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2019-0724", "CVE-2019-0686"],
        "scenario": (
            "A helpdesk user authenticates to OWA and triggers a PushSubscription API call pointing to "
            "the attacker's machine. The attacker relays Exchange's machine account NTLM auth to LDAP, "
            "uses Exchange's WriteDACL to grant themselves DS-Replication rights, runs DCSync, and "
            "compromises the domain — all from a single helpdesk account."
        ),
        "references": [
            "https://dirkjanm.io/abusing-exchange-one-api-call-away-from-domain-admin/",
        ],
        "tags": ["active-directory", "exchange", "privexchange", "ntlm-relay", "windows", "privilege-escalation"],
    },
]
