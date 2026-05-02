AD_EXTENDED_VULNS = [
    {
        "slug": "adcs-esc3-certificate-request-agent",
        "title": "ADCS ESC3: Certificate Request Agent Abuse",
        "category_slug": "active-directory",
        "parent_slug": "adcs-esc1",
        "severity": "High",
        "platform_tags": ["Active Directory", "ADCS"],
        "description": (
            "Active Directory Certificate Services (ADCS) ESC3 exploitation involves a certificate template "
            "that allows a 'Certificate Request Agent' (Enrollment Agent) to request a certificate on behalf "
            "of another user. If a template has the 'Certificate Request Agent' EKU and allows low-privileged "
            "users to enroll, an attacker can obtain an Enrollment Agent certificate. They can then use "
            "this certificate to sign a certificate request for a highly privileged user (e.g., a Domain Admin) "
            "on another template that requires an Enrollment Agent signature and allows for authentication."
        ),
        "impact": (
            "Successful ESC3 exploitation leads to full domain compromise. An attacker can impersonate any "
            "domain user, including administrative accounts, by generating valid authentication "
            "certificates in their name. This bypasses traditional password-based security and "
            "is difficult to detect without specialized ADCS auditing."
        ),
        "mitigations": [
            "Remove the 'Certificate Request Agent' EKU from templates unless strictly necessary",
            "Restrict enrollment rights on Enrollment Agent templates to highly trusted personnel",
            "Enable 'CA manager approval' for any template that uses Enrollment Agent signatures",
            "Monitor for 'Enroll On Behalf Of' (EOBO) events in the Certificate Services logs",
            "Regularly audit all published certificate templates for insecure EKU combinations",
        ],
        "cwe_ids": ["CWE-287", "CWE-269"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker finds a template named 'EnrollmentAgent' available to 'Domain Users'. They enroll "
            "and receive a certificate. They then find a 'UserAuthentication' template that requires "
            "an Enrollment Agent signature. They use their EA certificate to request a new certificate "
            "for 'Administrator', allowing them to log in as the Domain Admin."
        ),
        "references": [
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
            "https://www.ghostpack.io/blog/adcs-esc3-exploitation/",
        ],
        "tags": ["adcs", "esc3", "enrollment-agent", "privilege-escalation"],
    },
    {
        "slug": "entra-id-connect-sync-account-privesc",
        "title": "Entra ID Connect Sync Account Privilege Escalation",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Active Directory", "Azure AD", "Entra ID"],
        "description": (
            "Entra ID Connect (formerly Azure AD Connect) uses a specialized service account (usually "
            "starting with 'MSOL_') to synchronize data between on-premises AD and Entra ID. This "
            "account is granted 'Replicating Directory Changes' permissions, which are equivalent to "
            "DCSync rights. If an attacker compromises the server running Entra ID Connect, they "
            "can extract the password for the MSOL account from the local database or memory and "
            "use it to perform a DCSync attack against the domain controller to steal all user hashes."
        ),
        "impact": (
            "Compromise of the Entra ID Connect service account is effectively a compromise of the "
            "entire Active Directory domain. It allows for the extraction of the KRBTGT hash and "
            "all other account credentials, leading to permanent persistence and full domain control."
        ),
        "mitigations": [
            "Treat the Entra ID Connect server as a Tier 0 asset and apply maximum security controls",
            "Restrict access to the Entra ID Connect server to only authorized domain administrators",
            "Use 'ADSyncConfig' to harden the service account permissions and minimize its privileges",
            "Monitor for DCSync operations (Directory Replication events) from the Entra ID Connect server",
            "Implement EDR and robust logging on the server to detect credential dumping attempts",
        ],
        "cwe_ids": ["CWE-269", "CWE-522"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker gains local admin access to the Entra ID Connect server through a lateral "
            "movement attack. They run a script to decrypt the MSOL account password from the "
            "local SQL database and then use Mimikatz to perform a DCSync and obtain the Domain "
            "Admin's NTLM hash."
        ),
        "references": [
            "https://vbscriggy.com/azure-ad-connect-password-extraction/",
            "https://adsecurity.org/?p=3756",
        ],
        "tags": ["entra-id", "azure-ad-connect", "dcsync", "privilege-escalation"],
    },
    {
        "slug": "entra-id-prt-theft-lateral-movement",
        "title": "Entra ID Primary Refresh Token (PRT) Theft",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Windows", "Azure AD", "Entra ID"],
        "description": (
            "The Primary Refresh Token (PRT) is a key artifact in Entra ID (Azure AD) authentication on "
            "Windows devices. It is used to obtain access tokens for cloud applications without "
            "prompting for MFA. If an attacker gains access to a user's session on a registered "
            "device, they can use specialized tools (like Roadtoken or Mimikatz) to request a "
            "new PRT or use the existing one to authenticate to cloud services as that user, "
            "effectively bypassing MFA."
        ),
        "impact": (
            "PRT theft allows attackers to bypass MFA and access a user's cloud applications "
            "(e.g., Office 365, Azure Portal). This can lead to sensitive data exfiltration, "
            "further lateral movement into the cloud environment, and long-term persistence "
            "as the stolen token can be used for extended periods."
        ),
        "mitigations": [
            "Enable Windows Hello for Business or TPM-backed PRTs to prevent easy extraction",
            "Implement Conditional Access policies that require 'Compliant' or 'Hybrid Joined' devices",
            "Use Microsoft Intune to enforce device health and security configurations",
            "Monitor for unusual sign-in locations or patterns using Entra ID Identity Protection",
            "Restrict local administrative privileges on user workstations to prevent credential dumping",
        ],
        "cwe_ids": ["CWE-287", "CWE-522"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker sends a phishing email and gains a foothold on a user's Windows laptop. "
            "Using a tool to interact with the local BrowserCore.exe process, they extract "
            "the PRT and use it on their own machine to log into the user's SharePoint "
            "without being prompted for MFA."
        ),
        "references": [
            "https://dirkjanm.io/abusing-azure-ad-sso-with-the-primary-refresh-token/",
            "https://learn.microsoft.com/en-us/entra/identity/devices/concept-primary-refresh-token",
        ],
        "tags": ["entra-id", "prt", "mfa-bypass", "token-theft"],
    },
    {
        "slug": "ad-drs-abuse-shadow-credentials",
        "title": "Active Directory Shadow Credentials Abuse",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Active Directory"],
        "description": (
            "Shadow Credentials exploit the 'msDS-KeyCredentialLink' attribute on AD objects. "
            "If an attacker has 'GenericWrite' or 'WriteProperty' rights over a computer or "
            "user object, they can add a new public key to this attribute. This allows the "
            "attacker to authenticate as that object using PKINIT (Kerberos over certificates), "
            "obtaining the object's NTLM hash or a TGT. This is particularly effective for "
            "escalating from a compromised account with write access to a Domain Controller "
            "or another high-value target."
        ),
        "impact": (
            "Shadow Credentials provide a stealthy way to gain full control over an AD object "
            "without changing its password or using traditional credential dumping. It "
            "allows for persistence and lateral movement that is often overlooked by "
            "legacy security monitoring tools."
        ),
        "mitigations": [
            "Audit AD for users/groups with 'Write' permissions over sensitive objects",
            "Monitor changes to the 'msDS-KeyCredentialLink' attribute (Event ID 4662)",
            "Restrict the use of PKINIT to only necessary accounts and use strong certificate policies",
            "Implement the 'Protected Users' group for high-privilege accounts to limit Kerberos delegation",
            "Use tools like BloodHound to identify and remediate risky ACL paths in the domain",
        ],
        "cwe_ids": ["CWE-269", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a 'Server Operators' account and realizes they have write "
            "permissions over a Domain Controller computer object. They use 'Whisker' to add "
            "a shadow credential to the DC, request a TGT for the DC's account, and then "
            "perform a DCSync to dump the entire domain database."
        ),
        "references": [
            "https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-takeover-3c3d51661609",
            "https://eladshamir.com/2021/06/18/Shadow-Credentials.html",
        ],
        "tags": ["active-directory", "shadow-credentials", "kerberos", "privilege-escalation"],
    },
    {
        "slug": "gpo-lateral-movement-scheduled-task",
        "title": "GPO-Based Lateral Movement via Scheduled Tasks",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Active Directory", "Windows"],
        "description": (
            "Group Policy Objects (GPOs) are a powerful tool for managing computers in a domain. "
            "If an attacker gains write access to a GPO that is linked to an Organizational Unit "
            "(OU) containing many computers, they can create a new Scheduled Task that runs "
            "arbitrary code (e.g., a PowerShell stager) as 'SYSTEM' on all targeted machines. "
            "This allows for rapid, large-scale lateral movement and command execution "
            "across the entire environment."
        ),
        "impact": (
            "Successful GPO abuse leads to mass compromise of servers and workstations. "
            "An attacker can deploy ransomware, exfiltrate data from across the network, "
            "and establish multiple points of persistence, making remediation extremely "
            "difficult."
        ),
        "mitigations": [
            "Strictly control and audit which users/groups have 'Edit Settings' or 'Owner' rights on GPOs",
            "Use 'GPO Restricted Groups' or 'Policy Analyzer' to verify that GPO configurations are secure",
            "Monitor the 'sysvol' share for unauthorized changes to GPO files (e.g., 'ScheduledTasks.xml')",
            "Implement 'Just Enough Administration' (JEA) for GPO management to limit the blast radius",
            "Enable 'Audit Group Policy Objects' in the Advanced Audit Policy configuration",
        ],
        "cwe_ids": ["CWE-269", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker uses BloodHound to find that their compromised 'Helpdesk' account "
            "has 'GenericWrite' access to a GPO named 'WorkstationSecurity'. They edit the GPO "
            "to include a scheduled task that downloads and executes a Cobalt Strike beacon "
            "on every laptop in the company, giving them hundreds of active shells."
        ),
        "references": [
            "http://www.harmj0y.net/blog/redteaming/abusing-gpo-permissions/",
            "https://adsecurity.org/?p=2716",
        ],
        "tags": ["gpo", "lateral-movement", "scheduled-task", "active-directory"],
    },
    {
        "slug": "kerberos-rbcd-attack-nuances",
        "title": "Resource-Based Constrained Delegation (RBCD) Abuse",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Active Directory"],
        "description": (
            "Resource-Based Constrained Delegation (RBCD) allows a resource (like a computer) "
            "to specify which accounts can delegate authentication to it via the "
            "'msDS-AllowedToDelegateToAccount' attribute. Unlike traditional constrained "
            "delegation, this is controlled by the target resource, not a domain admin. "
            "If an attacker has 'Write' permissions on a computer object, they can "
            "configure RBCD to allow a computer account they control (or can create via "
            "'MachineAccountQuota') to delegate to that target. They can then impersonate "
            "any user (even those marked as sensitive) to the target resource."
        ),
        "impact": (
            "RBCD abuse allows an attacker to gain full administrative access to a target "
            "server or workstation. Since it doesn't require Domain Admin rights to "
            "configure (only write access to the object), it is a powerful technique "
            "for escalating privileges and moving laterally from compromised service accounts."
        ),
        "mitigations": [
            "Restrict 'MachineAccountQuota' to 0 to prevent attackers from creating their own computer accounts",
            "Monitor changes to the 'msDS-AllowedToDelegateToAccount' attribute on all computer objects",
            "Audit for users with 'GenericWrite' or 'WriteProperty' permissions over sensitive computers",
            "Place highly privileged users in the 'Protected Users' group to prevent delegation",
            "Use 'S4U2proxy' and 'S4U2self' events in Kerberos logs to detect delegation abuse",
        ],
        "cwe_ids": ["CWE-269", "CWE-285"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a service account that has 'Write' access to a SQL server "
            "computer object. They create a new computer account using their MachineAccountQuota, "
            "set it up for RBCD on the SQL server, and then use 'Impacket-getST' to "
            "obtain a service ticket as 'Administrator' for the SQL server."
        ),
        "references": [
            "https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/resource-based-constrained-delegation-ad-computer-object-takeover-and-privilege-escalation",
            "https://eladshamir.com/2019/01/28/Wagging-the-Dog.html",
        ],
        "tags": ["kerberos", "rbcd", "delegation", "active-directory"],
    },
    {
        "slug": "adcs-esc4-template-modification",
        "title": "ADCS ESC4: Certificate Template Access Control Abuse",
        "category_slug": "active-directory",
        "parent_slug": "adcs-esc1",
        "severity": "High",
        "platform_tags": ["Active Directory", "ADCS"],
        "description": (
            "ESC4 occurs when a low-privileged user has 'Write' permissions (GenericWrite, WriteDacl, etc.) "
            "over a certificate template object in Active Directory. This allows the attacker "
            "to modify the template's configuration to make it vulnerable to other ESC attacks. "
            "For example, they can enable 'ct_flag_enrollee_supplies_subject', change the "
            "EKU to 'Client Authentication', and then exploit the template as if it were "
            "an ESC1 vulnerability."
        ),
        "impact": (
            "The ability to modify certificate templates is equivalent to full domain compromise. "
            "An attacker can turn a secure template into a weaponized one, allowing them "
            "to generate authentication certificates for any user in the domain and gain "
            "administrative control."
        ),
        "mitigations": [
            "Audit ACLs on all certificate template objects in the 'CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration...' container",
            "Restrict template management and write permissions to only the 'Enterprise Admins' or 'Domain Admins' groups",
            "Monitor for Directory Service Changes (Event ID 4662) targeting certificate template objects",
            "Regularly run tools like 'Certipy' or 'PSPKI' to audit template security settings",
            "Use 'GPO-based restricted groups' to ensure only authorized users are in ADCS management groups",
        ],
        "cwe_ids": ["CWE-732", "CWE-269"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker discovers that 'Domain Users' have 'WriteDacl' on a template called 'LegacyUser'. "
            "They modify the template's security to grant themselves 'Full Control', then "
            "enable the option for the requester to supply the Subject Alternative Name (SAN). "
            "They then request a certificate for the 'Administrator' account and compromise the domain."
        ),
        "references": [
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
            "https://github.com/GhostPack/Certify",
        ],
        "tags": ["adcs", "esc4", "acl-abuse", "privilege-escalation"],
    },
    {
        "slug": "active-directory-unconstrained-delegation-spn",
        "title": "Unconstrained Delegation via SPN Hijacking",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Active Directory"],
        "description": (
            "Unconstrained Delegation allows a computer or service to impersonate any user who "
            "authenticates to it by caching their TGT in memory. Vulnerabilities arise when "
            "untrusted computer accounts (or those with weak security) are granted this power. "
            "An attacker who compromises such a machine can wait for a high-privilege user "
            "(like a Domain Admin) to connect to any of its services (SMB, HTTP, etc.). "
            "They then dump the admin's TGT from LSASS and use it to take over the domain."
        ),
        "impact": (
            "Unconstrained delegation is one of the most dangerous Kerberos configurations. "
            "A single connection from a Domain Admin to a compromised 'unconstrained' "
            "server results in immediate and total domain compromise. It is a prime target "
            "for lateral movement and privilege escalation."
        ),
        "mitigations": [
            "Disable unconstrained delegation for all accounts; use Constrained or Resource-Based Constrained Delegation instead",
            "Place sensitive accounts (e.g., Domain Admins) in the 'Protected Users' group to block delegation",
            "Check the 'Account is sensitive and cannot be delegated' box for all high-value accounts",
            "Monitor for Event ID 4624 (logon) on unconstrained servers to identify potential TGT caching",
            "Use tools like BloodHound to map and eliminate unconstrained delegation paths",
        ],
        "cwe_ids": ["CWE-269", "CWE-306"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A legacy web server is configured with unconstrained delegation. An attacker "
            "compromises the server and waits. A Domain Admin later connects to the "
            "server's C$ share for maintenance. The attacker uses Mimikatz to export "
            "the admin's TGT from memory and becomes a Domain Admin themselves."
        ),
        "references": [
            "https://adsecurity.org/?p=1667",
            "https://www.harmj0y.net/blog/redteaming/not-a-security-boundary-breaking-forest-trusts/",
        ],
        "tags": ["kerberos", "delegation", "unconstrained-delegation", "active-directory"],
    },
    {
        "slug": "entra-id-device-registration-abuse",
        "title": "Entra ID Device Registration Service (DRS) Abuse",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Azure AD", "Entra ID", "Windows"],
        "description": (
            "The Entra ID Device Registration Service allows users to join or register their devices. "
            "If the settings are too permissive (e.g., 'Users may join devices to Azure AD' is set to "
            "'All' and no MFA is required), an attacker can register a malicious virtual machine "
            "under their compromised user account. This allows them to obtain a Primary Refresh "
            "Token (PRT) for that device and potentially satisfy Conditional Access policies "
            "that require a 'registered' or 'joined' device."
        ),
        "impact": (
            "Abusing DRS allows attackers to bypass certain Conditional Access controls and "
            "establish a trusted foothold within the Entra ID environment. It facilitates "
            "stealthy access to cloud resources and can be used to pivot deeper into "
            "the organization's SaaS and IaaS infrastructure."
        ),
        "mitigations": [
            "Require Multi-Factor Authentication (MFA) to join or register devices",
            "Restrict the number of devices a single user can register",
            "Audit the list of registered devices regularly and remove any that are unauthorized",
            "Use Conditional Access to require 'Hybrid Azure AD joined' or 'Compliant' devices for sensitive apps",
            "Disable device registration for all users except those who strictly need it",
        ],
        "cwe_ids": ["CWE-287", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker compromises a user's password but is blocked from the company's "
            "Office 365 because they are not on a 'registered' device. They use the "
            "'Roadtools' suite to register a fake Windows device to the tenant using "
            "the user's credentials, obtain a PRT, and successfully log in to Outlook."
        ),
        "references": [
            "https://github.com/dirkjanm/ROADtools",
            "https://learn.microsoft.com/en-us/entra/identity/devices/device-management-azure-portal",
        ],
        "tags": ["entra-id", "drs", "device-registration", "conditional-access"],
    },
    {
        "slug": "adcs-esc6-ca-flag-bypass",
        "title": "ADCS ESC6: CA Flag EDITF_ATTRIBUTESUBJECTALTNAME2 Abuse",
        "category_slug": "active-directory",
        "parent_slug": "adcs-esc1",
        "severity": "Critical",
        "platform_tags": ["Active Directory", "ADCS"],
        "description": (
            "ESC6 is a configuration-level vulnerability on the Certificate Authority (CA) itself, "
            "not a specific template. It occurs when the 'EDITF_ATTRIBUTESUBJECTALTNAME2' flag "
            "is set on the CA. This flag allows ANY certificate request (even for templates that "
            "DO NOT have 'enrollee supplies subject' enabled) to include a custom Subject "
            "Alternative Name (SAN) via request attributes. An attacker can request a "
            "certificate from any template they can enroll in and specify a Domain Admin's "
            "UPN in the SAN."
        ),
        "impact": (
            "ESC6 is extremely dangerous as it makes every single certificate template in the "
            "environment potentially exploitable for privilege escalation. Any user who can "
            "enroll in ANY template (like the default 'User' template) can immediately "
            "escalate to Domain Admin."
        ),
        "mitigations": [
            "Disable the 'EDITF_ATTRIBUTESUBJECTALTNAME2' flag on all CAs: 'certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2'",
            "Restart the 'Certificate Services' (CertSvc) service after changing the flag",
            "Monitor for CA configuration changes in the registry and AD configuration partition",
            "Audit all issued certificates for suspicious SAN attributes that differ from the requester's identity",
            "Use 'Certipy' to check for this flag during security assessments",
        ],
        "cwe_ids": ["CWE-287", "CWE-295"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker finds that the CA has the 'EDITF_ATTRIBUTESUBJECTALTNAME2' flag enabled. "
            "They use the standard 'User' template to request a certificate but add a "
            "request attribute 'SAN:upn=administrator@contoso.local'. The CA issues a "
            "certificate for the Administrator, which the attacker uses to authenticate."
        ),
        "references": [
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
            "https://www.blackhat.com/docs/us-17/wednesday/us-17-Cooper-Abusing-Active-Directory-Certificate-Services.pdf",
        ],
        "tags": ["adcs", "esc6", "ca-security", "privilege-escalation"],
    },
    {
        "slug": "active-directory-ms-ds-machine-account-quota-abuse",
        "title": "Active Directory MachineAccountQuota Abuse",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Active Directory"],
        "description": (
            "By default, the 'ms-DS-MachineAccountQuota' attribute in Active Directory allows "
            "any authenticated user to join up to 10 computer accounts to the domain. "
            "While this seems harmless, it is a key prerequisite for several advanced "
            "attacks, including RBCD (Resource-Based Constrained Delegation) and "
            "CVE-2021-42278 / CVE-2021-42287 (sAMAccountName spoofing). Attackers can "
            "create their own computer accounts to act as 'victims' or 'delegates' "
            "in Kerberos exploitation chains."
        ),
        "impact": (
            "Allowing users to create computer accounts increases the attack surface for "
            "privilege escalation and lateral movement. It provides the necessary "
            "principals for Kerberos-based attacks that can lead to domain admin "
            "compromise."
        ),
        "mitigations": [
            "Set 'ms-DS-MachineAccountQuota' to 0 at the domain root level",
            "Require a specific group (e.g., IT Staff) to have the rights to add computers to the domain",
            "Monitor for 'Account Created' events (Event ID 4741) where the creator is not a known admin",
            "Audit the domain for unused or suspicious computer accounts created by low-privileged users",
            "Implement a formal process for provisioning and joining new devices to the network",
        ],
        "cwe_ids": ["CWE-269", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2021-42278", "CVE-2021-42287"],
        "scenario": (
            "An attacker uses a compromised user account to create a new computer account "
            "named 'TEMP-COMP'. They then use this account as part of an RBCD attack "
            "to escalate privileges on a target server, which would have been much "
            "harder if they couldn't create their own computer principal."
        ),
        "references": [
            "https://pentestlab.blog/2022/01/10/machineaccountquota-exploitation/",
            "https://safebreach.com/blog/active-directory-machineaccountquota-exploitation/",
        ],
        "tags": ["active-directory", "machine-account-quota", "kerberos", "privilege-escalation"],
    },
    {
        "slug": "adcs-esc1-san-extension-abuse",
        "title": "ADCS ESC1: SAN Extension Misconfiguration",
        "category_slug": "active-directory",
        "parent_slug": "adcs-esc1",
        "severity": "Critical",
        "platform_tags": ["Active Directory", "ADCS"],
        "description": (
            "ESC1 is one of the most common and critical ADCS vulnerabilities. It occurs when "
            "a certificate template is configured with the 'ENROLLEE_SUPPLIES_SUBJECT' flag "
            "(CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT) and allows for authentication (e.g., EKUs "
            "like Client Authentication, Smart Card Logon, or Any Purpose). This allows an "
            "attacker to request a certificate and specify an arbitrary Subject Alternative "
            "Name (SAN), such as the UPN of a Domain Admin, effectively impersonating them."
        ),
        "impact": (
            "ESC1 allows any user who can enroll in the vulnerable template to immediately "
            "become a Domain Admin. It is a highly reliable and stealthy method for "
            "privilege escalation that bypasses MFA and traditional logon monitoring."
        ),
        "mitigations": [
            "Disable the 'Supply in the request' option on all certificate templates that allow authentication",
            "Require 'CA manager approval' for any templates that must allow enrollees to supply the subject",
            "Use 'Issuance Policies' to restrict which certificates can be used for sensitive authentication",
            "Monitor for Event ID 4887 (Certificate issued) and check for suspicious SAN extensions",
            "Regularly scan the environment for ESC1-vulnerable templates using Certipy or Certify",
        ],
        "cwe_ids": ["CWE-287", "CWE-295"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker runs 'Certipy find' and discovers a template called 'WebServers' "
            "that has 'ENROLLEE_SUPPLIES_SUBJECT' enabled and is available to 'Domain Users'. "
            "They request a certificate for 'Administrator@contoso.local', receive it, "
            "and use it to perform a PKINIT logon and dump the domain hashes."
        ),
        "references": [
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
            "https://www.blackhillsinfosec.com/abusing-active-directory-certificate-services-ad-cs/",
        ],
        "tags": ["adcs", "esc1", "san-abuse", "privilege-escalation"],
    },
    {
        "slug": "ad-ldap-signing-not-enforced",
        "title": "Active Directory LDAP Signing Not Enforced",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Active Directory"],
        "description": (
            "By default, Active Directory does not require LDAP signing or sealing (encryption). "
            "This allows for man-in-the-middle (MITM) attacks where an attacker can intercept "
            "and modify LDAP traffic. If an attacker can trick a user or service into "
            "authenticating to them (e.g., via LLMNR/NBT-NS poisoning), they can relay "
            "the LDAP authentication to a Domain Controller. If signing is not enforced, "
            "they can execute LDAP queries or even modify the AD database as the relayed user."
        ),
        "impact": (
            "Lack of LDAP signing enables NTLM relay attacks against the most sensitive "
            "service in the domain: the Domain Controller. Attackers can use this to "
            "create new accounts, modify group memberships, or even grant themselves "
            "DCSync rights if a high-privilege user's authentication is relayed."
        ),
        "mitigations": [
            "Set 'Domain controller: LDAP server signing requirements' to 'Require signing'",
            "Set 'Network security: LDAP client signing requirements' to 'Require signing'",
            "Enable 'LDAP Channel Binding' to prevent relaying of NTLM over SSL/TLS",
            "Disable insecure protocols like LLMNR, NBT-NS, and mDNS to reduce relay opportunities",
            "Monitor for LDAP Bind errors and suspicious directory modifications in security logs",
        ],
        "cwe_ids": ["CWE-319", "CWE-294"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2017-8563"],
        "scenario": (
            "An attacker runs 'Responder' on the network and poisons a name resolution request "
            "from a file server admin. The admin's machine authenticates to the attacker, "
            "who relays the credentials to the Domain Controller via LDAP. Since signing "
            "is not required, the attacker adds themselves to the 'Domain Admins' group."
        ),
        "references": [
            "https://support.microsoft.com/en-us/topic/2020-ldap-channel-binding-and-ldap-signing-requirements-for-windows-ef185fb8-00f7-167d-744c-f299a66fc00a",
            "https://www.trustedsec.com/blog/ldap-relay-2020-advisory-the-full-story/",
        ],
        "tags": ["active-directory", "ldap", "signing", "ntlm-relay"],
    },
    {
        "slug": "adcs-esc8-ntlm-relay-to-http",
        "title": "ADCS ESC8: NTLM Relay to ADCS Web Enrollment",
        "category_slug": "active-directory",
        "parent_slug": "adcs-esc1",
        "severity": "High",
        "platform_tags": ["Active Directory", "ADCS"],
        "description": (
            "ESC8 exploitation combines NTLM relaying with ADCS web enrollment. Many ADCS "
            "deployments include a web interface for requesting certificates (e.g., "
            "certsrv/certfnsh.asp). If this interface supports NTLM authentication and "
            "does not enforce HTTPS or Channel Binding, an attacker can relay an "
            "authentication request from a domain machine (often triggered via PetitPotam "
            "or PrintNightmare) to the web enrollment endpoint. They can then request "
            "a certificate on behalf of the relayed machine/user."
        ),
        "impact": (
            "ESC8 allows for immediate privilege escalation. By relaying a Domain Controller's "
            "machine account authentication to the ADCS web server, an attacker can "
            "obtain a certificate for the DC and use it to perform a DCSync attack, "
            "fully compromising the domain."
        ),
        "mitigations": [
            "Disable NTLM authentication on all ADCS web enrollment servers; use Kerberos instead",
            "Enable 'Enforce Channel Binding' and 'Require SSL' on the ADCS web enrollment IIS sites",
            "If web enrollment is not needed, uninstall the 'Certificate Authority Web Enrollment' role",
            "Implement 'SMB Signing' and 'LDAP Signing' to reduce the overall relay surface",
            "Use 'EPA' (Extended Protection for Authentication) on the web enrollment services",
        ],
        "cwe_ids": ["CWE-294", "CWE-319"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker uses 'PetitPotam' to force a Domain Controller to authenticate to "
            "their machine. They relay this NTLM authentication to the ADCS Web "
            "Enrollment server. The server accepts the relay and issues a certificate "
            "for the DC, which the attacker then uses to steal the entire AD database."
        ),
        "references": [
            "https://posts.specterops.io/certified-pre-owned-d95910965cd2",
            "https://www.exandroid.dev/2021/08/10/petitpotam-adcs-esc8-exploitation/",
        ],
        "tags": ["adcs", "esc8", "ntlm-relay", "petitpotam"],
    },
    {
        "slug": "active-directory-kerberos-pre-auth-not-required",
        "title": "Active Directory Kerberos Pre-Authentication Not Required",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Active Directory"],
        "description": (
            "By default, Kerberos requires pre-authentication, where a user must encrypt a "
            "timestamp with their password hash to prove their identity before receiving a "
            "ticket. However, if the 'Do not require Kerberos preauthentication' setting "
            "is enabled for an account, an attacker can request an AS-REP for that user "
            "without knowing their password. The AS-REP contains data encrypted with "
            "the user's hash, which can be cracked offline (AS-REP Roasting)."
        ),
        "impact": (
            "This vulnerability allows for offline password cracking of domain user accounts. "
            "If the user has a weak password, the attacker can quickly obtain their "
            "hash and cleartext password, leading to unauthorized access and "
            "potential lateral movement."
        ),
        "mitigations": [
            "Ensure that 'Do not require Kerberos preauthentication' is disabled for all user accounts",
            "Enforce strong, complex password policies to make offline cracking more difficult",
            "Monitor for Event ID 4768 (A Kerberos authentication ticket was requested) with 'Pre-Auth Type' 0",
            "Regularly audit the domain for accounts with pre-authentication disabled using PowerShell",
            "Use fine-grained password policies for sensitive accounts to increase entropy",
        ],
        "cwe_ids": ["CWE-522", "CWE-326"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker uses 'Rubeus' to find accounts with pre-auth disabled. They "
            "identify a 'service-test' account, request an AS-REP, and crack the "
            "resulting hash in minutes using Hashcat and a common wordlist."
        ),
        "references": [
            "https://adsecurity.org/?p=3458",
            "https://social.technet.microsoft.com/wiki/contents/articles/23559.kerberos-pre-authentication-why-it-should-not-be-disabled.aspx",
        ],
        "tags": ["kerberos", "as-rep-roasting", "offline-cracking", "active-directory"],
    },
    {
        "slug": "active-directory-trust-roasting",
        "title": "Active Directory Trust Roasting",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Active Directory"],
        "description": (
            "Trust Roasting is a technique used to attack domain trusts in Active Directory. "
            "It involves requesting service tickets for the 'inter-domain trust account' "
            "(the account that represents the trust between two domains). If the trust "
            "is configured with RC4 encryption (which is often the case for legacy trusts), "
            "the resulting ticket can be cracked offline to obtain the trust password. "
            "This password can then be used to forge inter-domain tickets and move "
            "laterally between forests."
        ),
        "impact": (
            "Successful trust roasting allows an attacker who has compromised one domain "
            "to pivot into a trusted domain or forest. It breaks the isolation "
            "provided by the forest boundary and can lead to a multi-forest "
            "compromise."
        ),
        "mitigations": [
            "Enforce AES-256 encryption for all domain trusts; avoid using RC4",
            "Regularly rotate trust passwords (though this is typically handled by AD, ensure it's functioning)",
            "Audit trust relationships for legacy configurations and remove unnecessary trusts",
            "Monitor for unusual Kerberos ticket requests targeting trust accounts",
            "Implement 'Selective Authentication' for trusts to limit the impact of a compromise",
        ],
        "cwe_ids": ["CWE-326", "CWE-269"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker in 'dev.local' realizes there is a trust with 'prod.local' using "
            "RC4. They use 'Rubeus' to perform a trust roast, crack the trust key, "
            "and then use it to forge a cross-realm TGT, becoming an administrator "
            "in the 'prod.local' domain."
        ),
        "references": [
            "https://posts.specterops.io/not-a-security-boundary-breaking-forest-trusts-698f1f589851",
            "https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/active-directory-forest-trust-roasting",
        ],
        "tags": ["active-directory", "domain-trust", "kerberos", "trust-roasting"],
    },
    {
        "slug": "active-directory-kerberos-bronze-bit",
        "title": "Active Directory Kerberos Bronze Bit Attack",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Active Directory"],
        "description": (
            "The Bronze Bit attack (CVE-2020-17049) exploits a vulnerability in how the KDC "
            "handles the 'Forwardable' bit in Kerberos tickets when delegation is used. "
            "By manipulating the service ticket's encrypted part (which is possible if "
            "the attacker knows the service's key), they can flip the 'Forwardable' "
            "bit to bypass delegation restrictions. This allows them to use 'S4U2proxy' "
            "to impersonate users even if those users are marked as 'sensitive and "
            "cannot be delegated'."
        ),
        "impact": (
            "The Bronze Bit attack undermines one of the primary defenses against "
            "impersonation: the 'sensitive for delegation' flag. It allows attackers "
            "to escalate privileges and compromise high-value accounts that were "
            "previously thought to be protected from delegation-based attacks."
        ),
        "mitigations": [
            "Install the latest security updates on all Domain Controllers to patch CVE-2020-17049",
            "Ensure that 'Enforcement mode' for the Kerberos patch is enabled via registry",
            "Monitor for Kerberos tickets with unusual flag combinations or decryption errors",
            "Avoid using 'Constrained Delegation' with protocol transition whenever possible",
            "Use 'Resource-Based Constrained Delegation' which is less susceptible to this specific flaw",
        ],
        "cwe_ids": ["CWE-269", "CWE-285"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2020-17049"],
        "scenario": (
            "An attacker compromises a service account that has constrained delegation "
            "to a file server. They want to impersonate a Domain Admin who is "
            "marked as 'sensitive'. They use the Bronze Bit technique to flip the "
            "forwardable bit in a service ticket, allowing them to bypass the "
            "restriction and successfully impersonate the admin."
        ),
        "references": [
            "https://netspi.com/blog/technical/network-penetration-testing/cve-2020-17049-kerberos-bronze-bit-theory/",
            "https://unit42.paloaltonetworks.com/cve-2020-17049-kerberos-bronze-bit/",
        ],
        "tags": ["kerberos", "bronze-bit", "delegation", "active-directory"],
    },
    {
        "slug": "active-directory-privileged-attributes-exposure",
        "title": "Active Directory Privileged Attribute Exposure (adminCount)",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["Active Directory"],
        "description": (
            "The 'adminCount' attribute in Active Directory is set to '1' for any object "
            "that is (or was) a member of a protected group (like Domain Admins). "
            "While not an exploit in itself, this attribute is often not cleared even "
            "after a user is removed from the group. Attackers use this as a 'roadmap' "
            "to identify high-value targets, former admins who might still have "
            "sensitive access, or accounts that were subjected to AdminSDHolder "
            "ACL protection."
        ),
        "impact": (
            "Exposure of 'adminCount' helps attackers prioritize their targets during "
            "the reconnaissance phase of an attack. It reveals historical privilege "
            "information that can be used to find weak points in the domain's "
            "administrative hierarchy."
        ),
        "mitigations": [
            "Regularly audit and clear the 'adminCount' attribute for users who are no longer in protected groups",
            "Ensure that AdminSDHolder is correctly configured and not applying excessive permissions",
            "Monitor for LDAP queries that filter for '(adminCount=1)' as a sign of reconnaissance",
            "Use BloodHound to track actual, current privilege paths rather than relying on legacy attributes",
            "Implement a clean-up process for administrative accounts as part of the offboarding or role-change workflow",
        ],
        "cwe_ids": ["CWE-200", "CWE-732"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker performs an LDAP search for all users with 'adminCount=1'. They "
            "find several 'regular' users who were once temporary domain admins but "
            "still have the attribute set. The attacker targets these users first, "
            "hoping their passwords haven't been changed since they had admin rights."
        ),
        "references": [
            "https://adsecurity.org/?p=1906",
            "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory",
        ],
        "tags": ["active-directory", "reconnaissance", "admincount", "adminsdholder"],
    },
    {
        "slug": "active-directory-dns-poisoning-ipv6",
        "title": "Active Directory IPv6 DNS Poisoning (mitm6)",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Active Directory", "Windows", "IPv6"],
        "description": (
            "Many Active Directory environments have IPv6 enabled by default on Windows "
            "workstations but do not use it or monitor it. An attacker can use 'mitm6' "
            "to act as a rogue IPv6 DHCP server, assigning themselves as the DNS "
            "server for the network. When a Windows machine attempts to resolve a "
            "hostname, it will prefer IPv6 and ask the attacker. The attacker can "
            "then redirect the victim's traffic (e.g., to an NTLM relay) or capture "
            "authentication attempts."
        ),
        "impact": (
            "IPv6 DNS poisoning is a highly effective way to gain a Man-in-the-Middle "
            "position in a modern AD environment. It allows for NTLM relaying to "
            "sensitive services like LDAPS, SMB, and HTTP, often leading to "
            "domain-wide credential theft and privilege escalation."
        ),
        "mitigations": [
            "Disable IPv6 on all workstations and servers if it is not being used",
            "If IPv6 is required, implement 'DHCPv6 Guard' and 'RA Guard' on network switches",
            "Configure Windows Firewall to block unsolicited inbound IPv6 traffic",
            "Monitor for multiple DHCPv6 servers or unusual DNS resolution patterns",
            "Enforce LDAP and SMB signing to prevent relaying of captured authentication",
        ],
        "cwe_ids": ["CWE-290", "CWE-319"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker runs 'mitm6' on a corporate LAN. A Windows workstation boots up "
            "and requests an IPv6 address. The attacker provides an address and sets "
            "their own IP as the DNS. When the user visits an internal site, mitm6 "
            "redirects them to a relay tool that captures their hash and uses it "
            "to gain access to a management server."
        ),
        "references": [
            "https://blog.fox-it.com/2018/01/11/mitm6-compromising-ipv4-networks-via-ipv6/",
            "https://github.com/dirkjanm/mitm6",
        ],
        "tags": ["active-directory", "ipv6", "dns-poisoning", "mitm"],
    },
    {
        "slug": "active-directory-gpo-extension-hijacking",
        "title": "GPO Client-Side Extension (CSE) Hijacking",
        "category_slug": "active-directory",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Active Directory", "Windows"],
        "description": (
            "Client-Side Extensions (CSEs) are the components on a Windows machine that "
            "actually apply the settings defined in a GPO. Some CSEs (like the one for "
            "Scripts or Environment Variables) are susceptible to hijacking if an "
            "attacker can modify the files in the GPO's SYSVOL folder. If the ACLs on "
            "the 'scripts' directory within a GPO are weak, an attacker can replace "
            "a legitimate logon script with a malicious one that runs with 'SYSTEM' "
            "or user privileges."
        ),
        "impact": (
            "CSE hijacking allows for persistent and wide-scale code execution. By "
            "modifying a single script file in SYSVOL, an attacker can ensure their "
            "malware runs every time any user in the targeted OU logs in, "
            "facilitating credential theft and long-term control."
        ),
        "mitigations": [
            "Strictly audit and enforce permissions on the 'SYSVOL' share and its subdirectories",
            "Use 'Access-Based Enumeration' to hide GPO folders from unauthorized users",
            "Enable 'SMB Signing' for SYSVOL to prevent MITM tampering of GPO files",
            "Monitor for file creation or modification events in the 'Policies' folder of SYSVOL",
            "Digitally sign all GPO scripts and verify their integrity before execution",
        ],
        "cwe_ids": ["CWE-732", "CWE-427"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker finds that the 'Everyone' group has 'Modify' access to a "
            "subfolder in SYSVOL used by a 'GlobalLoginScript' GPO. They append a "
            "malicious one-liner to the script. The next morning, as thousands of "
            "employees log in, the attacker receives thousands of reverse shells."
        ),
        "references": [
            "https://adsecurity.org/?p=2716",
            "https://pentestlab.blog/2017/04/17/group-policy-abuse/",
        ],
        "tags": ["gpo", "sysvol", "hijacking", "active-directory"],
    },
]
