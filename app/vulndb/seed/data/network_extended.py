NETWORK_EXTENDED_VULNS = [
    {
        "slug": "ikev1-aggressive-mode-psk-cracking",
        "title": "IKEv1 Aggressive Mode Pre-Shared Key Cracking",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["network", "vpn"],
        "description": (
            "IKEv1 Aggressive Mode is a VPN negotiation protocol that sends the hash of the pre-shared key (PSK) "
            "in an unencrypted response. Unlike Main Mode, which performs a six-step handshake to protect the "
            "identity and key exchange, Aggressive Mode prioritises speed by completing the exchange in three "
            "steps. This speed comes at the cost of security, as the responder sends the PSK hash to any "
            "initiator who requests it. Attackers can capture this hash and perform offline brute-force or "
            "dictionary attacks to recover the original PSK. Once the PSK is cracked, the attacker can "
            "impersonate a legitimate user or decrypt VPN traffic."
        ),
        "impact": (
            "Successful cracking of the PSK allows an attacker to gain unauthorised access to the internal "
            "network by establishing a rogue VPN connection. If the PSK is shared across multiple users, "
            "the entire VPN infrastructure's confidentiality is compromised. An attacker can perform "
            "man-in-the-middle attacks, intercepting and decrypting the traffic of legitimate users. "
            "In many corporate environments, this serves as an initial foothold for lateral movement."
        ),
        "mitigations": [
            "Disable IKEv1 Aggressive Mode on all VPN concentrators and firewalls",
            "Migrate to IKEv2, which provides superior security and protection against identity exposure",
            "Enforce a strong, complex, and long pre-shared key (minimum 32 characters) if Aggressive Mode is required",
            "Implement multi-factor authentication (MFA) to prevent unauthorised access even if the PSK is compromised",
            "Monitor VPN logs for repeated IKE negotiation failures from unknown IP addresses",
        ],
        "cwe_ids": ["CWE-326"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker uses the ike-scan tool against a corporate VPN gateway: ike-scan -A -PPSK_HASH 1.2.3.4. "
            "The gateway responds with the PSK hash, which the attacker saves. They then use psk-crack with a "
            "common wordlist: psk-crack -d wordlist.txt PSK_HASH. The tool recovers the weak PSK 'Winter2024!', "
            "allowing the attacker to connect to the internal network."
        ),
        "references": [
            "https://www.cisco.com/c/en/us/support/docs/security-vpn/ipsec-negotiation-ike-protocols/14139-ipsec-s2s-config.html",
        ],
        "tags": ["vpn", "ike", "ipsec", "psk", "cracking"],
    },
    {
        "slug": "dns-cache-poisoning",
        "title": "DNS Cache Poisoning",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["network", "dns"],
        "description": (
            "DNS cache poisoning, also known as DNS spoofing, occurs when an attacker introduces fraudulent "
            "DNS information into a recursive resolver's cache. By exploiting vulnerabilities in the DNS "
            "protocol, such as predictable transaction IDs or the lack of source port randomisation (Kaminsky "
            "attack), an attacker can force a name server to store an incorrect IP address for a given domain. "
            "Once the cache is poisoned, all subsequent queries for that domain from clients using the "
            "affected resolver will be directed to the attacker-controlled IP address. This redirection "
            "happens transparently to the user and can persist until the Time-to-Live (TTL) expires."
        ),
        "impact": (
            "Successful DNS poisoning enables widespread man-in-the-middle attacks, credential phishing, and "
            "malware distribution. Attackers can redirect users from legitimate websites to perfect clones "
            "designed to steal login credentials. In a corporate environment, this can be used to redirect "
            "internal services, update servers, or communication platforms to malicious endpoints."
        ),
        "mitigations": [
            "Implement DNSSEC (Domain Name System Security Extensions) to provide cryptographic authentication",
            "Ensure DNS resolvers use source port randomisation and strong transaction ID generation",
            "Disable recursive queries on authoritative name servers to reduce the attack surface",
            "Keep DNS server software updated to the latest versions to patch known protocol implementation vulnerabilities",
            "Configure DNS resolvers to ignore 'additional section' data from non-authoritative responses",
        ],
        "cwe_ids": ["CWE-348", "CWE-350"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker sends a flood of DNS responses to a target resolver for mail.company.com, guessing "
            "the transaction ID and source port. One response 'wins' the race, causing the resolver to cache "
            "the attacker's IP. All company employees are now redirected to a fake login portal when checking "
            "their email, resulting in hundreds of stolen credentials."
        ),
        "references": [
            "https://www.cloudflare.com/learning/dns/dns-cache-poisoning/",
        ],
        "tags": ["dns", "spoofing", "cache-poisoning", "kaminsky", "network"],
    },
    {
        "slug": "bgp-route-hijacking",
        "title": "BGP Route Hijacking",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["network", "routing"],
        "description": (
            "Border Gateway Protocol (BGP) hijacking occurs when a malicious or misconfigured Autonomous "
            "System (AS) announces a prefix that it does not own. Because BGP was designed with a focus on "
            "connectivity rather than security, routers often trust these announcements and update their "
            "routing tables to send traffic for that prefix to the hijacker. Attackers can announce a more "
            "specific prefix (e.g., a /24 instead of a /22) to ensure their route is preferred by the "
            "longest-prefix match rule. This allows the attacker to intercept, inspect, or drop traffic."
        ),
        "impact": (
            "BGP hijacking can lead to massive service disruptions, large-scale data interception, and "
            "man-in-the-middle attacks. It allows attackers to reroute traffic for critical services like "
            "banking, government sites, or cryptocurrency platforms through their own infrastructure. This "
            "enables the interception of unencrypted traffic and active attacks against encrypted protocols."
        ),
        "mitigations": [
            "Implement Resource Public Key Infrastructure (RPKI) to cryptographically sign BGP route announcements",
            "Configure Route Origin Validation (ROV) on routers to drop invalid or unauthorised BGP announcements",
            "Use BGPsec to provide path validation and ensure the integrity of the AS path",
            "Establish peer filtering policies based on Internet Routing Registry (IRR) data to validate neighbor announcements",
            "Monitor BGP global tables using services like BGPStream or Cisco BGP Monitoring for unexpected announcements",
        ],
        "cwe_ids": ["CWE-350"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "A malicious ISP announces a /24 prefix for a major cryptocurrency exchange's IP range. Global "
            "routers prefer this more specific route, directing all exchange traffic to the attacker's AS. "
            "The attacker uses a transparent proxy to intercept HTTPS traffic, presenting a fake certificate "
            "to steal private keys from users who ignore browser warnings."
        ),
        "references": [
            "https://www.manrs.org/isps/guide/bgp-hijacking/",
        ],
        "tags": ["bgp", "routing", "hijacking", "isp", "network"],
    },
    {
        "slug": "vlan-hopping",
        "title": "VLAN Hopping",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["network", "switching"],
        "description": (
            "VLAN hopping allows an attacker on one Virtual LAN (VLAN) to gain access to traffic on other "
            "VLANs that should be isolated. Two primary techniques exist: switch spoofing and double tagging. "
            "In switch spoofing, the attacker's machine pretends to be a switch and negotiates a trunk link "
            "using Dynamic Trunking Protocol (DTP), gaining access to all VLANs. In double tagging, the "
            "attacker adds two 802.1Q tags to a frame; the first switch removes the outer tag, and the "
            "second switch sees the inner tag, forwarding the frame to a victim on a different VLAN."
        ),
        "impact": (
            "VLAN hopping bypasses the primary network segmentation mechanism used in modern switched networks. "
            "It allows attackers to bypass firewalls and access-control lists (ACLs) that are enforced between "
            "VLANs. This leads to unauthorised access to sensitive network segments, such as server farms, "
            "management networks, or database zones, facilitating lateral movement and data theft."
        ),
        "mitigations": [
            "Disable Dynamic Trunking Protocol (DTP) on all end-user ports to prevent switch spoofing",
            "Explicitly configure all non-trunk ports as access ports using 'switchport mode access'",
            "Use a dedicated, unused VLAN ID for the native VLAN on all trunk links, and never use VLAN 1",
            "Disable unused ports and assign them to a 'parking lot' VLAN with no network access",
            "Implement port security and MAC-based authentication to restrict unauthorised device connections",
        ],
        "cwe_ids": ["CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker connects a laptop to an office wall jack and sends DTP Desirable frames. The "
            "misconfigured switch negotiates a trunk link, allowing the attacker to see traffic from the "
            "internal server VLAN. They use yersinia to sniff traffic and identify an unencrypted database "
            "connection, capturing administrative credentials."
        ),
        "references": [
            "https://www.cisco.com/c/en/us/support/docs/switches/catalyst-6500-series-switches/10555-vlan-trunking-protocol.html",
        ],
        "tags": ["vlan", "switching", "layer2", "hopping", "trunking"],
    },
    {
        "slug": "ipv6-router-advertisement-spoofing",
        "title": "IPv6 Router Advertisement Spoofing",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["network", "ipv6"],
        "description": (
            "IPv6 Router Advertisement (RA) spoofing occurs when an attacker sends rogue RA messages on a local "
            "network segment. Because IPv6 nodes use Stateless Address Autoconfiguration (SLAAC) to automatically "
            "configure their networking parameters, they will trust these rogue RAs and update their default "
            "gateway and DNS settings to point to the attacker. This is particularly effective on networks "
            "that have not yet fully implemented IPv6 but where devices have IPv6 enabled by default."
        ),
        "impact": (
            "Successful RA spoofing allows for transparent man-in-the-middle attacks against local network "
            "clients. By becoming the default gateway for IPv6 traffic, the attacker can intercept all traffic "
            "for destinations reachable via IPv6, including many popular websites and cloud services. This can "
            "be used for credential harvesting, session hijacking, and bypassing IPv4-only security controls."
        ),
        "mitigations": [
            "Implement RA Guard on switches to drop Router Advertisement messages from unauthorised ports",
            "Configure SEND (SEcure Neighbor Discovery) to provide cryptographic authentication of ND messages",
            "Use static IPv6 configurations for critical infrastructure and disable SLAAC where not required",
            "Disable IPv6 on interfaces and devices where it is not actively used or managed",
            "Monitor network traffic for multiple, conflicting Router Advertisement messages on the same segment",
        ],
        "cwe_ids": ["CWE-350"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker runs mitm6 on a corporate LAN. Windows workstations, preferring IPv6, accept the "
            "attacker's rogue Router Advertisements and configure the attacker as their primary DNS server. "
            "When users attempt to access internal sites, the attacker provides their own IP, capturing "
            "NTLM hashes via the fake WPAD or LLMNR services."
        ),
        "references": [
            "https://github.com/fox-it/mitm6",
        ],
        "tags": ["ipv6", "ra-spoofing", "slaac", "mitm", "network"],
    },
    {
        "slug": "ntp-amplification-ddos",
        "title": "NTP Amplification DDoS",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["network", "ddos"],
        "description": (
            "NTP amplification is a Reflection Denial of Service (R-DDoS) attack that exploits the Network "
            "Time Protocol (NTP) to flood a target with traffic. Attackers send small requests to an NTP "
            "server using the monlist command, which returns a list of the last 600 IP addresses that have "
            "interacted with the server. By spoofing the source IP address of the request to be that of the "
            "victim, the attacker causes the NTP server to send a much larger response to the victim."
        ),
        "impact": (
            "This attack causes significant network congestion and service outages for the target. Large-scale "
            "NTP amplification attacks can reach hundreds of gigabits per second, capable of taking down major "
            "websites and ISP infrastructure. For the organisation hosting the vulnerable NTP server, it "
            "leads to reputation damage and potential bandwidth costs as their infrastructure is weaponised."
        ),
        "mitigations": [
            "Upgrade NTP server software to version 4.2.7p26 or later, where monlist is disabled by default",
            "Disable the monlist command by adding 'noquery' to the restriction lines in ntp.conf if upgrading is impossible",
            "Implement BCP 38 (Network Ingress Filtering) to prevent the transmission of packets with spoofed source IPs",
            "Use anti-DDoS services or cloud-based scrubbers to filter out amplification traffic",
            "Configure firewalls to rate-limit NTP traffic and alert on unusual spikes in UDP port 123 activity",
        ],
        "cwe_ids": ["CWE-400", "CWE-406"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker identifies 10,000 open NTP servers that support the monlist command. They send a "
            "continuous stream of spoofed monlist requests to these servers with the victim's IP as the "
            "source. The resulting flood of 50Gbps of UDP traffic completely saturates the victim's "
            "internet connection, taking their site offline."
        ),
        "references": [
            "https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-ntpdc-monlist-command",
        ],
        "tags": ["ntp", "ddos", "amplification", "reflection", "udp"],
    },
    {
        "slug": "mdns-llmnr-nbns-poisoning",
        "title": "Multicast Name Service Poisoning (mDNS/LLMNR/NBNS)",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["network", "windows", "linux"],
        "description": (
            "Multicast and link-local name resolution protocols (mDNS, LLMNR, and NetBIOS Name Service) are used "
            "by devices to resolve hostnames on the local network when DNS fails. These protocols broadcast a "
            "query to the entire network segment. An attacker running a poisoning tool can immediately respond "
            "to these queries with their own IP address. Because these protocols lack authentication, the "
            "victim trusts the first response and attempts to connect, often sending sensitive credentials."
        ),
        "impact": (
            "Poisoning these services enables an attacker to perform man-in-the-middle attacks on the local "
            "network without complex infrastructure changes. It is a primary technique for capturing NTLM "
            "hashes from Windows clients and intercepting traffic from macOS/Linux devices. This often leads "
            "to immediate credential theft and serves as a critical step for lateral movement."
        ),
        "mitigations": [
            "Disable LLMNR and NetBIOS Name Service (NBNS) on all Windows hosts via Group Policy",
            "Disable mDNS (Avahi/Bonjour) on systems where local service discovery is not required",
            "Implement SMB Signing and LDAP Signing to prevent the relaying of captured credentials",
            "Use host-based firewalls to block incoming traffic on UDP ports 5353, 5355, and 137",
            "Monitor the network for suspicious, repeated name service responses using IDS or honey-pots",
        ],
        "cwe_ids": ["CWE-350", "CWE-294"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker runs Responder on a corporate LAN. A user mistypes an internal server name as \\\\fileserverr. "
            "The workstation broadcasts an LLMNR query; Responder answers with the attacker's IP. The workstation "
            "then attempts to authenticate to the attacker's fake SMB server, sending the user's NTLMv2 hash."
        ),
        "references": [
            "https://www.scip.ch/en/?labs.20180920",
        ],
        "tags": ["poisoning", "llmnr", "nbns", "mdns", "mitm", "responder"],
    },
    {
        "slug": "wireless-weak-passphrase",
        "title": "Wireless WPA2/WPA3 Weak Passphrase",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["network", "wireless"],
        "description": (
            "Wireless networks using WPA2-Personal (PSK) or WPA3-SAE are only as secure as the passphrase chosen "
            "by the administrator. WPA2 is vulnerable to a 4-way handshake capture, which can be cracked offline. "
            "While WPA3 provides protection against offline cracking via SAE, it remains vulnerable if the "
            "passphrase is weak enough to be guessed during an active dictionary attack or if 'Transition Mode' "
            "is enabled. A compromised passphrase gives an attacker full access to the wireless network segment."
        ),
        "impact": (
            "Compromise of the wireless passphrase allows an attacker to join the network, bypassing physical "
            "security controls. Once connected, the attacker can sniff unencrypted traffic, perform "
            "man-in-the-middle attacks, and attack other devices on the same network. This serves as a "
            "critical entry point into the internal LAN from outside the building."
        ),
        "mitigations": [
            "Enforce the use of long, complex passphrases (minimum 20 characters) for all WPA2/WPA3-Personal networks",
            "Use WPA3-Enterprise (802.1X) where possible to avoid shared passphrases",
            "Disable WPA3 'Transition Mode' to prevent attackers from forcing a fallback to WPA2",
            "Rotate wireless passphrases regularly and immediately upon the departure of employees with the key",
            "Implement wireless client isolation to prevent devices on the same Wi-Fi network from communicating",
        ],
        "cwe_ids": ["CWE-521"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker captures a WPA2 PMKID from the corporate Wi-Fi. They use hashcat to crack the hash "
            "against a list of local business names and years. The passphrase 'MainStreetCoffee2023' is "
            "recovered in minutes, giving the attacker access to the internal network."
        ),
        "references": [
            "https://hashcat.net/forum/thread-7738.html",
        ],
        "tags": ["wireless", "wifi", "wpa2", "wpa3", "cracking", "psk"],
    },
    {
        "slug": "pxe-boot-unauthenticated-access",
        "title": "PXE Boot Unauthenticated Access",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["network", "provisioning"],
        "description": (
            "Preboot Execution Environment (PXE) allows computers to boot and install operating systems over "
            "the network. By default, PXE often lacks authentication, trusting any device that requests a boot "
            "image. An attacker can connect a device, trigger a PXE boot, and download the same OS images "
            "and configuration scripts used by legitimate systems. These files frequently contain hardcoded "
            "administrative passwords, domain join credentials, and SSH keys."
        ),
        "impact": (
            "Unauthenticated PXE access allows attackers to harvest sensitive credentials and configuration data "
            "used during the system deployment process. It can also be used to perform 'imaging attacks', "
            "where an attacker provides a malicious boot image to a legitimate system, installing a backdoored "
            "OS or capturing disk encryption keys during the boot process."
        ),
        "mitigations": [
            "Implement MAC-based filtering or 802.1X port security to restrict PXE boot access to authorised devices",
            "Ensure that OS deployment configuration files (Kickstart, Preseed, Unattend.xml) do not contain plaintext passwords",
            "Use PXE with password protection or UEFI Secure Boot to verify the integrity of the boot loader",
            "Isolate the PXE/Provisioning network into a dedicated VLAN accessible only during maintenance",
            "Monitor DHCP and TFTP logs for unexpected PXE boot requests from unrecognised MAC addresses",
        ],
        "cwe_ids": ["CWE-306", "CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker plugs into a data center management port and triggers a PXE boot. They download a "
            "ks.cfg file from the TFTP server, which contains the hashed root password and a plaintext "
            "domain-join service account credential. The attacker uses these to gain administrative access."
        ),
        "references": [
            "https://www.redhat.com/en/blog/overview-direct-pxe-boot-and-why-it-is-important",
        ],
        "tags": ["pxe", "boot", "provisioning", "credentials", "linux", "windows"],
    },
    {
        "slug": "stp-root-bridge-hijacking",
        "title": "STP Root Bridge Hijacking",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["network", "switching"],
        "description": (
            "Spanning Tree Protocol (STP) is used to prevent loops in switched networks by electing a 'Root "
            "Bridge'. An attacker can send Bridge Protocol Data Units (BPDUs) with a superior priority to "
            "force the network to elect the attacker's machine as the new Root Bridge. Once elected, all "
            "network traffic between different parts of the tree may be redirected through the attacker's "
            "device, allowing them to sniff, intercept, or disrupt network communications."
        ),
        "impact": (
            "Root Bridge hijacking allows an attacker to perform man-in-the-middle attacks at the Data Link "
            "layer (Layer 2). By forcing traffic through their device, the attacker can bypass some network "
            "segmentation and sniff traffic that would otherwise be isolated. It can also be used to cause "
            "massive network instability and Denial of Service by triggering constant re-elections."
        ),
        "mitigations": [
            "Enable BPDU Guard on all edge ports to automatically disable any port that receives an STP BPDU",
            "Configure Root Guard on legitimate downlink ports to prevent unauthorised switches from becoming root",
            "Manually set the STP priority of core switches to the lowest possible value (e.g., 4096)",
            "Use modern versions of STP, such as Rapid STP (RSTP) or Multiple STP (MSTP), properly hardened",
            "Implement physical security and port authentication (802.1X) to prevent unauthorised device connections",
        ],
        "cwe_ids": ["CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": (
            "An attacker connects a laptop and uses yersinia to send STP BPDUs with priority 0. The network "
            "re-converges, and the attacker's laptop becomes the Root Bridge. All traffic between two major "
            "switch blocks now passes through the attacker's laptop, where they capture unauthenticated sessions."
        ),
        "references": [
            "https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/10588-stp-root-guard.html",
        ],
        "tags": ["stp", "switching", "layer2", "mitm", "bridging"],
    },
]
