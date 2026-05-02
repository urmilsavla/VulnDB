
NETWORK_EXTENDED2_VULNS = [
    {
        "slug": "snmpv3-usm-user-enumeration",
        "title": "SNMPv3 USM User Enumeration via Error Response",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["SNMP", "Network Management", "Authentication"],
        "description": "SNMPv3 User-based Security Model (USM) is designed to provide secure access to network devices. However, a vulnerability exists in many implementations where the engine responds differently to requests with a valid versus an invalid username. By sending a discovery packet (Report PDU) or a request with a non-existent user, the device may return a specific OID or error code (like 'usmStatsUnknownUserNames') that confirms the user does not exist. Conversely, a valid user might trigger a different response or progress further into the authentication handshake. This allows an attacker to systematically enumerate valid SNMPv3 usernames on the target device.",
        "impact": "The technical impact is the loss of username confidentiality, which is a critical first step in a brute-force or credential-stuffing attack. Once a valid username is identified, the attacker can focus their efforts on cracking the authentication and privacy keys. Business impact includes a significantly increased risk of unauthorized network management access, which could lead to device reconfiguration, traffic interception, or full network outage.",
        "mitigations": [
            "Configure the SNMPv3 engine to return generic error responses for all authentication failures.",
            "Implement rate limiting on SNMP discovery and request packets to hinder enumeration scripts.",
            "Use strong, non-predictable usernames for SNMPv3 accounts.",
            "Restrict SNMP access to specific management IP addresses using ACLs.",
            "Monitor SNMP logs for an unusual number of 'unknown username' or 'authentication failure' events."
        ],
        "cwe_ids": ["CWE-200", "CWE-204"],
        "owasp_refs": [],
        "cve_ids": ["CVE-1999-0517"],
        "scenario": "An attacker uses a scanning tool to send millions of SNMPv3 requests to a core router. By analyzing the 'usmStatsUnknownUserNames' counter in the response, the attacker identifies 'admin_net' as a valid username and subsequently launches a dictionary attack against that specific account.",
        "references": [
            "https://tools.ietf.org/html/rfc3414",
            "https://www.cisco.com/c/en/us/support/docs/ip/simple-network-management-protocol-snmp/13506-snmp-traps.html"
        ],
        "tags": ["Reconnaissance", "Enumeration", "SNMP"]
    },
    {
        "slug": "voip-sip-invite-flood-dos",
        "title": "VoIP SIP INVITE Flood Distributed Denial of Service",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["VoIP", "SIP", "DoS"],
        "description": "Session Initiation Protocol (SIP) is used to establish VoIP calls. An INVITE flood is a type of application-layer DoS attack where the attacker sends a massive volume of SIP INVITE requests to a VoIP gateway or PBX. Each INVITE requires the target to allocate resources (memory, socket, state) and often triggers a database lookup or an authentication challenge. Because SIP over UDP is stateless, an attacker can easily spoof the source IP, making it difficult to filter the traffic. If the target's processing capacity is exceeded, it will be unable to handle legitimate calls, leading to a complete service outage.",
        "impact": "The technical impact is the exhaustion of CPU and memory resources on the VoIP infrastructure, causing a Denial of Service. This affects all users reliant on the system for voice and video communication. Business impact is severe for call centers, emergency services, and any organization where voice communication is mission-critical, leading to lost revenue and potential safety risks.",
        "mitigations": [
            "Implement a SIP-aware firewall or Session Border Controller (SBC) to perform rate limiting and deep packet inspection.",
            "Enable SIP authentication for all INVITE requests to prevent unauthenticated resource consumption.",
            "Use SIP over TLS to provide stateful communication and prevent easy IP spoofing.",
            "Configure 'Max-Forwards' and other SIP header limits to prevent amplification and loops.",
            "Deploy DDoS mitigation services that can identify and scrub application-layer SIP floods."
        ],
        "cwe_ids": ["CWE-400", "CWE-770"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "A disgruntled former employee uses a botnet to send 50,000 SIP INVITE packets per second to their former company's PBX. The PBX becomes overwhelmed trying to challenge the fake requests, and legitimate customers receive 'Service Unavailable' errors when trying to call support.",
        "references": [
            "https://tools.ietf.org/html/rfc3261",
            "https://www.nist.gov/publications/security-considerations-voice-over-ip-systems"
        ],
        "tags": ["DoS", "VoIP", "Availability"]
    },
    {
        "slug": "mqtt-wildcard-topic-leak",
        "title": "MQTT Wildcard Topic Unauthorized Subscription",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["MQTT", "IoT", "Information Disclosure"],
        "description": "MQTT is a lightweight messaging protocol commonly used in IoT. It uses a topic-based publish/subscribe model. A vulnerability occurs when an MQTT broker is misconfigured to allow unauthenticated or low-privileged users to subscribe to wildcard topics like '#' (multi-level) or '+' (single-level). If an attacker can successfully subscribe to '#', they will receive every message published to every topic on the broker. This often includes sensitive sensor data, device status updates, and even command-and-control messages intended for specific industrial or home automation devices.",
        "impact": "The technical impact is a massive information disclosure. It allows an attacker to passively monitor all traffic on the IoT network, potentially capturing PII, operational data, and security-sensitive configurations. Business impact includes the compromise of proprietary industrial processes, the loss of user privacy, and the potential for a secondary attack where the attacker publishes malicious commands to identified topics.",
        "mitigations": [
            "Enforce strict authentication and authorization (ACLs) for all MQTT clients.",
            "Configure the broker to explicitly disallow the use of '#' and '+' wildcards for untrusted clients.",
            "Implement 'Topic-Based' access control, ensuring clients can only subscribe to their specific sub-trees.",
            "Use TLS for all MQTT communication to prevent sniffing and ensure client identity.",
            "Regularly audit the MQTT broker configuration and client permission sets."
        ],
        "cwe_ids": ["CWE-200", "CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An unauthenticated attacker connects to a public-facing MQTT broker used by a smart-city project. By subscribing to the '#' topic, they start receiving real-time GPS coordinates of city buses, current status of traffic lights, and even debug logs containing administrative credentials.",
        "references": [
            "https://mqtt.org/mqtt-specification/",
            "https://www.hivemq.com/blog/mqtt-security-fundamentals-authorization/"
        ],
        "tags": ["IoT", "MQTT", "Information Disclosure"]
    },
    {
        "slug": "amqp-queue-poisoning-headers",
        "title": "AMQP Message Queue Poisoning via Malformed Headers",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["AMQP", "Message Queue", "RCE"],
        "description": "Advanced Message Queuing Protocol (AMQP) is used for robust messaging between applications. A 'Queue Poisoning' attack occurs when an attacker publishes a message with malformed or malicious headers to a queue. If the consuming application (the 'Worker') fails to properly validate these headers before processing, it can lead to various failures. For example, a very large 'x-delay' header might exhaust memory, or a specifically crafted 'content-type' could trigger a vulnerability in the deserialization library used by the consumer (e.g., YAML or Java serialization). This can cause the consumer to crash or execute arbitrary code.",
        "impact": "The technical impact ranges from a persistent Denial of Service (as the 'poison' message may be requeued and repeatedly crash consumers) to Remote Code Execution (RCE) on the worker nodes. Business impact is significant, as it can disrupt critical data processing pipelines and lead to a full compromise of the application's backend infrastructure.",
        "mitigations": [
            "Implement rigorous schema validation for all messages and headers at the consumer side.",
            "Use a 'Dead Letter Exchange' (DLX) to automatically isolate messages that fail processing after a certain number of attempts.",
            "Avoid using unsafe deserialization formats; prefer JSON with a strict schema.",
            "Limit the size and complexity of allowed AMQP headers.",
            "Run consumers in isolated, low-privilege environments (containers) to limit the impact of a potential RCE."
        ],
        "cwe_ids": ["CWE-20", "CWE-502"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker sends a message to a task queue with a 'Content-Type' header set to 'application/x-java-serialized-object' containing a gadget chain. When the background worker attempts to log the message's metadata, it deserializes the header, triggering the RCE and giving the attacker a shell on the worker node.",
        "references": [
            "https://www.amqp.org/resources/specifications",
            "https://www.rabbitmq.com/blog/2010/11/08/amqp-security-considerations/"
        ],
        "tags": ["Message Queue", "RCE", "Deserialization"]
    },
    {
        "slug": "modbus-tcp-unauthenticated-write",
        "title": "Modbus/TCP Unauthenticated Register Write",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Modbus", "ICS", "SCADA"],
        "description": "Modbus/TCP is a legacy industrial protocol that lacks built-in authentication or encryption. It is widely used in ICS and SCADA environments to control PLCs and sensors. A critical vulnerability exists where any device with network access to the PLC can send a 'Write Single Register' (Function Code 06) or 'Write Multiple Registers' (Function Code 16) command. Because there is no handshake or credential check, the PLC will immediately execute the command, potentially changing critical setpoints, disabling safety limits, or stopping industrial processes.",
        "impact": "The technical impact is unauthorized control over physical industrial equipment. This can lead to equipment damage, process disruption, and safety hazards. Business impact is extreme, including production downtime, environmental damage, and potential loss of life in critical infrastructure environments like power plants or water treatment facilities.",
        "mitigations": [
            "Isolate Industrial Control Systems (ICS) from the public internet and general corporate networks using a DMZ.",
            "Use an Industrial Firewall or Unidirectional Gateway (Data Diode) to restrict Modbus traffic to authorized management stations.",
            "Implement 'Modbus Security' (TLS-wrapped Modbus) if supported by the hardware.",
            "Use VPNs with strong multi-factor authentication for remote access to the OT network.",
            "Monitor network traffic for anomalous Modbus commands or connections from unrecognized IP addresses."
        ],
        "cwe_ids": ["CWE-287", "CWE-306"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker gains access to a factory's Wi-Fi network and identifies a PLC controlling a conveyor belt. They use a simple script to send a Modbus 'Write' command that changes the motor speed to 200%, causing the belt to snap and halting production for three days.",
        "references": [
            "http://www.modbus.org/docs/Modbus_Messaging_Implementation_Guide_V1_0b.pdf",
            "https://www.cisa.gov/uscert/ics/advisories/ICSA-20-191-01"
        ],
        "tags": ["ICS", "Critical Infrastructure", "Modbus"]
    },
    {
        "slug": "s7comm-pdu-injection",
        "title": "Siemens S7Comm PDU Injection Command Execution",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["S7Comm", "Siemens", "PLC"],
        "description": "The Siemens S7Comm protocol is used for communication between Siemens S7 PLCs and HMI/SCADA systems. While newer versions (S7CommPlus) have some security features, the original S7Comm is unauthenticated and unencrypted. A vulnerability exists where an attacker can inject malicious Protocol Data Units (PDUs) into an existing session or start a new one. By sending a 'Setup Communication' PDU followed by a 'Write Var' PDU, an attacker can modify any memory area in the PLC, including inputs, outputs, and internal markers, effectively hijacking the control logic.",
        "impact": "The technical impact is the total compromise of the PLC's operational state. This allows an attacker to manipulate industrial processes with surgical precision. Business impact is catastrophic, potentially leading to sophisticated industrial sabotage, theft of proprietary manufacturing data, and severe safety risks to personnel.",
        "mitigations": [
            "Upgrade to Siemens S7-1200/1500 series PLCs and enable 'Protection' levels and 'S7CommPlus' security features.",
            "Segment the OT network using the 'Purdue Model' to prevent lateral movement from IT to OT.",
            "Enable 'Block Password' and 'Read/Write' protection on the PLC hardware.",
            "Use deep packet inspection (DPI) firewalls that can validate the legitimacy of S7 PDUs.",
            "Implement comprehensive logging and alerting for any PLC configuration changes."
        ],
        "cwe_ids": ["CWE-287", "CWE-345"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "A state-sponsored actor penetrates a chemical plant's network. They use a custom tool to inject S7Comm PDUs into the PLC controlling the temperature of a reactor, slowly increasing it while spoofing the HMI to show a normal temperature, eventually causing a safety valve release.",
        "references": [
            "https://thescadaconfidential.blogspot.com/2013/11/siemens-s7comm-plus-again.html",
            "https://github.com/moki-ics/s7comm-protocol"
        ],
        "tags": ["PLC", "Siemens", "Industrial Sabotage"]
    },
    {
        "slug": "wpa3-sae-dragonblood",
        "title": "WPA3 SAE Dragonblood Side-Channel Attack",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["WPA3", "Wi-Fi", "Side-Channel"],
        "description": "WPA3 was introduced to fix the security weaknesses of WPA2, specifically the 'KRACK' vulnerability and offline dictionary attacks, using the Simultaneous Authentication of Equals (SAE) handshake. However, the 'Dragonblood' vulnerabilities reveal that SAE's 'Hunting and Pecking' algorithm for password-to-element mapping is susceptible to side-channel attacks. By monitoring the timing and cache access patterns of a device performing the WPA3 handshake, an attacker can gain information about the pre-shared key (PSK). This effectively re-introduces the possibility of offline dictionary attacks against WPA3-Personal networks.",
        "impact": "The technical impact is the degradation of WPA3 security back to the level of WPA2, allowing for the cracking of Wi-Fi passwords. This compromises the confidentiality of all traffic on the wireless network. Business impact is high for organizations relying on WPA3 for secure wireless access, as it enables unauthorized network entry and data interception.",
        "mitigations": [
            "Update wireless access points and client devices to use the 'Hash-to-Element' (H2E) method, which is resistant to Dragonblood.",
            "Use exceptionally long and complex Wi-Fi passwords to make dictionary attacks unfeasible.",
            "Transition to WPA3-Enterprise (802.1X/EAP) which does not use the SAE handshake.",
            "Enable 'PMF' (Protected Management Frames) as required by WPA3 to prevent deauthentication attacks.",
            "Regularly scan for and disable legacy WPA2/WPA3-Transition mode support if possible."
        ],
        "cwe_ids": ["CWE-203", "CWE-385"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2019-9494"],
        "scenario": "An attacker sits in a coffee shop and uses a specialized Wi-Fi card to capture the timing of WPA3 handshakes from a neighboring office. After collecting enough data, they run an offline brute-force attack on their laptop and successfully recover the office's 'secure' WPA3 password.",
        "references": [
            "https://wpa3.mathyvanhoef.com/",
            "https://vuls.cert.org/confluence/display/VU/871675"
        ],
        "tags": ["Wi-Fi", "WPA3", "Cryptography"]
    },
    {
        "slug": "ble-pairing-downgrade",
        "title": "Bluetooth BLE Pairing Downgrade to Legacy Mode",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["Bluetooth", "BLE", "MITM"],
        "description": "Bluetooth Low Energy (BLE) supports multiple pairing methods, with 'Secure Connections' (using ECDH) being the most secure. However, to maintain backward compatibility, many BLE stacks allow a 'Downgrade' to 'Legacy Pairing' (using a short PIN or Just Works). An attacker can perform a Man-in-the-Middle (MitM) attack during the pairing process by spoofing the IO capabilities of both devices (e.g., telling the phone the peripheral has no display, and telling the peripheral the phone has no keyboard). This forces the devices to use the insecure 'Just Works' method, which is trivial to intercept and crack.",
        "impact": "The technical impact is the interception of the BLE encryption keys, allowing the attacker to decrypt all future traffic between the devices. This leads to the disclosure of sensitive data and the potential for command injection. Business impact is critical for healthcare devices, smart locks, and wearable tech that rely on BLE for secure communication.",
        "mitigations": [
            "Implement 'Secure Connections Only' mode in the BLE stack, which prevents any fallback to legacy pairing.",
            "Require 'MITM Protection' (authenticated pairing) for all sensitive BLE characteristics.",
            "Use a display and/or keyboard for 'Passkey Entry' pairing whenever hardware allows.",
            "Implement application-layer encryption on top of the BLE link.",
            "Notify the user if the pairing method used is not the highest available security level."
        ],
        "cwe_ids": ["CWE-757", "CWE-300"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2020-10135"],
        "scenario": "A user pairs their new BLE-enabled insulin pump with their smartphone. An attacker nearby uses a BLE-spoofing tool to intercept the pairing and force a 'Just Works' downgrade. The attacker now captures the user's glucose levels and can potentially inject a command to deliver a lethal dose of insulin.",
        "references": [
            "https://www.bluetooth.com/learn-about-bluetooth/key-attributes/security/pairing-methods/",
            "https://insinuator.net/2020/05/bluetooth-pairing-downgrade-vulnerability/"
        ],
        "tags": ["Bluetooth", "Downgrade", "MITM"]
    },
    {
        "slug": "cisco-ios-xe-restconf-privesc",
        "title": "Cisco IOS XE RESTCONF Privilege Escalation",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Cisco", "IOS XE", "Privilege Escalation"],
        "description": "A critical vulnerability exists in the RESTCONF feature of Cisco IOS XE software when it is exposed to the internet or an untrusted network. The vulnerability allows an unauthenticated, remote attacker to gain high-privileged (Level 15) access to the device. By sending a specially crafted HTTP request to the RESTCONF endpoint, the attacker can bypass the authentication logic and execute arbitrary commands or modify the device configuration. This is often associated with the creation of a local user account with administrative privileges, providing a persistent backdoor.",
        "impact": "The technical impact is the total compromise of the Cisco networking device. This allows for traffic redirection, credential theft, and full network takeover. Business impact is catastrophic, especially for ISPs and large enterprises, as it can lead to massive data breaches and widespread network outages.",
        "mitigations": [
            "Disable the RESTCONF feature if it is not required for management ('no ip http secure-server' or 'no ip http server').",
            "Apply the latest security patches from Cisco immediately.",
            "Restrict access to the RESTCONF and HTTP/HTTPS management interfaces to a trusted management subnet using ACLs.",
            "Monitor local user accounts for any unrecognized entries with Level 15 privileges.",
            "Check for the presence of specific 'backdoor' files or artifacts in the device's file system (e.g., 'webui/logout-confirm.html')."
        ],
        "cwe_ids": ["CWE-287", "CWE-269"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2023-20198"],
        "scenario": "An attacker scans the internet for Cisco routers with RESTCONF enabled. They find a target and send a crafted HTTP POST request that creates a new user 'net_admin_secret' with privilege 15. The attacker then logs in via SSH and redirects all corporate VPN traffic to their own server.",
        "references": [
            "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-restconf-privesc-L22yxjb2",
            "https://blog.talosintelligence.com/active-exploitation-of-cisco-ios-xe-software/"
        ],
        "tags": ["Cisco", "Backdoor", "RCE"]
    },
    {
        "slug": "juniper-junos-netconf-injection",
        "title": "Juniper JunOS CLI Command Injection via Netconf",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Juniper", "JunOS", "Netconf"],
        "description": "Juniper JunOS devices use the Netconf protocol for XML-based configuration management. A vulnerability exists where the XML parser or the underlying CLI handler fails to properly sanitize input within specific Netconf tags (like '<command>' or within custom RPC calls). An attacker with valid Netconf credentials (even low-privileged ones) can use shell metacharacters (like ';', '|', or '`') to break out of the intended XML context and execute arbitrary shell commands on the underlying FreeBSD-based OS of the router.",
        "impact": "The technical impact is a full shell breakout on the networking device, leading to Remote Code Execution (RCE) with root privileges. This allows the attacker to install persistent malware, capture traffic at the kernel level, and bypass all JunOS CLI-based security controls. Business impact includes a complete breach of the network core and the potential for long-term, undetected espionage.",
        "mitigations": [
            "Disable Netconf if it is not being used for automation.",
            "Apply the latest JunOS security updates to patch the XML parsing and CLI handling logic.",
            "Implement strict ACLs to ensure only authorized management systems can reach the Netconf port (default 830).",
            "Use the 'least privilege' principle for Netconf user accounts, restricting their access to only necessary RPCs.",
            "Regularly audit the device's shell history and system logs for suspicious activity."
        ],
        "cwe_ids": ["CWE-78", "CWE-91"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2023-36844"],
        "scenario": "An attacker compromises a network monitoring server that has Netconf access to core Juniper switches. They use the server's credentials to send a malicious XML payload to a switch, injecting a command that opens a reverse shell, giving the attacker root access to the switch's OS.",
        "references": [
            "https://kb.juniper.net/InfoCenter/index?page=content&id=JSA72437",
            "https://www.watchtowr.com/blog/juniper-junos-rce-cve-2023-36844"
        ],
        "tags": ["Juniper", "RCE", "Command Injection"]
    },
    {
        "slug": "ipv6-extension-header-bypass",
        "title": "IPv6 Extension Header Firewall Bypass",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["IPv6", "Firewall", "ACL Bypass"],
        "description": "IPv6 introduced 'Extension Headers' (like Fragmentation, Routing, and Hop-by-Hop) to add flexibility. However, many older or poorly configured firewalls struggle to process deeply nested or malformed extension header chains. An attacker can craft an IPv6 packet where the actual transport layer header (TCP/UDP) is hidden behind a series of redundant or oversized extension headers. If the firewall fails to 'walk' the entire chain, it may default to an 'Allow' rule for the 'unknown' or 'too complex' packet, effectively bypassing the configured security policy.",
        "impact": "The technical impact is a complete bypass of the firewall's access control lists (ACLs). This allows an attacker to send unauthorized traffic to internal systems that should be protected. Business impact includes the exposure of private servers, the bypass of segmentation, and an increased risk of targeted attacks against internal infrastructure.",
        "mitigations": [
            "Use modern firewalls with 'IPv6 Deep Packet Inspection' capabilities that can correctly parse and validate extension header chains.",
            "Configure the firewall to drop IPv6 packets with more than a specific number of extension headers.",
            "Enforce a 'Default Drop' policy for any packets that the firewall cannot fully inspect.",
            "Disable IPv6 on network segments where it is not required.",
            "Regularly test firewall rules using IPv6-specific fuzzing tools like 'THC-IPv6'."
        ],
        "cwe_ids": ["CWE-290", "CWE-693"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "A company has a firewall rule blocking all external TCP port 445 traffic. An attacker sends an IPv6 packet to an internal file server with port 445, but hides the TCP header behind four 'Destination Options' extension headers. The firewall's parser gives up after the second header and allows the packet through, allowing the attacker to launch an SMB exploit.",
        "references": [
            "https://tools.ietf.org/html/rfc7045",
            "https://www.ietf.org/id/draft-ietf-v6ops-ipv6-extension-header-deploy-05.txt"
        ],
        "tags": ["IPv6", "Firewall Bypass", "ACL"]
    },
    {
        "slug": "mpls-label-spoofing-vpn-leak",
        "title": "MPLS Label Spoofing for VPN Traffic Interception",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["MPLS", "VPN", "Service Provider"],
        "description": "Multi-Protocol Label Switching (MPLS) is the backbone of most provider-grade VPNs (L3VPN). Security relies on the fact that an attacker cannot inject packets into the MPLS core. However, if a Provider Edge (PE) router is misconfigured to accept MPLS-labeled packets from a Customer Edge (CE) router (an 'Untrusted Interface'), an attacker can 'spoof' the MPLS label. By guessing or discovering the label associated with a different customer's VPN, the attacker can inject their own traffic into that customer's private network.",
        "impact": "The technical impact is a cross-customer VPN data leak and unauthorized network access. This completely breaks the isolation that MPLS VPNs are supposed to provide. Business impact is severe for service providers, as it violates SLAs and compromises the privacy of all their enterprise customers, leading to legal liability and loss of reputation.",
        "mitigations": [
            "Never accept MPLS-labeled packets on interfaces connected to Customer Edge (CE) routers.",
            "Enable 'Label Unicast Reverse Path Forwarding' (uRPF) to verify the source of labeled packets.",
            "Use 'MPLS TTL Propagation' controls to prevent internal topology discovery.",
            "Implement strong BGP authentication (MD5/Keychain) between PE and CE routers.",
            "Perform regular audits of the MPLS core configuration to ensure strict interface tagging."
        ],
        "cwe_ids": ["CWE-284", "CWE-923"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "A malicious customer at a data center realizes their ISP's router accepts labeled packets. They craft a packet with an MPLS label they found in a leaked configuration file belonging to a major bank. The ISP's router blindly forwards the packet into the bank's 'private' network, allowing the attacker to scan their internal servers.",
        "references": [
            "https://tools.ietf.org/html/rfc4364",
            "https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/mpls/configuration/xe-16/mp-l3-vpns-xe-16-book/mp-vpn-security.html"
        ],
        "tags": ["MPLS", "VPN", "Traffic Injection"]
    },
    {
        "slug": "sdn-controller-southbound-auth-bypass",
        "title": "SDN Controller Southbound API Auth Bypass",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["SDN", "OpenFlow", "Control Plane"],
        "description": "Software-Defined Networking (SDN) uses a centralized controller to manage network switches via a 'Southbound API' (like OpenFlow or P4Runtime). A critical vulnerability occurs if the controller does not properly authenticate the switches connecting to it. An attacker can connect a 'Rogue Switch' (or a VM emulating one) to the controller. If the controller accepts the connection, the attacker can spoof the network topology, intercept flow rules intended for other switches, and even inject 'Packet-In' messages that could trigger vulnerabilities in the controller's logic.",
        "impact": "The technical impact is the compromise of the SDN controller's control plane. This allows an attacker to manipulate the entire network's routing and security policies. Business impact is extreme, as it can lead to total network subversion, data exfiltration, and massive service disruption in highly automated data centers or telco clouds.",
        "mitigations": [
            "Enforce mutual TLS (mTLS) for all Southbound API connections between the controller and switches.",
            "Maintain a whitelist of authorized switch IDs and certificate fingerprints in the SDN controller.",
            "Implement rate limiting for 'Packet-In' messages to prevent DoS attacks on the controller's CPU.",
            "Use a dedicated, out-of-band management network for all control plane traffic.",
            "Regularly audit the controller's logs for unauthorized switch connection attempts."
        ],
        "cwe_ids": ["CWE-287", "CWE-306"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker gains access to a server in a cloud data center. They run a software-based OpenFlow switch and connect it to the main SDN controller, which has 'Auto-Provisioning' enabled without authentication. The rogue switch claims to be the gateway for all internal traffic, and the controller starts sending it all the data.",
        "references": [
            "https://www.opennetworking.org/wp-content/uploads/2013/05/sdn-security-considerations.pdf",
            "https://ieeexplore.ieee.org/document/7091147"
        ],
        "tags": ["SDN", "OpenFlow", "Control Plane"]
    },
    {
        "slug": "voip-rtp-media-interception",
        "title": "VoIP RTP Media Stream Interception and Replay",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["VoIP", "RTP", "Privacy"],
        "description": "While SIP handles the call setup, the Real-time Transport Protocol (RTP) carries the actual voice/video data. Many VoIP implementations encrypt SIP but leave RTP in plain text. An attacker with network access (via a compromised switch, Wi-Fi, or an ARP spoofing attack) can capture the RTP packets. Using tools like Wireshark, the attacker can reconstruct the audio stream and listen to the conversation in real-time. Furthermore, the attacker can 'Replay' or 'Inject' RTP packets to play pre-recorded audio into an active call, potentially deceiving the participants.",
        "impact": "The technical impact is the total loss of confidentiality and integrity for voice and video communications. Business impact includes the exposure of sensitive business discussions, the theft of trade secrets, and the potential for social engineering attacks using injected audio.",
        "mitigations": [
            "Implement Secure RTP (SRTP) for all voice and video traffic to provide encryption and integrity.",
            "Use 'SRTP with ZRTP' or 'DTLS-SRTP' for robust, end-to-end key exchange.",
            "Ensure the SIP signaling is also encrypted (SIP over TLS) to protect the SRTP keys.",
            "Segment VoIP traffic into a dedicated VLAN with strict access controls.",
            "Implement port security and DHCP snooping to prevent ARP spoofing and Man-in-the-Middle attacks."
        ],
        "cwe_ids": ["CWE-200", "CWE-312"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker performs an ARP spoofing attack in an office's conference room. They capture the unencrypted RTP traffic of a high-level executive's call with a merger target, later using the recorded details for illegal insider trading.",
        "references": [
            "https://tools.ietf.org/html/rfc3550",
            "https://tools.ietf.org/html/rfc3711"
        ],
        "tags": ["VoIP", "Eavesdropping", "RTP"]
    },
    {
        "slug": "mqtt-retained-message-malware",
        "title": "MQTT Retained Message Malware Distribution",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["MQTT", "IoT", "Malware"],
        "description": "MQTT supports 'Retained Messages', where the broker stores the last message published to a topic and sends it to any new subscriber. A vulnerability exists if an attacker can publish a malicious retained message to a topic that many IoT devices subscribe to during their initialization (e.g., 'config/update' or 'firmware/current'). When a new or rebooted device connects and subscribes, it immediately receives the malicious payload. If the device's firmware update or configuration logic is flawed, it may execute the malicious code or point itself to an attacker-controlled update server.",
        "impact": "The technical impact is the automated and persistent distribution of malicious payloads to a large fleet of IoT devices. This can lead to a widespread botnet infection or permanent device bricking. Business impact includes the total loss of an IoT product line's integrity, massive recall costs, and severe damage to the company's brand.",
        "mitigations": [
            "Implement strict ACLs to ensure only authorized administrative clients can publish to 'control' topics.",
            "Require all firmware and configuration updates to be digitally signed and verified by the device.",
            "Disable the 'Retained' flag for sensitive topics unless absolutely necessary for functionality.",
            "Regularly scan the MQTT broker for unusual or oversized retained messages.",
            "Use a secure boot mechanism on IoT devices to prevent the execution of untrusted code."
        ],
        "cwe_ids": ["CWE-494", "CWE-284"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker finds an open MQTT broker for a smart-lighting company. They publish a 'retained' message to 'system/global_config' containing a URL to a malicious firmware. Over the next week, thousands of lightbulbs across the city reboot, download the update, and become part of a DDoS botnet.",
        "references": [
            "https://www.hivemq.com/blog/mqtt-essentials-part-8-retained-messages/",
            "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-13831"
        ],
        "tags": ["IoT", "Malware Propagation", "MQTT"]
    },
    {
        "slug": "snmp-trap-spoofing",
        "title": "SNMP Trap Spoofing for Security Event Falsification",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["SNMP", "Monitoring", "Spoofing"],
        "description": "SNMP Traps are asynchronous alerts sent from network devices to a management station (NMS). Most SNMPv1 and v2c traps are unauthenticated and sent via UDP. An attacker can easily spoof the source IP and the 'agent-addr' field within the trap packet to make it appear as though a legitimate device is reporting a critical event. This can be used to flood the NMS with false alerts (DoS on the security team) or, more subtly, to clear a real alert (e.g., sending a 'LinkUp' trap immediately after a 'LinkDown' event caused by a physical intrusion).",
        "impact": "The technical impact is the manipulation of the network's monitoring and incident response system. This leads to a loss of visibility and the potential for undetected malicious activity. Business impact includes delayed response to real outages and the possibility of a physical breach going unnoticed due to falsified network status.",
        "mitigations": [
            "Upgrade to SNMPv3 for all trap communication to benefit from authentication and encryption.",
            "Configure the NMS to only accept traps from a known-good list of IP addresses.",
            "Use a dedicated, secure management VLAN for all SNMP traffic.",
            "Cross-validate critical traps using other monitoring methods (e.g., Syslog or NetFlow).",
            "Implement rate limiting for incoming traps at the NMS to prevent alert fatigue and DoS."
        ],
        "cwe_ids": ["CWE-290", "CWE-345"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker physically disconnects a security camera. They immediately send a spoofed SNMP 'LinkUp' trap to the central monitoring station, making it look like the camera is still online. The security guard sees a 'green' status on their dashboard and doesn't investigate the frozen image.",
        "references": [
            "https://tools.ietf.org/html/rfc1157",
            "https://www.rapid7.com/blog/post/2016/11/01/snmp-security-best-practices/"
        ],
        "tags": ["Spoofing", "Incident Response", "SNMP"]
    },
    {
        "slug": "bacnet-apdu-segmentation-overflow",
        "title": "BACnet APDU Segmentation Buffer Overflow",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["BACnet", "Building Automation", "Buffer Overflow"],
        "description": "BACnet is the standard protocol for Building Automation and Control networks (HVAC, lighting, elevators). To handle large data transfers, BACnet uses 'APDU Segmentation'. A vulnerability exists in the way many BACnet stacks handle the reassembly of these segments. By sending a series of specifically crafted, overlapping, or out-of-order segments with a large 'Total Segment Count', an attacker can trigger a buffer overflow in the memory of the target device (like a Global Controller or a smart thermostat).",
        "impact": "The technical impact is a Denial of Service (crash) or potentially Remote Code Execution (RCE) on the building's control hardware. Business impact is significant, as it can lead to the loss of climate control in data centers (causing server overheating), the disruption of elevator services, or the disabling of building security systems.",
        "mitigations": [
            "Isolate the BACnet/IP network from all other corporate and public networks.",
            "Apply firmware updates from building automation vendors that patch the segmentation logic.",
            "Use BACnet/SC (Secure Connect) which uses TLS to provide a secure transport for BACnet messages.",
            "Implement an IDS/IPS that can detect malformed or anomalous BACnet APDU patterns.",
            "Limit the maximum number of allowed segments for any single BACnet transaction."
        ],
        "cwe_ids": ["CWE-119", "CWE-787"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2019-12480"],
        "scenario": "An attacker gains access to a university's Wi-Fi. They identify a BACnet-enabled HVAC controller for the server room. By sending a 'segmented' exploit, they crash the controller, causing the AC to turn off and the university's main data center to overheat and shut down.",
        "references": [
            "http://www.bacnet.org/",
            "https://www.cisa.gov/uscert/ics/advisories/icsa-19-213-02"
        ],
        "tags": ["Building Automation", "BACnet", "RCE"]
    },
    {
        "slug": "iec-104-command-hijacking",
        "title": "IEC 60870-5-104 Telecontrol Command Hijacking",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["IEC 104", "Electric Grid", "Command Injection"],
        "description": "IEC 60870-5-104 (IEC 104) is a protocol used in electric power systems for telecontrol and data acquisition. It lacks any inherent security features. An attacker with network access to the TCP port 2404 of a Remote Terminal Unit (RTU) can send 'Select' and 'Execute' commands for specific Application Service Data Units (ASDUs). By monitoring the traffic to identify the correct Address of the Information Object (IOA), an attacker can hijack the command sequence to open breakers, change voltage setpoints, or shut down entire substations.",
        "impact": "The technical impact is unauthorized control over the electrical grid's switching and regulation infrastructure. This can lead to localized or widespread power outages and physical damage to high-voltage equipment. Business impact is extreme, including massive economic loss, societal disruption, and critical safety risks.",
        "mitigations": [
            "Use VPNs or IPsec tunnels for all IEC 104 communication over wide-area networks.",
            "Implement 'IEC 62351' security standards, which add authentication and encryption to IEC 104.",
            "Use specialized industrial firewalls to restrict IEC 104 commands to authorized Master Stations.",
            "Segment the power system control network from all other IT and OT traffic.",
            "Monitor for anomalous IEC 104 'Select/Execute' sequences that do not originate from the HMI."
        ],
        "cwe_ids": ["CWE-287", "CWE-306"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker penetrates the network of a regional utility company. They identify an RTU at a key substation. By sending a malicious IEC 104 'Execute' command to IOA 512, they open the main circuit breaker, plunging a city of 100,000 people into darkness.",
        "references": [
            "https://webstore.iec.ch/publication/6016",
            "https://www.kaspersky.com/blog/iec-60870-5-104-security/16309/"
        ],
        "tags": ["Electric Grid", "IEC 104", "Command Hijacking"]
    },
    {
        "slug": "bluetooth-l2cap-memleak",
        "title": "Bluetooth L2CAP Layer Fragmentation Memory Leak",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Bluetooth", "L2CAP", "Memory Safety"],
        "description": "The Logical Link Control and Adaptation Protocol (L2CAP) is a core component of the Bluetooth stack responsible for multiplexing and fragmentation. A vulnerability exists in some Bluetooth stacks (especially in embedded IoT devices) where the reassembly buffer for fragmented L2CAP packets is not properly managed. An attacker can send a series of 'Start' fragments without ever sending the 'End' fragment, or send fragments with overlapping offsets. This can cause the target device to leak memory or overwrite adjacent memory regions, leading to a crash or potential code execution.",
        "impact": "The technical impact is a Denial of Service (DoS) or a potential Remote Code Execution (RCE) at a very low level of the wireless stack. Business impact is high for medical devices and industrial sensors where a wireless-triggered crash can lead to operational failure or data loss.",
        "mitigations": [
            "Update the Bluetooth stack firmware to the latest version to patch L2CAP reassembly logic.",
            "Implement a timeout for L2CAP fragment reassembly to free up stalled buffers.",
            "Use a Bluetooth stack that has been subjected to rigorous fuzzing and security audits.",
            "Minimize the maximum L2CAP MTU size to reduce the risk of large buffer allocations.",
            "Disable Bluetooth on devices where it is not strictly required for operation."
        ],
        "cwe_ids": ["CWE-401", "CWE-119"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2017-1000251"],
        "scenario": "An attacker walks through a hospital with a hidden Bluetooth fuzzer. They target a wireless patient monitor. By sending malformed L2CAP fragments, they cause the monitor to crash and reboot, leading to a temporary loss of critical patient data for the nursing staff.",
        "references": [
            "https://www.bluetooth.com/specifications/bluetooth-core-specification/",
            "https://armis.com/blueborne/"
        ],
        "tags": ["Bluetooth", "DoS", "Memory Leak"]
    },
    {
        "slug": "wpa3-h2e-downgrade",
        "title": "WPA3 SAE Hash-to-Element (H2E) Downgrade",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["WPA3", "Wi-Fi", "Downgrade"],
        "description": "WPA3-SAE introduced the 'Hash-to-Element' (H2E) method to replace the older 'Hunting and Pecking' method, which was vulnerable to side-channel attacks (Dragonblood). However, many devices still support both for compatibility. A vulnerability exists where an attacker can spoof a 'Transition Mode' or 'Hunting and Pecking Only' beacon for a network that actually supports H2E. This forces the client device to downgrade its security and use the older, vulnerable handshake, which the attacker can then exploit to recover the password via timing analysis.",
        "impact": "The technical impact is the successful execution of a downgrade attack, leading to the use of a weaker, crackable cryptographic handshake. This compromises the WPA3 protection of the Wi-Fi password. Business impact includes the unauthorized compromise of corporate wireless networks and the theft of sensitive data from connected clients.",
        "mitigations": [
            "Configure wireless access points to 'WPA3-Only' mode (disabling transition mode).",
            "Ensure all client devices are updated to prefer and enforce H2E whenever it is available.",
            "Monitor for 'Rogue' or 'Evil Twin' access points that advertise lower security for known SSIDs.",
            "Use strong, long passwords that remain difficult to crack even if the handshake is downgraded.",
            "Implement WPA3-Enterprise to avoid the SAE-Personal handshake altogether."
        ],
        "cwe_ids": ["CWE-757", "CWE-327"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2019-9494"],
        "scenario": "An attacker sets up a fake access point with the same SSID as a nearby office but only supports the older 'Hunting and Pecking' SAE method. A user's laptop, trying to connect, downgrades to the older method. The attacker captures the timing of the handshake and cracks the office password in two hours.",
        "references": [
            "https://www.wi-fi.org/news-events/newsroom/wi-fi-alliance-enhances-wi-fi-certified-wpa3-and-wi-fi-certified-enhanced-open",
            "https://vuls.cert.org/confluence/display/VU/871675"
        ],
        "tags": ["Wi-Fi", "WPA3", "Downgrade"]
    },
    {
        "slug": "mpls-ttl-topology-mapping",
        "title": "MPLS TTL Expiration Topology Mapping",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Low",
        "platform_tags": ["MPLS", "Reconnaissance", "Topology"],
        "description": "In an MPLS network, the 'Time-to-Live' (TTL) field in the MPLS label can be used for topology discovery. If 'TTL Propagation' is enabled, the IP TTL is copied to the MPLS TTL. An attacker can send traceroute-like packets with incrementing TTL values. When the MPLS TTL expires at an internal Label Switch Router (LSR), the LSR generates an ICMP 'Time Exceeded' message. By analyzing the source addresses of these ICMP messages, an attacker can map the entire internal structure of a provider's MPLS core, which should otherwise be invisible to the customer.",
        "impact": "The technical impact is an information disclosure of the service provider's internal network topology. This allows an attacker to identify specific router models, IP addresses, and the path taken by sensitive traffic. Business impact includes a loss of 'security through obscurity' and providing a roadmap for a more targeted attack against the provider's infrastructure.",
        "mitigations": [
            "Disable 'MPLS TTL Propagation' on Provider Edge (PE) routers ('no mpls ip propagate-ttl').",
            "Configure internal LSRs to not generate ICMP 'Time Exceeded' messages for MPLS-labeled packets.",
            "Filter ICMP traffic at the edge of the MPLS network to prevent internal addresses from leaking.",
            "Use private IP addresses (RFC 1918) for the loopback and interface addresses within the MPLS core.",
            "Regularly audit the traceroute behavior from customer-facing interfaces."
        ],
        "cwe_ids": ["CWE-200", "CWE-214"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker with a standard L3VPN connection uses a custom traceroute tool. By incrementing the TTL, they discover the IP addresses of the ISP's core 'P' routers and realize they are running an older, vulnerable version of IOS, which they then target for a BGP exploit.",
        "references": [
            "https://tools.ietf.org/html/rfc3443",
            "https://www.nanog.org/sites/default/files/meetings/nanog49/presentations/Tuesday/Steenbergen-MPLS-Traceroute.pdf"
        ],
        "tags": ["Reconnaissance", "MPLS", "Topology"]
    },
    {
        "slug": "sdn-topology-poisoning-lldp",
        "title": "SDN Topology Poisoning via LLDP Spoofing",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["SDN", "LLDP", "MITM"],
        "description": "SDN controllers often use the Link Layer Discovery Protocol (LLDP) to automatically discover the network topology. The controller sends LLDP packets out of all switch ports and listens for them on others to identify switch-to-switch links. A vulnerability exists where an attacker connected to a host port can 'reflect' or 'spoof' these LLDP packets. By sending crafted LLDP frames back to the controller, the attacker can trick it into believing there is a direct link between two distant switches, or that a host port is actually an inter-switch link.",
        "impact": "The technical impact is 'Topology Poisoning'. This causes the SDN controller to calculate incorrect routing paths, leading to traffic blackholing, man-in-the-middle opportunities, or the bypass of security-enforcement points (firewalls). Business impact is high for cloud providers as it can lead to cross-tenant traffic interception and massive network instability.",
        "mitigations": [
            "Digitally sign or add a unique HMAC to all LLDP packets sent by the SDN controller.",
            "Configure switch ports connected to hosts to drop any incoming LLDP packets (using 'lldp receive' off or similar).",
            "Implement 'Link Verification' logic in the controller that cross-validates LLDP data with other telemetry.",
            "Use a fixed, manually-defined topology for critical network segments instead of dynamic discovery.",
            "Monitor for unusual LLDP traffic patterns, such as multiple LLDP frames arriving on a single host-facing port."
        ],
        "cwe_ids": ["CWE-290", "CWE-345"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker in 'Tenant A' sends a spoofed LLDP packet to the cloud's SDN controller. The controller now thinks Tenant A's server is a core switch. It starts routing Tenant B's traffic through the attacker's server, allowing the attacker to sniff all of Tenant B's unencrypted data.",
        "references": [
            "https://ieeexplore.ieee.org/document/6979267",
            "https://www.usenix.org/system/files/conference/woot15/woot15-paper-al-shawish.pdf"
        ],
        "tags": ["SDN", "Topology Poisoning", "LLDP"]
    },
    {
        "slug": "amqp-vhost-isolation-bypass",
        "title": "AMQP Virtual Host Isolation Bypass",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["AMQP", "RabbitMQ", "Multi-tenancy"],
        "description": "AMQP (like RabbitMQ) uses 'Virtual Hosts' (vhosts) to provide multi-tenant isolation on a single broker. A vulnerability occurs if the broker's management plugin or the protocol implementation has a logic flaw that allows a user with permissions in one vhost to access queues or exchanges in another. This often happens due to improper path normalization in the management API or a failure to enforce vhost boundaries in specific AMQP methods (like 'exchange.bind' or 'queue.declare' with specially crafted names).",
        "impact": "The technical impact is a complete breakdown of multi-tenant isolation. An attacker can steal data from other departments or customers sharing the same broker, or even inject malicious messages into their processing pipelines. Business impact is severe for SaaS providers and enterprises using AMQP for internal service segmentation, leading to massive data breaches and compliance failures.",
        "mitigations": [
            "Keep the AMQP broker software and management plugins updated to the latest version.",
            "Implement a 'Denied by Default' permission model for all vhosts.",
            "Regularly audit the 'User-Vhost' mapping and associated permissions.",
            "Use separate physical or containerized brokers for highly sensitive or different-security-level tenants.",
            "Monitor the management API logs for any 'Access Denied' errors that might indicate an attempted vhost bypass."
        ],
        "cwe_ids": ["CWE-285", "CWE-22"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2015-0862"],
        "scenario": "A developer at a company has access to the 'test' vhost on the central RabbitMQ server. They discover a bug in the management UI where changing the vhost name in the URL to 'production' allows them to view all production queues. They successfully download sensitive customer order data from the 'prod_orders' queue.",
        "references": [
            "https://www.rabbitmq.com/vhosts.html",
            "https://www.cvedetails.com/cve/CVE-2015-0862/"
        ],
        "tags": ["AMQP", "Isolation Bypass", "Multi-tenancy"]
    },
    {
        "slug": "sip-registration-hijacking",
        "title": "SIP Registration Hijacking via Replay",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["VoIP", "SIP", "Authentication"],
        "description": "In VoIP, a 'REGISTER' message tells the SIP server where to find a user (their current IP). A vulnerability exists if the registration process does not use strong, non-repeating nonces (like 'Digest Authentication') or if it is unencrypted. An attacker can capture a valid 'REGISTER' packet from a user's phone and later 'Replay' it with a modified 'Contact' header pointing to the attacker's own IP. The SIP server, thinking the user has moved, will then route all incoming calls for that user to the attacker.",
        "impact": "The technical impact is the hijacking of a user's VoIP identity. This allows the attacker to intercept incoming calls, potentially capturing sensitive information or performing social engineering. Business impact includes unauthorized use of corporate phone lines (toll fraud) and the compromise of executive or support staff communications.",
        "mitigations": [
            "Mandate SIP over TLS (SIPS) to prevent the sniffing and capture of registration packets.",
            "Configure the SIP server to use 'Digest Authentication' with strong, one-time-use nonces.",
            "Implement 'IP-to-User' pinning or restrictions on how often a user's contact IP can change.",
            "Use short expiration times for registrations to force frequent re-authentication.",
            "Monitor for multiple simultaneous registrations for a single user account."
        ],
        "cwe_ids": ["CWE-294", "CWE-345"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker on an office Wi-Fi network captures the SIP registration packet of the CFO. They wait for the CFO to leave the office and then replay the packet with their own laptop's IP. For the next hour, all calls intended for the CFO are answered by the attacker, who phishes for the company's bank login details.",
        "references": [
            "https://tools.ietf.org/html/rfc3261",
            "https://www.sans.org/white-papers/32954/"
        ],
        "tags": ["VoIP", "SIP", "Hijacking"]
    },
    {
        "slug": "snmp-community-brute-force",
        "title": "SNMPv1/v2c Community String Brute Force",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["SNMP", "Brute Force", "Default Credentials"],
        "description": "Legacy SNMP versions (v1 and v2c) use 'Community Strings' as the only form of authentication. These strings are sent in clear text over the network. A common vulnerability is the use of default (e.g., 'public', 'private', 'admin') or weak community strings. An attacker can use high-speed brute-force tools to guess these strings. Once a valid 'Read-Write' community string is found, the attacker can use SNMP to completely reconfigure the device, download its configuration, or even reboot it.",
        "impact": "The technical impact is unauthorized management access to network infrastructure. This allows for data exfiltration (via config download) and total network disruption. Business impact is high, as it can lead to long-term outages and the compromise of all traffic passing through the affected devices.",
        "mitigations": [
            "Disable SNMPv1 and v2c and migrate entirely to SNMPv3 with USM.",
            "If legacy SNMP must be used, choose exceptionally long and complex community strings.",
            "Restrict SNMP access to authorized management stations using ACLs.",
            "Change the default SNMP port (UDP 161) to a non-standard port.",
            "Monitor for an unusual number of SNMP authentication failures in the device logs."
        ],
        "cwe_ids": ["CWE-521", "CWE-1392"],
        "owasp_refs": [],
        "cve_ids": ["CVE-1999-0517"],
        "scenario": "An attacker scans a company's network and finds an old printer with SNMPv2c enabled. They use a brute-force tool and find the community string is 'manager'. Using this, they query the printer's 'history' OID and capture the last 100 printed documents, including sensitive payroll info.",
        "references": [
            "https://www.cisco.com/c/en/us/support/docs/ip/simple-network-management-protocol-snmp/13506-snmp-traps.html",
            "https://owasp.org/www-project-top-ten/2017/A2_2017-Broken_Authentication"
        ],
        "tags": ["SNMP", "Brute Force", "Default Credentials"]
    },
    {
        "slug": "firewall-fragment-overlap-evasion",
        "title": "Firewall Fragment Overlap Evasion (Teardown)",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Firewall Bypass", "IP Fragmentation", "Evasion"],
        "description": "Firewalls use reassembly to inspect fragmented packets. A vulnerability occurs when an attacker sends overlapping fragments that are 'Reassembled' differently by the firewall and the target end-system (like a Windows or Linux server). For example, the attacker can send two fragments for the same offset: one containing 'benign' data that the firewall sees, and another containing 'malicious' data that the end-system chooses when it reassembles. This allows the attacker to sneak malicious payloads (like an exploit string) past a Deep Packet Inspection (DPI) firewall.",
        "impact": "The technical impact is an evasion of the firewall's security inspections. This allows an attacker to launch attacks (e.g., SQLi, RCE) against internal servers that the firewall is supposed to be protecting. Business impact includes the failure of the primary security perimeter and an increased risk of successful data breaches.",
        "mitigations": [
            "Configure the firewall to use 'Virtual Reassembly' (also known as 'Packet Normalization'), which reassembles packets and sends the result to the end-system, ensuring both see the same data.",
            "Drop any IPv4 or IPv6 packets with overlapping fragments at the network edge.",
            "Ensure the firewall's reassembly timeout is shorter than the end-system's timeout.",
            "Implement IPS rules that specifically look for and block fragment-overlap evasion patterns.",
            "Use host-based security (HIPS/EDR) to provide a second layer of defense against evasive traffic."
        ],
        "cwe_ids": ["CWE-290", "CWE-693"],
        "owasp_refs": [],
        "cve_ids": ["CVE-1999-0015"],
        "scenario": "An attacker wants to send a known exploit string to an internal web server. The firewall blocks the string. The attacker sends the string in two overlapping fragments. The firewall reassembles them and sees a benign string, while the web server reassembles them and sees the exploit, allowing the attack to succeed.",
        "references": [
            "https://tools.ietf.org/html/rfc1858",
            "https://insecure.org/stf/stealth_fragmentation.html"
        ],
        "tags": ["Firewall Bypass", "Fragmentation", "Evasion"]
    },
    {
        "slug": "zigbee-key-exchange-sniffing",
        "title": "Zigbee Key Exchange Sniffing during Join",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "High",
        "platform_tags": ["Zigbee", "IoT", "Cryptography"],
        "description": "Zigbee is a low-power wireless mesh protocol used in smart homes and industrial sensors. While it supports encryption, the initial 'Key Exchange' often happens insecurely. When a new device joins the network, the 'Trust Center' (usually the gateway) sends the 'Network Key' to the device. In many 'Standard Security' implementations, this key is encrypted using a globally known 'Link Key' (often 'ZigBeeAlliance09'). An attacker with a Zigbee sniffer (like an Atmel RZUSBstick) can capture this key exchange and decrypt all future traffic on that Zigbee network.",
        "impact": "The technical impact is the total compromise of the Zigbee network's encryption. This allows an attacker to monitor sensor data (e.g., motion sensors) and inject malicious commands (e.g., 'Unlock Door'). Business impact is significant for home security companies and smart-building providers, as it renders their 'secure' wireless network entirely transparent to attackers.",
        "mitigations": [
            "Use Zigbee 3.0 with 'Install Codes', which provides a unique, out-of-band link key for each device.",
            "Limit the 'Join Window' on the Zigbee coordinator to only be open when a new device is actively being added.",
            "Physically protect the pairing process (e.g., requiring a button press on both devices).",
            "Monitor the environment for unauthorized Zigbee coordinators or high-gain antennas.",
            "Implement application-layer encryption for highly sensitive data sent over Zigbee."
        ],
        "cwe_ids": ["CWE-326", "CWE-522"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker sits outside a smart-home enabled house with a Zigbee sniffer. They wait for the homeowner to add a new smart lightbulb. They capture the 'Network Key' exchange encrypted with the default link key and can now turn off the house's wireless alarm system and unlock the front door.",
        "references": [
            "https://zigbeealliance.org/developer_resources/zigbee-3-0/",
            "https://media.blackhat.com/bh-us-10/whitepapers/Zillner/BH_US_15_Zillner_ZigBee_Security_Whitepaper.pdf"
        ],
        "tags": ["IoT", "Zigbee", "Wireless Security"]
    },
    {
        "slug": "lorawan-otaa-join-replay",
        "title": "LoRaWAN OTAA Join Request Replay Attack",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Medium",
        "platform_tags": ["LoRaWAN", "IoT", "Replay Attack"],
        "description": "LoRaWAN devices use Over-the-Air Activation (OTAA) to join a network. The process involves a 'Join Request' from the device and a 'Join Accept' from the server. A vulnerability exists if the server does not strictly enforce the 'DevNonce' (a random number sent by the device). An attacker can capture a valid 'Join Request' and 'Replay' it later. If the server accepts the replayed request, it will regenerate the session keys, potentially causing the original device to lose its connection and allowing the attacker to 'hijack' the device's identity on the network.",
        "impact": "The technical impact is a Denial of Service for the legitimate LoRaWAN device and a potential session hijacking. This allows an attacker to disrupt the data collection from a large sensor network. Business impact includes the loss of critical environmental or industrial monitoring data and the cost of manually re-provisioning hijacked devices.",
        "mitigations": [
            "Strictly implement and enforce 'DevNonce' tracking and validation at the LoRaWAN Network Server (LNS).",
            "Use LoRaWAN version 1.1 or higher, which has improved Join-Nonce handling and replay protection.",
            "Monitor the LNS for multiple Join requests from the same 'DevEUI' within a short period.",
            "Implement application-layer nonces and integrity checks for the sensor data.",
            "Use unique 'AppKey' values for each device instead of a single shared key for the entire fleet."
        ],
        "cwe_ids": ["CWE-294", "CWE-923"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An attacker captures a 'Join Request' from a smart water meter. They replay it every 10 minutes. The Network Server keeps resetting the session, and the water meter is never able to successfully send its actual reading, leading to billing errors for the utility company.",
        "references": [
            "https://lora-alliance.org/resource_hub/lorawan-specification-v1-1/",
            "https://dl.acm.org/doi/10.1145/3307334.3326101"
        ],
        "tags": ["IoT", "LoRaWAN", "Replay Attack"]
    },
    {
        "slug": "cisco-smart-install-config-theft",
        "title": "Cisco Smart Install Unauthenticated Config Download",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["Cisco", "Information Disclosure", "Default Configuration"],
        "description": "Cisco Smart Install (SMI) is a legacy feature designed for zero-touch deployment of switches. It listens on TCP port 4786. A critical vulnerability exists where SMI does not require any authentication. An attacker can send a specific 'Smart Install' packet to the switch and request it to upload its current configuration file to an attacker-controlled TFTP server. This configuration file contains all the device's settings, including hashed passwords, SNMP community strings, and VLAN configurations.",
        "impact": "The technical impact is a massive information disclosure. It allows an attacker to obtain the 'blueprint' of the network and the credentials needed for further exploitation. Business impact is catastrophic, as it often leads to a full network compromise and the theft of sensitive management data.",
        "mitigations": [
            "Disable Cisco Smart Install immediately ('no vstack').",
            "If Smart Install cannot be disabled, use ACLs to block all external traffic to TCP port 4786.",
            "Monitor network traffic for any outbound TFTP transfers from core switches.",
            "Change all passwords and community strings if a config leak is suspected.",
            "Regularly scan the network using 'nmap' to identify any devices with port 4786 open."
        ],
        "cwe_ids": ["CWE-287", "CWE-306"],
        "owasp_refs": [],
        "cve_ids": ["CVE-2018-0171"],
        "scenario": "An attacker scans a corporate network and finds a core switch with Cisco Smart Install enabled. They send a single 100-byte packet and the switch immediately uploads its entire 'running-config' to the attacker's server. The attacker then uses the cracked 'enable' password to log into every other switch in the company.",
        "references": [
            "https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180328-smi2",
            "https://blog.talosintelligence.com/critical-vulnerability-cisco-smart-install/"
        ],
        "tags": ["Cisco", "Information Disclosure", "RCE"]
    },
    {
        "slug": "bgp-route-leak-hijack",
        "title": "BGP Route Leak via Prefix Hijacking",
        "category_slug": "network",
        "parent_slug": None,
        "severity": "Critical",
        "platform_tags": ["BGP", "Routing", "Service Provider"],
        "description": "Border Gateway Protocol (BGP) is the protocol that routes traffic between different organizations (Autonomous Systems). A 'Route Leak' occurs when an AS accidentally or maliciously announces a BGP prefix that it should not have (e.g., claiming to have the best path to Google's IP range). If other ASes accept this 'shorter' path, traffic intended for the legitimate destination will be redirected through the attacker's network. This can be used for large-scale traffic interception, DDoS, or even to perform a 'Black Hole' attack where the traffic is simply dropped.",
        "impact": "The technical impact is a global or regional traffic redirection. This allows an attacker to perform Man-in-the-Middle attacks on an ISP scale. Business impact is massive, including widespread internet outages, the theft of sensitive traffic (like unencrypted DNS or SMTP), and severe financial loss for affected businesses and their customers.",
        "mitigations": [
            "Implement 'RPKI' (Resource Public Key Infrastructure) to cryptographically sign and verify BGP prefix ownership.",
            "Use 'BGP Prefix Filtering' to only accept authorized prefixes from peers and customers.",
            "Enable 'BGP Max-Prefix' limits to prevent a single peer from flooding the routing table.",
            "Implement 'BGPsec' to provide path validation and prevent route manipulation.",
            "Use network monitoring services (like BGPStream) to detect and alert on any anomalous route announcements for your prefixes."
        ],
        "cwe_ids": ["CWE-290", "CWE-923"],
        "owasp_refs": [],
        "cve_ids": [],
        "scenario": "An ISP in a small country 'accidentally' announces a more specific BGP prefix for a major US bank. For two hours, 30% of the bank's global web traffic is routed through the ISP's network, where an attacker captures thousands of customer login sessions.",
        "references": [
            "https://tools.ietf.org/html/rfc7908",
            "https://www.manrs.org/isps/guide/anti-leak/"
        ],
        "tags": ["BGP", "Routing Hijack", "Service Provider"]
    }
]
