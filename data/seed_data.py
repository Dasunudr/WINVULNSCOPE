# data/seed_data.py

CWES = [
    {
        "id": "CWE-119",
        "name": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
        "description": "The software performs operations on a memory buffer, but it can write to or read from a memory location that is outside of the intended boundary of the buffer.",
        "educational_notes": "This weakness usually leads to buffer overflows, heap corruption, or memory leaks, allowing attackers to execute arbitrary code or cause service crashes. It is commonly found in low-level languages like C/C++."
    },
    {
        "id": "CWE-787",
        "name": "Out-of-bounds Write",
        "description": "The software writes data past the end, or before the beginning, of the intended buffer.",
        "educational_notes": "Out-of-bounds writes typically result in corruption of data, program crashes, or execution of arbitrary code. Secure coding practices require strict boundary checks and safe string/buffer functions."
    },
    {
        "id": "CWE-20",
        "name": "Improper Input Validation",
        "description": "The product receives input that it does not validate or incorrectly validates, which may affect the control flow or data flow of the program.",
        "educational_notes": "Without proper validation, an attacker can craft malicious inputs to bypass authorization checks, execute commands (injection), or trigger unexpected application behaviors. Always validate input against a strict allowlist."
    },
    {
        "id": "CWE-200",
        "name": "Exposure of Sensitive Information to an Unauthorized Actor",
        "description": "The product exposes sensitive information to an actor that is not authorized to have access to that information.",
        "educational_notes": "Information exposure can range from leaking detailed stack traces, internal paths, system configurations, to user credentials. Minimize diagnostics in production and enforce strict access controls."
    },
    {
        "id": "CWE-269",
        "name": "Improper Privilege Management",
        "description": "The software does not properly assign, modify, track, or restrict privileges for an actor, leading to unintended escalation.",
        "educational_notes": "Privilege escalation allows local or remote users to acquire administrative rights they shouldn't have. Ensure compliance with the Principle of Least Privilege (PoLP) and perform regular security checks on permission states."
    },
    {
        "id": "CWE-287",
        "name": "Improper Authentication",
        "description": "The software does not prove, or insufficiently proves, that a claim of identity is correct.",
        "educational_notes": "Authentication flaws let attackers impersonate legitimate users, access administrative sections, or perform unauthorized actions. Implement multi-factor authentication (MFA) and cryptographically secure session tokens."
    },
    {
        "id": "CWE-502",
        "name": "Deserialization of Untrusted Data",
        "description": "The application deserializes untrusted data without sufficiently verifying that the resulting data will be valid.",
        "educational_notes": "Deserializing input from untrusted sources can lead to remote code execution (RCE), replay attacks, or denial of service (DoS). Avoid deserializing untrusted streams or use safe serialization libraries."
    },
    {
        "id": "CWE-416",
        "name": "Use After Free",
        "description": "Referencing memory after it has been freed can cause a program to crash, use unexpected values, or execute arbitrary code.",
        "educational_notes": "Use-after-free conditions occur when a pointer is not set to null after memory is deallocated. An attacker can write to the deallocated memory block and force the program to run malicious instructions."
    }
]

CVES = [
    {
        "id": "CVE-2017-0144",
        "description": "The SMBv1 server in Microsoft Windows Vista SP2, Windows 7 SP1, Windows 8.1, Windows RT 8.1, Windows Server 2008 SP2 and R2 SP1, Windows Server 2012 and R2, and Windows 10 Gold, 1511, and 1607 allows remote attackers to execute arbitrary code via crafted packets, aka 'Windows SMB Remote Code Execution Vulnerability' or EternalBlue/WannaCry.",
        "cvss_score": 9.8,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-119",
        "affected_product": "windows_os",
        "affected_version": "<=10.0.14393"
    },
    {
        "id": "CVE-2021-34527",
        "description": "Microsoft Windows Print Spooler service fails to restrict access to functionality that allows users to add printers and related drivers, leading to remote code execution. Commonly known as PrintNightmare.",
        "cvss_score": 8.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-269",
        "affected_product": "windows_spooler_service",
        "affected_version": "any"
    },
    {
        "id": "CVE-2021-44228",
        "description": "Apache Log4j2 2.0-beta9 through 2.15.0 exclusion of security manager allows remote code execution when handling log messages via JNDI lookups. Commonly known as Log4Shell.",
        "cvss_score": 10.0,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-502",
        "affected_product": "apache_log4j",
        "affected_version": ">=2.0-beta9,<=2.15.0"
    },
    {
        "id": "CVE-2023-38831",
        "description": "RARLAB WinRAR before 6.23 allows remote attackers to execute arbitrary code because a device file can be processed in a ZIP archive. Attackers can bundle malicious scripts masquerading as standard documents.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-20",
        "affected_product": "winrar",
        "affected_version": "<6.23"
    },
    {
        "id": "CVE-2023-4863",
        "description": "Heap buffer overflow in libwebp in Google Chrome before 116.0.5845.187 and other products allows a remote attacker to perform an out-of-bounds write via a crafted WebP image.",
        "cvss_score": 8.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-787",
        "affected_product": "google_chrome",
        "affected_version": "<116.0.5845.187"
    },
    {
        "id": "CVE-2024-30051",
        "description": "Windows Desktop Window Manager (DWM) Core Library Elevation of Privilege Vulnerability. An attacker who successfully exploits this vulnerability could gain SYSTEM privileges.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-269",
        "affected_product": "windows_os",
        "affected_version": ">=10.0.22000,<=10.0.22631.3527"
    },
    {
        "id": "CVE-2024-21338",
        "description": "Windows Kernel Elevation of Privilege Vulnerability. A local attacker can exploit this vulnerability to gain SYSTEM privileges by executing code that bypasses security checks.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-269",
        "affected_product": "windows_os",
        "affected_version": "<=10.0.22631.3000"
    },
    {
        "id": "CVE-2023-21554",
        "description": "Microsoft Message Queuing (MSMQ) Remote Code Execution Vulnerability (QueueJumper). Allows an unauthenticated attacker to execute code on the server side.",
        "cvss_score": 9.8,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-119",
        "affected_product": "msmq_service",
        "affected_version": "any"
    },
    {
        "id": "CVE-2024-38063",
        "description": "Windows TCP/IP Remote Code Execution Vulnerability. A remote, unauthenticated attacker could trigger this vulnerability by sending specially crafted IPv6 packets to a Windows machine.",
        "cvss_score": 9.8,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-787",
        "affected_product": "windows_os",
        "affected_version": ">=10.0.22000,<=10.0.22631.3880"
    }
]

MITIGATIONS = [
    {
        "cve_id": "CVE-2017-0144",
        "cwe_id": "CWE-119",
        "source": "Microsoft Security Advisory / CIS Windows Hardening",
        "guidance": "Disable SMBv1 protocol. Run PowerShell command: 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'. Apply security update KB4012598. Restrict incoming TCP port 445.",
        "reference_url": "https://docs.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010"
    },
    {
        "cve_id": "CVE-2021-34527",
        "cwe_id": "CWE-269",
        "source": "NIST SP 800-53 / Microsoft Advisory",
        "guidance": "Stop and disable the Print Spooler service if printing is not required. Run PowerShell: 'Stop-Service -Name Spooler -Force; Set-Service -Name Spooler -StartupType Disabled'. Alternatively, restrict driver installation permissions via Group Policy (GPO) to Administrators.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527"
    },
    {
        "cve_id": "CVE-2021-44228",
        "cwe_id": "CWE-502",
        "source": "NIST SP 800-53 / Apache Security Advisory",
        "guidance": "Upgrade Apache Log4j dependencies to version 2.17.1 or higher. If upgrading is not immediately possible, remove the JndiLookup class from the classpath: 'zip -q -d log4j-core-*.jar org/apache/logging/log4j/core/lookup/JndiLookup.class' or set the JVM system property 'log4j2.formatMsgNoLookups=true'.",
        "reference_url": "https://logging.apache.org/log4j/2.x/security.html"
    },
    {
        "cve_id": "CVE-2023-38831",
        "cwe_id": "CWE-20",
        "source": "RARLAB Security Release",
        "guidance": "Upgrade WinRAR to version 6.23 or higher. Avoid opening archives from untrusted email attachments or suspicious websites.",
        "reference_url": "https://www.rarlab.com/rarnew.htm"
    },
    {
        "cve_id": "CVE-2023-4863",
        "cwe_id": "CWE-787",
        "source": "Google Chrome Security Team / CIS Benchmarks",
        "guidance": "Upgrade Google Chrome to version 116.0.5845.187/188 or higher. Update other Chromium-based browsers (Edge, Opera, Brave) and application frameworks (Electron) that link against libwebp.",
        "reference_url": "https://chromereleases.googleblog.com/2023/09/stable-channel-update-for-desktop_11.html"
    },
    {
        "cve_id": "CVE-2024-30051",
        "cwe_id": "CWE-269",
        "source": "Microsoft Security Update",
        "guidance": "Apply the May 2024 cumulative Windows Security Update (KB5037771 or higher). Monitor DWM process creation anomalies using EDR or Event Logs.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-30051"
    },
    {
        "cve_id": "CVE-2024-21338",
        "cwe_id": "CWE-269",
        "source": "Microsoft Security Update",
        "guidance": "Apply the February 2024 cumulative Windows Security Update (KB5034765 or higher). Enable Virtualization-Based Security (VBS) and Hypervisor-Protected Code Integrity (HVCI) to harden the kernel.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21338"
    },
    {
        "cve_id": "CVE-2023-21554",
        "cwe_id": "CWE-119",
        "source": "Microsoft Advisory / CIS Benchmarks",
        "guidance": "Disable the Message Queuing (MSMQ) service if it is not in use: 'Disable-WindowsOptionalFeature -Online -FeatureName MSMQ-Container'. If required, block port 1801 at the firewall.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21554"
    },
    {
        "cve_id": "CVE-2024-38063",
        "cwe_id": "CWE-787",
        "source": "Microsoft Security Update / CIS Hardening",
        "guidance": "Apply the August 2024 cumulative Windows Security Update (KB5041585 or higher). As an immediate mitigation, disable IPv6 on the active network interface if it is not required, or block incoming IPv6 traffic at the perimeter firewall.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38063"
    }
]
