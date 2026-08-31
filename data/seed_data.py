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
        "id": "CWE-125",
        "name": "Out-of-bounds Read",
        "description": "The software reads data past the end, or before the beginning, of the intended buffer.",
        "educational_notes": "An out-of-bounds read can allow an attacker to read sensitive memory segments, bypass ASLR, or extract encryption keys."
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
    },
    {
        "id": "CWE-22",
        "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        "description": "The software uses external input to construct a pathname that is intended to identify a file or directory that is located underneath a restricted parent directory, but the software does not properly neutralize special elements.",
        "educational_notes": "Path traversal allows attackers to overwrite critical system binaries or read configuration files containing passwords (e.g. via ../ patterns)."
    }
]

CVES = [
    # Operating System & Windows Components
    {
        "id": "CVE-2017-0144",
        "description": "The SMBv1 server in Microsoft Windows allows remote attackers to execute arbitrary code via crafted packets, aka 'Windows SMB Remote Code Execution Vulnerability' (EternalBlue/WannaCry).",
        "cvss_score": 9.8,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-119",
        "affected_product": "windows_os",
        "affected_version": "<=10.0.14393"
    },
    {
        "id": "CVE-2024-38063",
        "description": "Windows TCP/IP Remote Code Execution Vulnerability. An unauthenticated attacker could trigger this vulnerability by sending specially crafted IPv6 packets to a target Windows machine.",
        "cvss_score": 9.8,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-787",
        "affected_product": "windows_os",
        "affected_version": ">=10.0.22000,<=10.0.22631.3880"
    },
    {
        "id": "CVE-2024-30051",
        "description": "Windows Desktop Window Manager (DWM) Core Library Elevation of Privilege Vulnerability. Exploitation grants SYSTEM privileges.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-269",
        "affected_product": "windows_os",
        "affected_version": ">=10.0.22000,<=10.0.22631.3527"
    },
    {
        "id": "CVE-2024-21338",
        "description": "Windows Kernel Elevation of Privilege Vulnerability in the AppLocker driver. An attacker can exploit this to bypass kernel security mitigations.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-269",
        "affected_product": "windows_os",
        "affected_version": "<=10.0.22631.3000"
    },
    {
        "id": "CVE-2021-34527",
        "description": "Microsoft Windows Print Spooler service remote code execution vulnerability (PrintNightmare). Improper privilege validation allows arbitrary DLL loading.",
        "cvss_score": 8.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-269",
        "affected_product": "windows_spooler_service",
        "affected_version": "any"
    },
    {
        "id": "CVE-2023-21554",
        "description": "Microsoft Message Queuing (MSMQ) Remote Code Execution Vulnerability (QueueJumper). Unauthenticated attacker can execute remote shellcode on port 1801.",
        "cvss_score": 9.8,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-119",
        "affected_product": "msmq_service",
        "affected_version": "any"
    },

    # Web Browsers & Utilities
    {
        "id": "CVE-2023-4863",
        "description": "Heap buffer overflow in libwebp in Google Chrome before 116.0.5845.187 allows remote code execution via crafted WebP images.",
        "cvss_score": 8.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-787",
        "affected_product": "google_chrome",
        "affected_version": "<116.0.5845.187"
    },
    {
        "id": "CVE-2024-4671",
        "description": "Use-after-free in Visuals in Google Chrome prior to 124.0.6367.201 allows a remote attacker to potentially exploit heap corruption via a crafted HTML page.",
        "cvss_score": 8.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-416",
        "affected_product": "google_chrome",
        "affected_version": "<124.0.6367.201"
    },
    {
        "id": "CVE-2023-38831",
        "description": "RARLAB WinRAR before 6.23 allows remote code execution because a device file can be processed when opening crafted ZIP/RAR archives.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-20",
        "affected_product": "winrar",
        "affected_version": "<6.23"
    },
    {
        "id": "CVE-2022-29072",
        "description": "7-Zip through 21.07 allows privilege escalation and command execution through the 7-Zip Help window and Windows HTML Help file processing.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-269",
        "affected_product": "7zip",
        "affected_version": "<22.00"
    },
    {
        "id": "CVE-2023-28252",
        "description": "Windows Common Log File System (CLFS) Driver Elevation of Privilege Vulnerability used in ransomware campaigns to gain SYSTEM rights.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-787",
        "affected_product": "windows_os",
        "affected_version": "<=10.0.22621.1413"
    },

    # Developer & Enterprise Runtimes
    {
        "id": "CVE-2021-44228",
        "description": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI LDAP lookup vulnerability allowing unauthenticated remote code execution (Log4Shell).",
        "cvss_score": 10.0,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-502",
        "affected_product": "apache_log4j",
        "affected_version": ">=2.0-beta9,<=2.15.0"
    },
    {
        "id": "CVE-2023-36036",
        "description": "Microsoft Windows Cloud Files Mini Filter Driver Elevation of Privilege Vulnerability.",
        "cvss_score": 7.8,
        "cvss_severity": "High",
        "cwe_id": "CWE-269",
        "affected_product": "microsoft_onedrive",
        "affected_version": "<23.200.0"
    },
    {
        "id": "CVE-2024-38112",
        "description": "Windows MSHTML Platform Spoofing Vulnerability. Attackers can use shortcut files (.url) to invoke Internet Explorer engine bypasses.",
        "cvss_score": 7.5,
        "cvss_severity": "High",
        "cwe_id": "CWE-20",
        "affected_product": "windows_os",
        "affected_version": ">=10.0.22000,<=10.0.22631.3810"
    },
    {
        "id": "CVE-2023-21716",
        "description": "Microsoft Word / Office RTF Remote Code Execution Vulnerability. Opening a malformed RTF payload triggers heap corruption.",
        "cvss_score": 9.8,
        "cvss_severity": "Critical",
        "cwe_id": "CWE-119",
        "affected_product": "microsoft_365",
        "affected_version": "<16.0.16130.20306"
    }
]

MITIGATIONS = [
    {
        "cve_id": "CVE-2017-0144",
        "cwe_id": "CWE-119",
        "source": "Microsoft Security Advisory / CIS Windows Benchmark",
        "guidance": "Disable legacy SMBv1 protocol: 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart'. Apply security update KB4012598 and block port 445 at the perimeter.",
        "reference_url": "https://docs.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010"
    },
    {
        "cve_id": "CVE-2024-38063",
        "cwe_id": "CWE-787",
        "source": "Microsoft Security Update / CIS Hardening Guide",
        "guidance": "Install cumulative security update KB5041585 (August 2024 Patch Tuesday or later). If unpatched, disable IPv6 on external network adapters.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38063"
    },
    {
        "cve_id": "CVE-2024-30051",
        "cwe_id": "CWE-269",
        "source": "Microsoft Security Update",
        "guidance": "Apply cumulative Windows Security Update KB5037771 (May 2024) or later to patch the Desktop Window Manager.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-30051"
    },
    {
        "cve_id": "CVE-2024-21338",
        "cwe_id": "CWE-269",
        "source": "Microsoft Security Update / NIST SP 800-53",
        "guidance": "Apply cumulative update KB5034765 (February 2024). Enable Memory Integrity (HVCI) and Virtualization-Based Security (VBS).",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21338"
    },
    {
        "cve_id": "CVE-2021-34527",
        "cwe_id": "CWE-269",
        "source": "NIST SP 800-53 / Microsoft Advisory",
        "guidance": "Stop and disable the Print Spooler service if printing is not needed: 'Stop-Service -Name Spooler -Force; Set-Service -Name Spooler -StartupType Disabled'. Install cumulative update KB5004945.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527"
    },
    {
        "cve_id": "CVE-2023-21554",
        "cwe_id": "CWE-119",
        "source": "Microsoft Advisory / CIS Benchmark",
        "guidance": "Disable MSMQ service if unused: 'Disable-WindowsOptionalFeature -Online -FeatureName MSMQ-Container'. Apply update KB5025239.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21554"
    },
    {
        "cve_id": "CVE-2023-4863",
        "cwe_id": "CWE-787",
        "source": "Google Chrome Security Team / CIS Benchmarks",
        "guidance": "Update Google Chrome to version 116.0.5845.187 or higher via 'Help > About Google Chrome'.",
        "reference_url": "https://chromereleases.googleblog.com/2023/09/stable-channel-update-for-desktop_11.html"
    },
    {
        "cve_id": "CVE-2024-4671",
        "cwe_id": "CWE-416",
        "source": "Google Chrome Security Advisory",
        "guidance": "Update Chrome to version 124.0.6367.201 or later. Restart browser sessions to unload outdated dynamic libraries.",
        "reference_url": "https://chromereleases.googleblog.com/2024/05/stable-channel-update-for-desktop_9.html"
    },
    {
        "cve_id": "CVE-2023-38831",
        "cwe_id": "CWE-20",
        "source": "RARLAB Security Release",
        "guidance": "Upgrade WinRAR to version 6.23 or higher from official vendor rarlab.com.",
        "reference_url": "https://www.rarlab.com/rarnew.htm"
    },
    {
        "cve_id": "CVE-2022-29072",
        "cwe_id": "CWE-269",
        "source": "7-Zip Security Release",
        "guidance": "Upgrade 7-Zip to version 22.00 or higher from 7-zip.org. Delete the 7-zip.chm file if running older versions.",
        "reference_url": "https://sourceforge.net/p/sevenzip/discussion/45797/thread/abb640ef77/"
    },
    {
        "cve_id": "CVE-2023-28252",
        "cwe_id": "CWE-787",
        "source": "Microsoft Security Update",
        "guidance": "Apply cumulative update KB5025221 (April 2023).",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-28252"
    },
    {
        "cve_id": "CVE-2021-44228",
        "cwe_id": "CWE-502",
        "source": "NIST SP 800-53 / Apache Security Advisory",
        "guidance": "Upgrade Log4j to 2.17.1+. Set JVM property -Dlog4j2.formatMsgNoLookups=true as temporary mitigation.",
        "reference_url": "https://logging.apache.org/log4j/2.x/security.html"
    },
    {
        "cve_id": "CVE-2023-36036",
        "cwe_id": "CWE-269",
        "source": "Microsoft Security Update",
        "guidance": "Update Microsoft OneDrive to version 23.200.0 or later and apply cumulative update KB5032190.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36036"
    },
    {
        "cve_id": "CVE-2024-38112",
        "cwe_id": "CWE-20",
        "source": "Microsoft Security Update",
        "guidance": "Apply cumulative Windows Security Update KB5040442 (July 2024).",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38112"
    },
    {
        "cve_id": "CVE-2023-21716",
        "cwe_id": "CWE-119",
        "source": "Microsoft Office Security Advisory",
        "guidance": "Update Microsoft Office 365 / Word to Current Channel build 16.0.16130.20306 or later.",
        "reference_url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21716"
    }
]
