"""
Educational awareness content, security recommendations, incident response guidelines, checklist data, and quiz bank.
"""

from __future__ import annotations

from typing import Any, Dict, List

SAFETY_TIPS: Dict[str, Dict[str, Any]] = {
    "ransomware_overview": {
        "title": "Understanding Ransomware Threats",
        "content": (
            "Ransomware is malicious software that encrypts your files or locks your system, demanding a ransom payment for decryption.\n\n"
            "• How it Spreads: Phishing emails, malicious attachments, exploited vulnerabilities (RDP/unpatched OS), drive-by web downloads, and compromised USB drives.\n"
            "• Why NOT to Pay: Paying does NOT guarantee file recovery, signals you as a paying target for future attacks, and directly finances cybercrime organizations.\n"
            "• Free Decryptors: Before taking drastic measures, check NoMoreRansom (https://www.nomoreransom.org), a joint initiative by Europol, Dutch Police, and cybersecurity partners providing free decryption tools for known ransomware strains."
        ),
    },
    "phishing_awareness": {
        "title": "Phishing & Email Security",
        "content": (
            "Phishing remains the #1 initial vector for ransomware deployment.\n\n"
            "• Red Flags: Artificial urgency ('Account suspended in 1 hour'), mismatched sender domains (e.g. support@paypa1-security.com), generic greetings, and unverified QR codes (Quishing).\n"
            "• Dangerous Links: Hover over URLs before clicking to inspect destination hostnames.\n"
            "• Macro Prompts: Office documents requesting you to 'Enable Editing' or 'Enable Content' are frequently payload droppers.\n"
            "• When Unsure: Never click links or open attachments. Verify out-of-band via phone or official internal portals."
        ),
    },
    "malicious_files": {
        "title": "Identifying Malicious Files & Extensions",
        "content": (
            "Attacker stealth relies on disguising executable payloads as harmless documents.\n\n"
            "• Double Extensions: Files like 'invoice.pdf.exe' or 'photo.jpg.scr' hide their true extension on Windows default settings.\n"
            "• High-Risk Extensions: .exe, .scr, .bat, .vbs, .js, .ps1, .lnk, .iso, .img, .cab, .jar, .docm, .xlsm.\n"
            "• ISO / IMG Archives: Modern ransomware uses container files (.iso/.img) to bypass Windows Web-Mark-of-the-Web (MOTW) security checks.\n"
            "• Software Piracy: Cracked games, keygens, and torrented software are prime distributors of info-stealers and ransomware droppers."
        ),
    },
    "backup_strategy": {
        "title": "Resilient Backup & Endpoint Defense",
        "content": (
            "Robust backup architecture is the only 100% reliable defense against ransomware data loss.\n\n"
            "• The 3-2-1 Rule: Maintain 3 total copies of data, across 2 different storage media, with 1 copy stored offline or immutable.\n"
            "• Immutable & Air-Gapped Backups: Ensure ransomware cannot reach or encrypt your backup target (e.g. disconnected external drive or WORM cloud storage).\n"
            "• Test Restores: Routinely test backup restoration procedures. Untested backups are not backups.\n"
            "• Endpoint Hygiene: Enable Multi-Factor Authentication (MFA), practice Least Privilege access control, keep OS/applications patched, and maintain active EDR/AV tools."
        ),
    },
}

INCIDENT_STEPS: List[Dict[str, str]] = [
    {
        "phase": "1. Containment",
        "action": "Immediately disconnect affected machine from local network (unplug Ethernet / disable Wi-Fi). Do NOT turn off power if memory acquisition is needed, but isolate instantly.",
    },
    {
        "phase": "2. Evidence Preservation",
        "action": "Preserve system state, memory, system logs, and encrypted files. Do not wipe or reboot without taking a forensic memory dump if instructed by IR team.",
    },
    {
        "phase": "3. Eradication",
        "action": "Identify patient zero, terminate malicious processes, revoke compromised credentials, and remove rootkits or persistent registry keys.",
    },
    {
        "phase": "4. Recovery",
        "action": "Clean rebuild systems from trusted media, apply missing patches, change all administrative passwords, and restore data from verified clean offline backups.",
    },
    {
        "phase": "5. Learning & Reporting",
        "action": "Conduct post-incident root cause analysis. Report the incident to your organization's security team and your national CERT (e.g. CERT-In in India, CISA in the US).",
    },
]

CHECKLIST_ITEMS: List[Dict[str, str]] = [
    # Category: Backups
    {"id": "bk_1", "category": "Backups", "title": "3-2-1 Backup Plan", "desc": "Maintain 3 copies of data on 2 media types with 1 offline copy."},
    {"id": "bk_2", "category": "Backups", "title": "Offline Air-Gap", "desc": "Ensure at least one backup location is disconnected from the network."},
    {"id": "bk_3", "category": "Backups", "title": "Regular Restore Test", "desc": "Test restoring files from backup at least once every quarter."},
    # Category: Accounts & Access
    {"id": "ac_1", "category": "Accounts", "title": "MFA Enabled", "desc": "Multi-Factor Authentication enabled on all email, VPN, and cloud accounts."},
    {"id": "ac_2", "category": "Accounts", "title": "Least Privilege", "desc": "Daily user account runs without local administrator privileges."},
    {"id": "ac_3", "category": "Accounts", "title": "Strong Password Policy", "desc": "Unique, complex passwords or passphrases managed via a password manager."},
    # Category: System Updates & Patching
    {"id": "up_1", "category": "Updates", "title": "Automatic OS Updates", "desc": "Windows Update configured to apply critical security patches promptly."},
    {"id": "up_2", "category": "Updates", "title": "Third-Party App Patching", "desc": "Browsers, PDF readers, and runtime libraries updated automatically."},
    {"id": "up_3", "category": "Updates", "title": "Disable Unused Services", "desc": "RDP, SMBv1, and PowerShell v2 disabled if not strictly required."},
    # Category: Email & Web Security
    {"id": "em_1", "category": "Email/Web", "title": "File Extension Visibility", "desc": "Windows Explorer set to 'Show file name extensions' by default."},
    {"id": "em_2", "category": "Email/Web", "title": "Office Macro Block", "desc": "VBA Macros disabled or restricted to trusted locations in Microsoft Office."},
    {"id": "em_3", "category": "Email/Web", "title": "Phishing Verification Habit", "desc": "Always verify unexpected links or attachments out-of-band."},
    # Category: Endpoint Protection
    {"id": "ep_1", "category": "Endpoint", "title": "Active Antivirus / EDR", "desc": "Windows Defender or EDR software enabled with real-time scanning active."},
    {"id": "ep_2", "category": "Endpoint", "title": "Firewall Enabled", "desc": "Host firewall turned on for Domain, Private, and Public profiles."},
    {"id": "ep_3", "category": "Endpoint", "title": "External Media Control", "desc": "AutoRun disabled for USB drives and external storage media."},
    # Category: Response Readiness
    {"id": "rr_1", "category": "Response", "title": "IR Contact List Ready", "desc": "Security team, IT Helpdesk, and CERT emergency contact details saved offline."},
    {"id": "rr_2", "category": "Response", "title": "Decoy / Honeypot Audit", "desc": "Monitored honey-token files deployed in sensitive directory structures."},
]

QUIZ_BANK: List[Dict[str, Any]] = [
    {
        "id": "q1",
        "question": "What is the primary recommendation regarding paying a ransomware demand?",
        "options": [
            "Always pay immediately to get files decrypted quickly",
            "Negotiate for a 50% discount before paying",
            "Never pay the ransom as it offers no guarantee and funds cybercrime",
            "Pay only if the ransom is under $500"
        ],
        "answer": 2,
        "explanation": "Paying ransoms funds criminal enterprises and never guarantees you will receive a functional decryptor."
    },
    {
        "id": "q2",
        "question": "What does the '1' represent in the 3-2-1 backup rule?",
        "options": [
            "1 backup per month",
            "1 copy kept offline or air-gapped",
            "1 password per backup archive",
            "1 primary admin user"
        ],
        "answer": 1,
        "explanation": "The 3-2-1 rule dictates 3 copies of data, 2 different media types, and at least 1 copy kept offline/immutable."
    },
    {
        "id": "q3",
        "question": "Which file extension pattern is a classic double-extension trick used to hide executables?",
        "options": [
            "document.pdf.txt",
            "invoice.pdf.exe",
            "report.docx",
            "archive.tar.gz"
        ],
        "answer": 1,
        "explanation": "'invoice.pdf.exe' hides the '.exe' extension when Windows hides known extensions, appearing as 'invoice.pdf'."
    },
    {
        "id": "q4",
        "question": "What is the FIRST action you should take upon discovering a ransomware attack on your PC?",
        "options": [
            "Run a disk defragmentation",
            "Disconnect the system from network (Ethernet / Wi-Fi)",
            "Email all your colleagues to inform them",
            "Delete all encrypted files"
        ],
        "answer": 1,
        "explanation": "Immediate network containment prevents ransomware from spreading laterally across local network shares."
    },
    {
        "id": "q5",
        "question": "Which public website provides free decryption tools for victims of known ransomware strains?",
        "options": [
            "ransomware-pay.com",
            "nomoreransom.org",
            "decrypt-my-files.net",
            "darkweb-recovery.org"
        ],
        "answer": 1,
        "explanation": "NoMoreRansom.org is a legitimate, free initiative by Europol, law enforcement, and security vendors."
    },
    {
        "id": "q6",
        "question": "Why do attackers often distribute ransomware payloads inside ISO or IMG files?",
        "options": [
            "ISO files compress data better than ZIP",
            "Windows mounts ISO files easily and often bypasses Web-Mark-of-the-Web security warnings",
            "ISO files cannot be scanned by antivirus software",
            "ISO files execute automatically when downloaded"
        ],
        "answer": 1,
        "explanation": "ISO containers bypass traditional Mark-of-the-Web (MOTW) propagation checks in Windows."
    },
    {
        "id": "q7",
        "question": "What is a 'honeypot file' in ransomware early warning systems?",
        "options": [
            "A file containing confidential passwords",
            "A decoy file designed to trigger an instant alert when accessed or modified",
            "A virus that attacks hackers",
            "A backup file stored in the cloud"
        ],
        "answer": 1,
        "explanation": "Honeypots are monitored decoys placed in directories where normal users don't go, catching automated encryption."
    },
    {
        "id": "q8",
        "question": "What does MFA stand for in identity security?",
        "options": [
            "Multi-File Access",
            "Master Firewall Architecture",
            "Multi-Factor Authentication",
            "Main File Archive"
        ],
        "answer": 2,
        "explanation": "Multi-Factor Authentication requires two or more verification factors to gain access."
    },
    {
        "id": "q9",
        "question": "If an email attachment asks you to 'Enable Macros' in Excel, what should you do?",
        "options": [
            "Enable macros immediately so you can read the document",
            "Do NOT enable macros and verify the source out-of-band",
            "Forward the email to your friends",
            "Save the file to C:\\Windows\\System32"
        ],
        "answer": 1,
        "explanation": "Enabling macros allows embedded VBA code to run shell scripts and download ransomware droppers."
    },
    {
        "id": "q10",
        "question": "What is the recommended national entity to report major cybersecurity incidents to in India?",
        "options": [
            "CERT-In",
            "CISA",
            "NIST",
            "ENISA"
        ],
        "answer": 0,
        "explanation": "CERT-In (Indian Computer Emergency Response Team) is the national nodal agency for computer security incidents in India."
    },
    {
        "id": "q11",
        "question": "Why is running as a local Administrator for daily tasks dangerous?",
        "options": [
            "It makes internet browsing slower",
            "Any malware launched gains full administrative access to system files and drivers",
            "It prevents Windows Update from running",
            "It deletes your personal files automatically"
        ],
        "answer": 1,
        "explanation": "Malware inherits the permissions of the current user account; running as admin gives malware full privilege."
    },
    {
        "id": "q12",
        "question": "What is 'Quishing'?",
        "options": [
            "Phishing using malicious QR codes to bypass email filters",
            "Quick phishing over SMS",
            "Phishing targeted only at Quantum computing labs",
            "A type of quiet network scanning"
        ],
        "answer": 0,
        "explanation": "Quishing uses QR codes embedded in emails to direct users to phishing sites via mobile devices."
    },
    {
        "id": "q13",
        "question": "What is the core feature of a local SHA-256 blockchain ledger in security logging?",
        "options": [
            "It mines Cryptocurrency coins for profit",
            "It makes logs tamper-evident using cryptographic hash chaining",
            "It encrypts all system files automatically",
            "It sends logs to public Bitcoin nodes"
        ],
        "answer": 1,
        "explanation": "Cryptographic hash chaining ensures any modification to historical log records breaks the chain verification."
    },
    {
        "id": "q14",
        "question": "What should you do with suspicious emails containing urgent payment requests?",
        "options": [
            "Reply asking if it is really them",
            "Click the link to check the invoice total",
            "Verify independently using known official phone numbers or portals",
            "Pay the invoice to avoid late fees"
        ],
        "answer": 2,
        "explanation": "Out-of-band verification via official, known contact channels is the safest response."
    },
    {
        "id": "q15",
        "question": "What is the purpose of the Containment phase in incident response?",
        "options": [
            "To destroy all compromised computers",
            "To prevent the threat from spreading to unaffected systems and networks",
            "To publish the incident details on social media",
            "To reinstall Windows immediately without investigating"
        ],
        "answer": 1,
        "explanation": "Containment limits the blast radius of an incident before eradication and recovery begin."
    },
]
