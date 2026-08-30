# Vulner

An automated Bash-based penetration testing and security assessment script designed to streamline host discovery, service enumeration, credential auditing, and vulnerability mapping across target subnets.

Key Features
Subnet & IP Range Validation: Validates user-supplied target ranges in CIDR notation (e.g., 10.0.0.0/24) or octet ranges (e.g., 10.0.0.1-254) with regex before initializing tasks.

Dual Scan Profiles:

Basic: Executes stealth TCP SYN scanning (-sS) and top-port UDP discovery (-sU) alongside service version detection (-sV), followed by automated weak credential auditing.

Full: Chains network enumeration with deep vulnerability scanning using the Nmap Scripting Engine (--script vuln) and automated local CVE correlation via Searchsploit.

Custom Output Parsing: Automatically processes raw .gnmap and XML outputs using awk, sed, and sort into structured host-port-service tables for downstream stages.

Service-Aware Credential Auditing: Interrogates discovered TCP services (SSH, FTP, Telnet, RDP) using medusa with built-in or custom wordlists, applying rate-limiting safeguards to prevent service crashes.

Interactive Reporting & Archiving: Features an on-screen summary feed, in-terminal keyword regex search across output artifacts, and automated ZIP archiving for post-assessment reporting.

Technical Stack
Language: Bash

Reconnaissance & Vulnerability Assessment: Nmap, Nmap Scripting Engine (NSE), Searchsploit

Credential Auditing: Medusa

Data Processing & Archiving: Awk, Sed, Grep, Zip

Workflow Overview
Input & Sanitization: Takes target range, validates write permissions on custom output directories, and sets scan profiles.

Host & Service Discovery: Generates machine-readable Nmap artifacts and dynamically builds target port lists.

Weak Credential Testing: Automatically pivots to detected interactive services (ports 21, 22, 23, 3389) using low-noise single-threaded credential verification.

Vulnerability Correlation (Full Mode): Matches discovered service versions directly against known exploit databases via Searchsploit and fires targeted NSE vulnerability scripts.

Data Extraction & Export: Summarizes confirmed vulnerabilities and successful logins, allowing direct searchability and packaged ZIP exports.
