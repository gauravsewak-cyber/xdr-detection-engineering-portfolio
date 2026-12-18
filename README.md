# XDR Detection Engineering & Threat Hunting Portfolio

Welcome to my cybersecurity portfolio. I am a Security Operations & Threat Hunting Analyst specializing in cross-layer telemetry analysis, custom detection logic (Sigma), and SOC triage automation across endpoint, network, sandbox, and server workloads.

## Core Security Stack
* **XDR & Central Management:** Trend Micro Vision One, Apex Central
* **Endpoint & Workload Security:** Trend Micro Apex One (EDR), Deep Security Manager (DSM)
* **Email, Network & Sandbox:** Trend Micro Deep Discovery Email Inspector (DDEI), Deep Discovery Inspector (DDI), Deep Discovery Analyzer (DDAN)
* **Detection & Scripting:** Sigma Rules (YAML), MITRE ATT&CK Mapping, Python (IOC Enrichment)
* 

---

## Repository Structure

### 1. `/rules` — Custom Sigma Detection Rules
Detection rules engineered around real-world adversary behaviors mapped to the MITRE ATT&CK framework:
* `suspicious_powershell_encoded_command.yml` — Detects Base64-encoded PowerShell execution spawned by Office applications (`T1059.001`).

### 2. `/case-studies` — End-to-End Incident Investigations
Structured Tier-3 style investigation walkthroughs demonstrating cross-layer correlation and containment:
* `xdr_phishing_lateral_movement_investigation.md` — Full root-cause analysis from macro phishing initial access to SMB lateral movement containment.

### 3. `/scripts` — SOC Triage & Enrichment Automation
Python scripts designed to eliminate manual reputation lookups during alert triage:
* `ioc_enricher.py` — Automated IP/hash 
