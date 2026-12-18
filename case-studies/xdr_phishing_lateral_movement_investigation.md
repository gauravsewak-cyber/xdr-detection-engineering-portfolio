# Incident Investigation Case Study: Phishing Attachment to SMB Lateral Movement

## 1. Executive Summary
* **Severity:** High
* **Attack Vector:** Malicious Macro-Enabled Document (Phishing) -> Encoded PowerShell -> Credential Access -> SMB Lateral Movement
* **MITRE ATT&CK Mapping:** T1566.001 (Spearphishing Attachment), T1059.001 (PowerShell), T1003.001 (LSASS Memory), T1021.002 (SMB/Windows Admin Shares)
* **Telemetry Sources Analyzed:** Trend Micro Vision One XDR, Apex One (EDR), Deep Discovery Analyzer (DDAN), Deep Discovery Inspector (DDI), Deep Security Manager (DSM)

---

## 2. Initial Detection & Triage
* **Trigger Alert:** Trend Vision One Workbench generated a high-severity correlated alert combining suspicious child process execution on a Finance workstation (`FIN-WKSTN-04`) with outbound C2 beaconing.
* **Endpoint Telemetry (Apex One):** `WINWORD.EXE` spawned `powershell.exe` with a Base64-encoded command (`-enc`) connecting to an external uncategorized IP (`198.51.100.42:443`).
* **Sandbox Analysis (DDAN):** The suspicious email attachment (`Invoice_Q4_Final.xlsm`) was detonated in Deep Discovery Analyzer, confirming a dropper payload attempting to establish persistence via a scheduled task and query local domain administrators.

---

## 3. Cross-Layer Investigation & Scope Assessment
* **Network Telemetry (DDI):** Deep Discovery Inspector flagged anomalous east-west SMB traffic (`TCP/445`) originating from `FIN-WKSTN-04` targeting two internal file servers (`SRV-FILE-01` and `SRV-FILE-02`) using `PsExec` service artifacts.
* **Server Workload Check (DSM):** Reviewed Deep Security Manager Intrusion Prevention (IPS) and File Integrity Monitoring (FIM) events on `SRV-FILE-01` and `SRV-FILE-02` to verify whether any payload dropped on disk or modified system binaries. Confirmed DSM IPS blocked lateral exploit attempts, preventing ransomware staging.

---

## 4. Containment, Eradication & Recovery Actions
1. **Endpoint Isolation:** Isolated `FIN-WKSTN-04` via Trend Vision One XDR to sever active C2 communication immediately.
2. **IOC Blocking:** Added malicious file hashes (SHA-256), C2 IP (`198.51.100.42`), and sender domain to custom blocklists across Apex One, DDI, and email security gateways.
3. **Credential Reset:** Forced password resets and Kerberos TGT revocation for the compromised user account to neutralize dumped credentials.
4. **Eradication:** Removed the scheduled task persistence mechanism and re-imaged `FIN-WKSTN-04` before restoring network access.

---

## 5. Detection Engineering & Hardening Recommendations
* **Custom Detection Rule:** Authored a Sigma rule alerting on Office applications spawning encoded PowerShell commands (`T1059.001`) to catch similar loaders prior to C2 callback.
* **Attack Surface Reduction:** Recommended blocking Office child process creation via Endpoint Security policies and restricting workstation-to-workstation SMB traffic (`TCP/445`) via host firewall rules.
