# NEON//Ransomware Early Warning System

A Python desktop project that monitors a selected folder for ransomware-like filesystem behavior. The integrated application combines the base heuristic detector and GUI with AI-assisted classification, honeypot decoys, threat-intelligence feeds, a tamper-evident event ledger, and user-awareness guidance.

> **Important:** This is a defensive educational prototype, not an antivirus product. The AI model starts from synthetic training data and has not been validated against a representative real-world dataset. It can produce false positives and false negatives. Do not rely on it as your only security control.

## Features

- Live monitoring of file creation, modification, deletion, and rename events.
- Heuristic risk scoring, a 10-second rolling window, suspicious-extension checks, burst detection, alert states, and a live graph.
- Random Forest classification and Isolation Forest anomaly scoring using behavior features.
- Honeypot decoys deployed inside a uniquely named subfolder; cleanup only removes that generated subfolder.
- Threat-intelligence database seeded for offline demos, with optional live sync from ThreatFox, URLhaus, and Feodo Tracker. Hashes are checked without executing files.
- SHA-256 hash-linked local event ledger with an integrity verifier.
- Security-awareness tips and a persistent checklist.

## Requirements

- Windows 10/11 or another desktop OS with Python 3.10+ and Tk support.
- Internet access is needed only to download packages or synchronize live threat feeds. The bundled seed indicators work offline.

## Install and run

Open PowerShell in the extracted project folder, then run:

```powershell
python -m pip install -r requirements.txt
python main.py
```

If `python` is not recognized, try:

```powershell
py -m pip install -r requirements.txt
py main.py
```

The first launch trains and saves a small local AI model (`ransomware_ai_model.pkl`) and initializes the local threat database and ledger. These files are generated locally and are safe to delete while the app is closed if you want a fresh demo state.

## Safe end-to-end test plan

Use a **dedicated empty test folder** such as `Desktop\NEON_TEST_ONLY`. Do not monitor your normal Documents, Desktop, system folders, shared drives, or real backup folders. The app does not run ransomware or intentionally encrypt files.

### Test 1 — Start/stop monitoring

1. Launch `main.py`.
2. Click **SELECT FOLDER** and select your dedicated test folder.
3. Click **START MONITOR**; the header should show `MONITOR LIVE`.
4. Click **STOP MONITOR**; the header should return to `MONITOR OFFLINE`.

Expected: status changes without an exception; start and stop can be repeated.

### Test 2 — Base filesystem events

1. Select the test folder and click **CREATE SAFE TEST DATA**.
2. Start monitoring.
3. Open a harmless text file in `EWS_SAMPLE_DATA`, append a line, and save.
4. Copy a sample file, rename the copy, then delete only that copy.

Expected: the event stream logs created/modified/renamed/deleted events; total event count rises; the risk graph and score update.

### Test 3 — Suspicious extension detection (safe simulation)

1. In the test folder, make a copy of a sample text file.
2. Rename the copy to `demo_copy.locked` (do not encrypt it).
3. Observe the event stream and score.
4. Rename it back or delete the test copy.

Expected: the event log labels the suspicious extension and adds risk points. This checks the indicator logic only; it does not prove malware detection accuracy.

### Test 4 — Rapid activity / risk decay

1. Start monitoring the test folder.
2. Create or rename several harmless copies in quick succession.
3. Watch the risk score rise.
4. Stop changing files and wait at least 10 seconds.

Expected: burst/rename events add risk, and older event scores expire from the rolling 10-second window.

### Test 5 — AI classifier

1. Open **AI Detection**.
2. Click **ANALYZE CURRENT WINDOW** with no activity and note the output.
3. Run Test 3 and/or quickly rename several test copies, then click the analyze button again.

Expected: prediction, confidence, anomaly score, heuristic label, and extracted features are displayed. Because the starter model uses synthetic data, do not treat confidence as a calibrated probability.

### Test 6 — Honeypot deployment and trigger

1. Stop monitoring.
2. Open **Honeypots** and click **DEPLOY HONEYPOTS**.
3. Start monitoring.
4. Click **SIMULATE HONEYPOT TRIGGER**. Alternatively, edit and save one file inside the generated `.neon_ews_decoys_*` folder.
5. Check the event log, trigger count, status banner, and blockchain ledger.
6. Stop monitoring and click **REMOVE HONEYPOTS**.

Expected: a critical honeypot event is logged and risk rises. Cleanup removes only the uniquely generated decoy folder. Deploy before starting the monitor to avoid counting initial decoy creation as an attack.

### Test 7 — Offline threat-intelligence match

1. Open **Threat Intelligence**.
2. Click **REFRESH STATS** and confirm the seeded local indicators are present.
3. Click **DEMO KNOWN HASH MATCH**.

Expected: the known seeded indicator matches, a `THREAT INTELLIGENCE MATCH` entry appears, risk increases by 80, and the event is written to the ledger. This demo does not create or execute a malicious file.

### Test 8 — Live threat-feed synchronization (optional)

1. Ensure internet access is available.
2. Open **Threat Intelligence** and click **SYNC LIVE FEEDS**.
3. Wait for completion and review fetched/added counts and any source errors.

Expected: each available feed updates the local SQLite database. If a source is unavailable, cached seed indicators remain available and the error is shown in the feed log.

### Test 9 — Blockchain ledger integrity

1. Generate one or more events using Tests 2, 6, or 7.
2. Open **Blockchain Log** and click **VERIFY LEDGER INTEGRITY**.

Expected: verification reports valid and displays the block list. The ledger is a local tamper-evident hash chain, not a decentralized blockchain; an attacker who can rewrite both the ledger and its head-anchor file may be able to rewrite history.

### Test 10 — User-awareness checklist

1. Open **User Awareness**.
2. Check and uncheck the backup, MFA, patching, least-privilege, and incident-response items.
3. Close and reopen the application.

Expected: checklist selections persist in `awareness_state.json` and the progress count updates.

### Test 11 — Automated component tests

From PowerShell in the project folder, run:

```powershell
python -m unittest discover -s . -p "test*.py" -v
```

Expected: 25 component tests pass across the AI/honeypot integration checks, threat-feed database and matching tests, and blockchain/awareness tests. These are component tests; also perform the GUI steps above.

## Project files

- `main.py` — integrated GUI and central event flow.
- `ai_detector.py` — Random Forest and Isolation Forest behavior classifier.
- `enhancement_3_honeypot/` — safe decoy management.
- `enhancement_4_threat_feed/` — threat-feed collectors, SQLite database, and indicator matcher.
- `enhancement_5_blockchain_awareness/` — hash-chain ledger and awareness engine/content.
- `tests/` — automated component tests.
- `sample_data/` — harmless sample files for manual testing.

## Limitations

- Filesystem monitoring reports operations exposed by the operating system; it does not observe every file read/access event.
- Live feed updates depend on external services and network availability.
- AI training data is synthetic; obtain and validate a properly labelled dataset before making accuracy claims.
- A matching hash indicates an exact known indicator match; a non-match does not establish that a file is safe.
- The event ledger is local tamper-evident logging, not a public/decentralized blockchain.
