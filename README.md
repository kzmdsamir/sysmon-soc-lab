# Sysmon-to-SIEM Endpoint Telemetry & Threat Detection Lab

A storage-safe, enterprise-grade local Security Operations Center (SOC) lab built for **Windows 11 + WSL2 + Docker Desktop**. It pairs **Microsoft Sysmon** kernel telemetry on your Windows host with a hardened single-node **Wazuh SIEM** stack in Docker, custom MITRE ATT&CK detection rules, safe red-team validation scripts, and a Python triage CLI—all capped under **10 GB disk** and **~6 GB RAM**.

## Architecture

```mermaid
flowchart LR
    subgraph Windows11["Windows 11 Endpoint"]
        SYS["Microsoft Sysmon<br/>(E:\\programe\\sysmon\\Sysmon64.exe)"]
        EVTLOG["Windows Event Log<br/>Sysmon/Operational (20 MB cap)"]
        AGENT["Wazuh Windows Agent<br/>(TLS 1514 / 1515)"]
        SIM["03_simulate_threats.ps1<br/>(Safe MITRE ATT&CK Tests)"]
        SYS --> EVTLOG --> AGENT
        SIM -. triggers .-> SYS
    end

    subgraph DockerWSL2["Centralized SIEM (Docker Desktop / WSL2)"]
        MGR["Wazuh Manager<br/>local_rules.xml (100100-100107)"]
        IDX["Wazuh Indexer<br/>ISM 3-Day Auto-Delete"]
        DASH["Wazuh Dashboard<br/>https://localhost (127.0.0.1)"]
        MGR --> IDX --> DASH
    end

    subgraph Triage["Local Analytics"]
        PY["analytics/sysmon_triage.py<br/>(--mode api | --mode local)"]
        RPT["report.md"]
        PY --> RPT
    end

    AGENT -- "TLS Stream (TCP 1514)" --> MGR
    IDX -- "HTTPS 9200" --> PY
```

## Storage Protection Strategy (Workstation-Safe)

1. **Workspace on `F:`:** Extract this repository to `F:\sysmon-soc-lab` so your `C:` drive stays clean.
2. **Docker Disk Location (Recommended):** In Docker Desktop, go to **Settings → Resources → Advanced → Disk image location** and point it to `F:\DockerData`.
3. **Hard Storage Caps Enforced:**
   - **Sysmon Event Log:** Capped at **20 MB** (`20,971,520` bytes via `wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:20971520`).
   - **Docker Container Logs:** `max-size: "10m"`, `max-file: "3"` on every container.
   - **RAM Limits:** `2.5 GB` (Indexer) + `2.0 GB` (Manager) + `1.5 GB` (Dashboard) = **~6 GB ceiling**.
   - **SIEM Index Retention:** Automated 3-day ISM policy (`config/indexer/ism_3day_retention.json`) deletes `wazuh-alerts-*` indices older than 3 days.

## Repository Structure

```text
sysmon-soc-lab/
├── README.md
├── docker-compose.yml
├── generate-indexer-certs.yml
├── .env.example
├── config/
│   ├── wazuh_indexer/
│   │   └── certs.yml
│   ├── wazuh_manager/
│   │   └── local_rules.xml
│   ├── wazuh_agent/
│   │   └── sysmon_ossec_snippet.xml
│   └── indexer/
│       └── ism_3day_retention.json
├── scripts/
│   ├── 01_setup_host.ps1
│   ├── 02_apply_ism_policy.sh
│   ├── 03_simulate_threats.ps1
│   └── 04_teardown_cleanup.ps1
└── analytics/
    ├── requirements.txt
    └── sysmon_triage.py
```

## Quickstart (4-Step Launch & Verification)

### Step 1: Prepare `.env`, User Hashes, and Host Sysmon Cap (Admin PowerShell)
```powershell
cd F:\sysmon-soc-lab
Copy-Item .env.example .env
Copy-Item config\wazuh_indexer\internal_users.yml.example config\wazuh_indexer\internal_users.yml
# Edit .env with strong passwords (and update bcrypt hashes in internal_users.yml using hash.sh),
# then verify Sysmon and apply the 20 MB log cap:
.\scripts\01_setup_host.ps1
```

### Step 2: Set WSL2 `vm.max_map_count`, Generate Certs, and Start Wazuh (WSL2 / Bash)
```bash
sudo sysctl -w vm.max_map_count=262144
cd /mnt/f/sysmon-soc-lab
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
# Initialize OpenSearch Security once wazuh-indexer is up:
docker exec -e OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk wazuh-indexer \
  bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
  -cd /usr/share/wazuh-indexer/config/opensearch-security/ -nhnv \
  -cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
  -cert /usr/share/wazuh-indexer/config/certs/admin.pem \
  -key /usr/share/wazuh-indexer/config/certs/admin-key.pem -p 9200 -icl --accept-red-cluster
```
Wait ~60–90 seconds, then open `https://localhost` in your browser and verify the Wazuh Dashboard loads.

### Step 3: Apply the 3-Day Index Retention Policy & Connect the Windows Agent
```bash
bash ./scripts/02_apply_ism_policy.sh
```
In the Wazuh Dashboard, go to **Agents → Deploy new agent**, select **Windows**, use `127.0.0.1` (or your WSL2/host IP), and run the installer in Admin PowerShell. Then paste `config/wazuh_agent/sysmon_ossec_snippet.xml` inside `<ossec_config>` in `C:\Program Files (x86)\ossec-agent\ossec.conf` and restart the agent:
```powershell
NET STOP Wazuh
NET START Wazuh
```

### Step 4: Run Safe Attack Simulations & Generate Triage Report
```powershell
.\scripts\03_simulate_threats.ps1

# Option A: Query Wazuh Indexer API directly
pip install -r analytics\requirements.txt
python analytics\sysmon_triage.py --mode api --output report.md

# Option B: Triage local Windows Sysmon logs directly (zero external packages needed)
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 | ConvertTo-Json -Depth 3 | Out-File sysmon_export.json -Encoding utf8
python analytics\sysmon_triage.py --mode local --input sysmon_export.json --output report.md
```

## Custom Detection Rules (`config/wazuh_manager/local_rules.xml`)

| Rule ID | Level | Sysmon Event ID | Detection Description | MITRE ATT&CK |
| :--- | :---: | :---: | :--- | :--- |
| `100100` | 12 | Event ID 1 | Suspicious PowerShell Encoded Command (`-enc` / `-EncodedCommand`) | `T1059.001` |
| `100101` | 10 | Event ID 1 | LOLBin Execution (`certutil`, `mshta`, `rundll32`, `bitsadmin`) | `T1218` |
| `100102` | 7 | Event ID 1 | Reconnaissance Commands (`whoami`, `net`, `nltest`, `ipconfig`) | `T1033`, `T1087` |
| `100103` | 11 | Event ID 3 | Outbound Connection on Non-Standard Ports (`4444`, `31337`, `5555`) | `T1571` |
| `100104` | 14 | Event ID 10 | Potential LSASS Memory Access / Credential Dumping (`lsass.exe`) | `T1003.001` |
| `100105` | 10 | Event ID 11 | Suspicious Script Dropped in `Temp` or `Downloads` (`.ps1`, `.bat`, `.vbs`, `.hta`) | `T1059` |
| `100106` | 9 | Event ID 7 | DLL Loaded from User-Writable Directory (`Temp`, `Downloads`, `Public`) | `T1574.002` |
| `100107` | 8 | Event ID 22 | DNS Query to High-Risk / Dynamic TLD | `T1071.004` |

## Teardown & Cleanup

```powershell
# Stop containers (preserves indexed alerts)
.\scripts\04_teardown_cleanup.ps1

# Full cleanup (stops containers, removes Docker volumes, clears local Sysmon log)
.\scripts\04_teardown_cleanup.ps1 -RemoveVolumes -ClearSysmonLogs
```

## Troubleshooting

- **`wevtutil` rejects max size:** `wevtutil sl ... /ms:<value>` expects **bytes**, not kilobytes. `20971520` = 20 MB (minimum allowed by Windows is 1,052,672 bytes).
- **Wazuh Indexer exits on startup:** Confirm `sysctl vm.max_map_count` inside WSL2 returns `262144` and that `generate-indexer-certs.yml` ran before `docker compose up -d`.
- **No Sysmon alerts in Dashboard:** Verify `sc query sysmon64` is `RUNNING`, confirm `<localfile>` is inside `<ossec_config>` in `ossec.conf`, and check that ports `1514`/`1515` are open.
- **Self-signed certificate warnings:** `sysmon_triage.py --mode api` disables SSL verification by default for local lab certs; pass `--verify-ssl` if you install your lab CA into the system trust store.
