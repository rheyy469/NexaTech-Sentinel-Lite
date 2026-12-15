# NexaTech Sentinel (Lite) — Mini SOC & Centralized Logging Lab

A hands-on Mini Security Operations Center (SOC) and network security engineering lab demonstrating segmented enterprise network design, perimeter ACL enforcement, centralized Syslog/NTP telemetry, passive SPAN packet mirroring, and automated cross-layer log correlation in Python.

---

## Architecture & Network Topology

### Conceptual Architecture
![NexaTech Sentinel (Lite) Architecture Topology](docs/architecture-topology.png)

### Cisco Packet Tracer Logical Topology
![Cisco Packet Tracer Logical Topology](docs/packet-tracer-topology.png)

### Network Zones & IP Addressing

| Zone / Segment | VLAN | Subnet | Gateway | Key Hosts & Interfaces |
| :--- | :---: | :--- | :--- | :--- |
| **External / Untrusted** | — | `203.0.113.0/24` | `203.0.113.1` (`R1 Gi0/0`) | `External-PC` (`203.0.113.10`) |
| **WAN Transit** | — | `10.255.255.0/30` | — | `R1 Gi0/1` (`10.255.255.1`) ↔ `R2 Gi0/0` (`10.255.255.2`) |
| **DMZ (Public Services)** | `10` | `172.16.10.0/24` | `172.16.10.1` (`R2 Gi0/1.10`) | `Web-Server` (`172.16.10.10`, `SW1 Fa0/2`, `HTTP (80)` / `HTTPS (443)`) |
| **Internal Staff** | `20` | `192.168.20.0/24` | `192.168.20.1` (`R2 Gi0/1.20`) | `PC-Admin` (`192.168.20.10`, `SW1 Fa0/10`), `PC-Staff` (`192.168.20.11`, `SW1 Fa0/11`) |
| **SOC & Management** | `99` | `192.168.99.0/24` | `192.168.99.1` (`R2 Gi0/1.99`) | `SW1` SVI (`192.168.99.2`, Trunk `Fa0/1` → `R2 Gi0/1`), `Syslog-NTP-Server` (`192.168.99.10`, `SW1 Fa0/20`), `Sniffer-PC` (`SW1 Fa0/24`, Passive SPAN, No IP), `ubuntu-soc` (`192.168.99.20`, simulated UFW log source\*) |

> **\*Lab Scope Note:** The Cisco Packet Tracer simulation consists of **9 core network devices** (`External-PC`, `R1`, `R2`, `SW1`, `Web-Server`, `PC-Admin`, `PC-Staff`, `Syslog-NTP-Server`, and `Sniffer-PC`). Host `ubuntu-soc` (`192.168.99.20`) is a simulated Linux firewall log source provided via [`logs/sample_ufw.log`](logs/sample_ufw.log) to test cross-layer correlation in [`scripts/soc_log_correlator.py`](scripts/soc_log_correlator.py).

### SW1 Physical Port Allocation

| Switch Port | Mode / Role | VLAN | Connected Device |
| :--- | :--- | :---: | :--- |
| `Fa0/1` | 802.1Q Trunk | `10, 20, 99` | `R2` (`Gi0/1`) |
| `Fa0/2` | Access | `10` (DMZ) | `Web-Server` (`172.16.10.10`) |
| `Fa0/10` | Access | `20` (Internal Staff) | `PC-Admin` (`192.168.20.10`) |
| `Fa0/11` | Access | `20` (Internal Staff) | `PC-Staff` (`192.168.20.11`) |
| `Fa0/20` | Access | `99` (SOC & Management) | `Syslog-NTP-Server` (`192.168.99.10`) |
| `Fa0/24` | SPAN Destination | — (No IP) | `Sniffer-PC` (Passive Mirror of `Fa0/1`, `Fa0/2`) |
| `Fa0/3–9`, `Fa0/12–19`, `Fa0/21–23`, `Gi0/1–2` | Administratively Shutdown | — | Unused ports (hardened) |

### SOC Data Flow

```mermaid
flowchart LR
    EXT["External-PC\n203.0.113.10"] --> R1["R1 (ISP Edge)\n203.0.113.1 / 10.255.255.1"]
    R1 --> R2["R2 (Edge Security)\nACL: EXTERNAL_IN"]
    R2 -->|"802.1Q Trunk\nVLAN 10, 20, 99"| SW1["SW1 (Distribution)\nCisco 2960-24TT"]

    SW1 --> DMZ["VLAN 10: DMZ\nWeb-Server (172.16.10.10)\nHTTP (80) / HTTPS (443)"]
    SW1 --> STAFF["VLAN 20: Internal Staff\nPC-Admin / PC-Staff"]
    SW1 -.->|"SPAN Mirror\nFa0/1, Fa0/2 -> Fa0/24"| SNIFF["Sniffer-PC\nPassive Capture"]

    R1 -.->|"Syslog (UDP 514)\nNTP (UDP 123)"| SYSLOG["Syslog-NTP-Server\n192.168.99.10"]
    R2 -.->|"ACL Deny Logs\nUDP 514"| SYSLOG
    SW1 -.->|"Switch Telemetry\nUDP 514"| SYSLOG

    SYSLOG -->|"Cisco Syslog Export"| CORR["soc_log_correlator.py\nCross-Layer Correlator"]
    UFW["Ubuntu UFW Logs\n(192.168.99.20)"] --> CORR
    CORR --> REPORT["incident_report.md\nSeverity & Mitigations"]
```

---

## Security Controls Implemented

- **Perimeter Filtering (`configs/r2_edge_security.ios`):** Extended inbound ACL `EXTERNAL_IN` applied on `R2 Gi0/0` permits `HTTP (80)` and `HTTPS (443)` from `203.0.113.0/24` to DMZ `Web-Server` (`172.16.10.10`), plus explicit telemetry exceptions allowing `R1` (`10.255.255.1`) to send Syslog (`UDP 514`) and NTP (`UDP 123`) to `Syslog-NTP-Server` (`192.168.99.10`). All other inbound traffic to DMZ, Internal Staff, and SOC Management subnets is explicitly denied and logged.
- **Layer 2 Segmentation & Port Hardening (`configs/sw1_distribution.ios`):** Isolates DMZ (`VLAN 10`), Internal Staff (`VLAN 20`), and SOC Management (`VLAN 99`) over an 802.1Q trunk (`Fa0/1`), enables `spanning-tree portfast` on access ports (`Fa0/2`, `Fa0/10`, `Fa0/11`, `Fa0/20`), and administratively shuts down all unused ports (`Fa0/3–9`, `Fa0/12–19`, `Fa0/21–23`, `Gi0/1–2`).
- **Passive Traffic Inspection (SPAN):** `SW1` mirrors `Fa0/1` (R2 trunk uplink) and `Fa0/2` (DMZ Web-Server) to `Fa0/24` (`Sniffer-PC`) via `monitor session 1` for out-of-band packet inspection without an IP stack.
- **Centralized Telemetry & Time Sync:** `R1`, `R2`, and `SW1` all synchronize clocks via NTP (`192.168.99.10`), emit millisecond-precision timestamps (`service timestamps log datetime msec`), and forward `informational`-level Syslog events to `192.168.99.10`.
- **Management Hardening:** Password encryption (`service password-encryption`), SSH-only VTY access (`transport input ssh`), exec timeouts, and legal login banners configured across all network devices.

> **Simulator vs. Production Note:** The reference templates in `configs/*.ios` follow full production Cisco IOS syntax (including the ACL `log` keyword and `logging trap informational`). Inside `packet-tracer/nexatech-sentinel-lite.pkt`, unsupported simulator keywords are adapted to Cisco Packet Tracer's IOS subset while preserving identical enforcement and telemetry behavior.

---

## Lab Verification & Evidence

All 4 security and SOC visibility controls were validated end-to-end inside Cisco Packet Tracer:

| Test Case | Objective | Expected Result | Status |
| :--- | :--- | :--- | :---: |
| **Test 1 — DMZ Web Access** | Access `https://172.16.10.10` from `External-PC` | Permitted by `R2` ACL `EXTERNAL_IN` | **PASS** |
| **Test 2 — Perimeter ACL Blocking** | Probe Internal Staff (`192.168.20.10`), SOC (`192.168.99.10`), and DMZ (`172.16.10.10`) via ICMP | Dropped by `R2` (`10.255.255.2`); ACL deny counters increment | **PASS** |
| **Test 3 — Centralized Syslog & NTP** | Trigger config events on `R1`, `R2`, and `SW1` | All 3 devices forward logs to `192.168.99.10` with synced NTP timestamps | **PASS** |
| **Test 4 — Passive SPAN Mirroring** | Send HTTP traffic from `External-PC` to `Web-Server` in Simulation Mode | `SW1` mirrors live traffic to IP-less `Sniffer-PC` on `Fa0/24` | **PASS** |

### Test 1: Public DMZ Web Access (`HTTP/HTTPS`)
`External-PC` (`203.0.113.10`) reaches `Web-Server` (`172.16.10.10`) over HTTPS through `R1` and `R2`:

![Test 1 - DMZ Web Access](docs/test1-web-access.png)

### Test 2: Unauthorized Traffic Blocked & ACL Match Counters
ICMP probes from `External-PC` to VLAN 20, VLAN 99, and VLAN 10 are rejected at the perimeter (`10.255.255.2`), and `show access-lists` on `R2` confirms active permit/deny hit counts (`6` HTTPS permits, `99` NTP permits, `12` explicit denies):

![Test 2a - Ping Blocked by R2](docs/test2a-ping-blocked.png)
![Test 2b - R2 ACL Match Counters](docs/test2b-acl-matches.png)

### Test 3: Centralized Syslog Ingestion & NTP Synchronization
`Syslog-NTP-Server` (`192.168.99.10`) collects events from `R1` (`10.255.255.1`), `R2` (`192.168.99.1`), and `SW1` (`192.168.99.2`) with NTP-synchronized timestamps (`12.17.2026`):

![Test 3 - Centralized Syslog and NTP](docs/test3-syslog-ntp.png)

### Test 4: Passive SPAN Port Mirroring (`SW1 Fa0/24`)
Simulation Mode confirms that `SW1` duplicates incoming DMZ traffic to `Sniffer-PC` on `Fa0/24`. The red `X` on `Sniffer-PC` verifies passive, non-responding capture behavior (no IP address assigned):

![Test 4 - SPAN Port Mirroring](docs/test4-span-mirroring.png)

---

## Automated SOC Log Correlator

[`scripts/soc_log_correlator.py`](scripts/soc_log_correlator.py) parses and normalizes **Cisco IOS ACL Syslog** (`%SEC-*-IPACCESSLOG*`) and **Ubuntu UFW** (`[UFW BLOCK|ALLOW|AUDIT]`) logs, correlates attacker IPs across network and host layers, and generates a structured Markdown incident report.

- **Requirements:** Python `3.10+` (standard library only — no external dependencies).

### Usage

Run against both sample log sources:

```bash
python scripts/soc_log_correlator.py \
  --cisco logs/sample_cisco_syslog.log \
  --ufw logs/sample_ufw.log \
  --threshold 5 \
  --out incident_report.md
```

Run against a single log source with a custom threshold:

```bash
python scripts/soc_log_correlator.py --cisco logs/sample_cisco_syslog.log --threshold 3 --out cisco_report.md
```

### CLI Arguments

| Argument | Description | Default |
| :--- | :--- | :--- |
| `--cisco` | Path to Cisco IOS ACL Syslog export file (optional if `--ufw` is provided) | `None` |
| `--ufw` | Path to Ubuntu UFW firewall log file (optional if `--cisco` is provided) | `None` |
| `--threshold` | Blocked attempts per source IP required to trigger `HIGH` / `CRITICAL` classification | `5` |
| `--out` | Output path for the generated Markdown incident report | `incident_report.md` |

### Detection & Severity Logic

Events from both sources are normalized into a unified schema and aggregated per `src_ip` to detect vertical port scans, horizontal sweeps, and cross-layer intrusion attempts:

| Severity | Criteria |
| :--- | :--- |
| **CRITICAL** | Source IP triggers blocks in **both** Cisco ACL Syslog and Ubuntu UFW **and** total blocked events ≥ `--threshold` |
| **HIGH** | Total blocked events ≥ `--threshold` **or** distinct targeted destination ports ≥ `3` |
| **MEDIUM** | Total blocked events between `2` and `threshold - 1` |
| **LOW** | Single isolated blocked event (`1`) |

### Sample Report Output

Running the correlator on the included sample logs produces [`incident_report.md`](incident_report.md), which contains:
1. **Report Header** — UTC timestamp, analyzed input files, and configured threshold.
2. **Executive Summary** — Total events parsed (`23`), total blocked events (`20`), unique attacker IPs (`4`), and highest severity (`CRITICAL`).
3. **Threat Actor / Source IP Breakdown** — Per-IP severity, Cisco vs. UFW block counts, targeted IPs/ports, and automated behavioral assessment (e.g., *Cross-Layer Port Scan & Horizontal Sweep*).
4. **Top Targeted Ports & Services** — Ranked breakdown mapped to well-known services (`SSH`, `SMB`, `Telnet`, `RDP`, `MySQL`, etc.).
5. **Actionable Mitigation Recommendations** — Context-aware Cisco ACL, VLAN segmentation, UFW, and SPAN hardening steps.

---

## Repository Structure

```text
.
├── configs/
│   ├── r1_isp.ios                      # R1 ISP Edge Router config (WAN transit, static routes, NTP/Syslog)
│   ├── r2_edge_security.ios            # R2 Perimeter Router config (Router-on-a-Stick, EXTERNAL_IN ACL, NTP/Syslog)
│   └── sw1_distribution.ios            # SW1 Distribution Switch config (VLAN 10/20/99, 802.1Q trunk, SPAN, hardening)
├── docs/
│   ├── architecture-topology.png       # Conceptual 4-zone architecture & data flow diagram
│   ├── packet-tracer-topology.png      # Cisco Packet Tracer logical topology (Realtime mode)
│   ├── test1-web-access.png            # Verification: HTTPS access to DMZ Web-Server
│   ├── test2a-ping-blocked.png         # Verification: Unauthorized ICMP probes blocked at R2
│   ├── test2b-acl-matches.png          # Verification: R2 Extended ACL hit counters
│   ├── test3-syslog-ntp.png            # Verification: Centralized Syslog ingestion & NTP sync
│   └── test4-span-mirroring.png        # Verification: Passive SPAN mirroring to Sniffer-PC
├── logs/
│   ├── sample_cisco_syslog.log         # Sample Cisco IOS ACL Syslog entries
│   └── sample_ufw.log                  # Sample Ubuntu UFW firewall block entries
├── packet-tracer/
│   └── nexatech-sentinel-lite.pkt      # Complete Cisco Packet Tracer lab simulation file
├── scripts/
│   └── soc_log_correlator.py           # Cross-layer SOC log parser, correlator, and report generator
├── incident_report.md                  # Sample generated incident report
├── PRD.md                              # Project specification and requirements
└── README.md                           # Project documentation
```

---

## Lab Quick Start

1. **Open the Lab:** Launch [`packet-tracer/nexatech-sentinel-lite.pkt`](packet-tracer/nexatech-sentinel-lite.pkt) in Cisco Packet Tracer (or apply [`configs/r1_isp.ios`](configs/r1_isp.ios), [`configs/r2_edge_security.ios`](configs/r2_edge_security.ios), and [`configs/sw1_distribution.ios`](configs/sw1_distribution.ios) to your own Cisco IOS topology).
2. **Verify Perimeter Controls:** From `External-PC` (`203.0.113.10`), browse to `https://172.16.10.10` (permitted) and run `ping 192.168.20.10` or `ping 192.168.99.10` (blocked by `R2`).
3. **Inspect Telemetry & SPAN:** Check `Syslog-NTP-Server` (`192.168.99.10`) under **Services > SYSLOG** for centralized logs, and switch to **Simulation Mode** to observe mirrored DMZ packets arriving at `Sniffer-PC` (`Fa0/24`).
4. **Run Log Correlation:** Execute `scripts/soc_log_correlator.py` against the sample (or exported) logs to generate an updated `incident_report.md`.