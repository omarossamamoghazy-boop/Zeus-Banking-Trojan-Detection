# Technical Report — Detecting and Analyzing the Zeus Banking Trojan

**Student:** Omar Osama Moghazi  
**Instructor:** Abdelrahman Raslan  
**Code:** SOC-WE-EV-2026

**Project:** SOC Diploma — Project 1
**Environment:** Isolated Docker lab on Windows 11 (AMD Ryzen 5 7535HS, 16 GB RAM)
**Classification:** Training / detection-engineering · **Date:** 2026-12-06

---

## 1. Executive summary

We built and operated a complete SOC detection pipeline for the **Zeus (Zbot) banking
trojan** across five phases — malware simulation, network monitoring (Suricata), log
correlation (Splunk), memory forensics (Volatility-style), and signature detection (YARA).

Because running live Zeus on a personal laptop is unsafe, we engineered a **behaviour
emulator** that faithfully reproduces Zeus's documented tactics (dropper, persistence,
process injection, HTTP C2 beaconing, form-grab exfiltration, DGA fallback) using **no
malicious code**, inside a Docker network with **no route to the internet or the host LAN**.
Every detection below was produced by **actually running the lab**, not by hand-crafted logs.

**Result:** all 9 custom Suricata rules fired, Splunk ingested the telemetry and all 6
correlation rules produced results (including the full dropper→persistence→C2 kill-chain),
memory acquisition recovered the injected config, and all YARA rules matched their targets.

---

## 2. Phase 1 — Malware simulation (isolated environment)

### 2.1 Lab design
`lab/docker-compose.yml` defines five containers on an **internal** network
(`172.28.0.0/24`, `internal: true` → no gateway to the internet):

| Container | IP | Role |
|---|---|---|
| `zeus-victim` (WKS-FIN-07) | .10 | Finance workstation; runs the emulator + endpoint sensor |
| `zeus-c2` | .66 | Fake Zeus C2 panel (`gate.php`, `config.bin`) |
| `zeus-dns` | .53 | dnsmasq — resolves only the C2 domain, REFUSEs everything else |
| `zeus-suricata` | (victim netns) | IDS sniffing the victim interface |
| `soc-splunk` | soc-net | SIEM (dashboards + correlation), UI on 127.0.0.1:8000 |

### 2.2 The emulator (`zeus_emulator.py`)
Reproduces, in order:
1. **Dropper** → copies itself to `C:\WINDOWS\system32\sdra64.exe` (real process renamed, so `pslist` shows `sdra64.exe`).
2. **Config store** → `lowsec\local.ds` / `user.ds`, RC4-encrypted (static lab key).
3. **Persistence** → Winlogon `Userinit` = `userinit.exe,sdra64.exe` (written to an emulated hive).
4. **Injection** → spawns `svchost.exe` with an **RWX** region holding the decrypted config.
5. **C2** → DNS lookup → `GET /cfg/config.bin` → periodic `POST /gate.php` (legacy IE7 UA, RC4 body).
6. **Exfil** → form-grab records with obviously-fake `NOT_A_REAL_PASSWORD` data.
7. **DGA** → bursts of random-domain look-ups (fallback C2).

**Evidence (`docs/evidence/04_artifacts.txt`):** `sdra64.exe`, `lowsec\local.ds`, `lowsec\user.ds`
and the Winlogon hijack were all created on WKS-FIN-07. See `screenshots/01,04,05`.

---

## 3. Phase 2 — Network monitoring with Suricata

`suricata/rules/zeus-custom.rules` contains **9 custom rules** (sid 9000001–9000009), each
tagged with its MITRE technique. Suricata loaded them cleanly (`11 rules loaded, 0 failed`).

| sid | Detection | MITRE |
|---|---|---|
| 9000001 | DNS query for the Zeus C2 domain | T1071.004 |
| 9000002 | Encrypted config download (`GET /cfg/config.bin`) | T1105 |
| 9000003 | C2 check-in (`POST /gate.php`, IE7 UA, octet-stream) | T1071.001 |
| 9000004 | Periodic beaconing (5+ gate.php POSTs / 120 s) | T1071.001 |
| 9000005 | Form-grab exfiltration (large binary POST) | T1041 |
| 9000006 | C2 panel response (small octet-stream reply) | T1573.001 |
| 9000007 | DGA fallback — abnormal DNS query rate | T1568.002 |
| 9000008 | DGA-pattern domain look-up (regex) | T1568.002 |
| 9000009 | Connection to the known C2 IP | T1071 |

**A real engineering bug was found and fixed during testing:** `HOME_NET` initially covered
the whole subnet, which *included* the C2 host, so `HOME_NET → EXTERNAL_NET` rules never
matched. Setting `HOME_NET = [172.28.0.10]` (the workstation only) resolved it — a good
illustration of why rules must be validated against live traffic. **All 9 rules then fired**
(`docs/evidence/03_alert_tally.txt`, `screenshots/03`).

---

## 4. Phase 3 — Log correlation in Splunk

The `zeus_soc` app (`splunk/zeus_soc/`) ingests three sources into dedicated indexes:
Suricata EVE (`zeus_network`), the Sysmon-style endpoint sensor (`zeus_endpoint`), and the
DNS server log (`zeus_lab`). It ships **3 dashboards** and **6 scheduled correlation rules**.

### 4.1 Dashboards (`screenshots/09–11`)
- **Threat Overview** — single-value KPIs (438 Zeus alerts, 107 C2 beacons, 2 infected hosts),
  a per-signature activity trend, outbound-HTTP-by-URI, a MITRE-technique pie, and a combined
  **endpoint+network infection timeline**.
- **Suricata IDS** — EVE event breakdown, alerts by severity/signature, DNS + HTTP tables.
- **Correlation Results** — live output of the six correlation searches.

### 4.2 Correlation rules (all return results)
| Rule | Logic | Severity |
|---|---|---|
| COR-01 | Abnormal periodic outbound beaconing (gap 5–120 s) | high |
| COR-02 | Any Suricata Zeus-signature hit | high |
| COR-03 | C2 alert ↔ masquerading process on the host (which process beacons) | critical |
| COR-04 | **Dropper + config-store + persistence then C2 within 10 min** | critical |
| COR-05 | DGA burst — 5+ non-resolving (REFUSED) look-ups / min from one host | medium |
| COR-06 | Process masquerading as a system binary | high |

COR-04 reconstructs the kill-chain on WKS-FIN-07 (stages `1-dropper → 2-config-store →
3-persistence`, 0 minutes to C2, 361 C2 alerts). COR-05 lists the actual random DGA domains
observed. See `screenshots/11`.

---

## 5. Phase 4 — Memory analysis

`acquire_memory.py` acquires the live victim's process memory and performs the equivalent of
Volatility's `pslist`, `netscan`, `malfind` and `yarascan` (full write-up in the tool header
and `evidence/mem_report.txt`, `screenshots/06`):

- **pslist/pstree** — `sdra64.exe` (masquerade) and its child `svchost.exe` (injected host).
- **netscan** — active C2 channel from .10 → .66:80.
- **malfind** — the injected `svchost.exe` carries a **writable+executable** region.
- **yarascan/strings** — carved `ZEUS_CONFIG botnet=…`, the C2 gate URL, the webinject target
  and the (fake) form-grab credential directly from RAM.

**Tool substitution (documented):** a full Windows RAM image + native `windows.*` Volatility
plugins requires a Windows VM, which the safe lab intentionally avoids; the `/proc`-based
acquisition is the equivalent for the containerised victim. Volatility 3 is the tool of record
for true memory images and the methodology mirrors its plugins 1:1.

---

## 6. Phase 5 — Detection with YARA

`yara/zeus_rules.yar` holds 9 rules across three target classes. `python yara/scan.py`
produced (`yara/yara_scan_results.txt`, `screenshots/07`):

| Target | Matched rules |
|---|---|
| `sdra64.exe` | ZeusLab_Masqueraded_Binary |
| `local.ds` / `user.ds` | ZeusLab_Encrypted_Config_Store (+ Download) |
| `HKLM_SOFTWARE.reg` | ZeusLab_Persistence_Registry_Export |
| `sdra64_15.dmp` (injected svchost) | ZeusLab_Memory_Decrypted_Config |
| `sdra64_9.dmp` (bot) | ZeusLab_Memory_C2_Report |

The config-store rules use a **known-plaintext** technique: because the static RC4 key is
known, the ciphertext prefix of the JSON header is deterministic and matched as a byte pattern.
Generic Zeus PE indicators are also included for use against real samples.

---

## 7. Mapping to the evaluation criteria

| Criterion | Weight | Evidence |
|---|---|---|
| Setup & simulation | 20% | Isolated internal network; safe emulator; §2 |
| Network monitoring & detection | 25% | 9 Suricata rules firing + Splunk integration; §3–4 |
| Log correlation & visualization | 25% | 3 dashboards + 6 correlation rules; §4 |
| Memory analysis & detection | 15% | pslist/netscan/malfind/strings; §5 |
| YARA rules & detection | 10% | 9 rules, all matched; §6 |
| Documentation & presentation | 5% | This report, README, slide deck |

## 8. Safety statement
No real malware was downloaded or executed. The emulator contains no exploit, credential
theft or propagation code; it runs only inside an internet-isolated Docker network and marks
every artefact as a simulation. The lab is fully reproducible and leaves no persistent change
on the host outside Docker.
