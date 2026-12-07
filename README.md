# Project 1 — Detecting and Analyzing the Zeus Banking Trojan

**Student:** Omar Osama Moghazi · **Instructor:** Abdelrahman Raslan · **Code:** SOC-WE-EV-2026

A full SOC detection lab for the **Zeus / Zbot** banking trojan, built end-to-end and
tested in an **isolated Docker environment**. No real malware is used: a purpose-built,
clearly-marked **behaviour emulator** reproduces documented Zeus TTPs so that Suricata,
Splunk, Volatility and YARA have realistic artefacts to detect — with zero risk to the host.

> ⚠️ **Safety:** the lab runs on an `internal: true` Docker network with **no route to the
> internet or the home LAN**. The "malware" is `lab/victim/zeus_emulator.py` — it contains
> **no exploit, no credential theft and no spreading logic**, and every artefact it drops
> carries the marker `ZEUS-LAB-SIMULATION :: NOT MALWARE`.

---

## Architecture

```
                 zeus-lab  (internal Docker network 172.28.0.0/24 — no internet)
   ┌────────────────┐     DNS      ┌──────────────┐
   │ zeus-victim    │─────────────▶│ zeus-dns     │  dnsmasq (resolves only the C2 domain)
   │ WKS-FIN-07     │              └──────────────┘
   │ .10            │     HTTP C2   ┌──────────────┐
   │  sdra64.exe ───┼─────────────▶│ zeus-c2      │  fake C2 panel (gate.php / config.bin)
   │  svchost.exe   │   .66        └──────────────┘
   │  endpoint sensor (Sysmon-style)
   └──────┬─────────┘
          │ (SPAN) sniffed by
   ┌──────▼─────────┐              soc-net
   │ zeus-suricata  │   eve.json ───────────────▶ ┌──────────────┐
   └────────────────┘   sysmon.json ─────────────▶│ soc-splunk   │ dashboards + correlation
                        dnsmasq.log ─────────────▶ └──────────────┘
```

## Phases & deliverables

| Phase | What | Key files |
|---|---|---|
| 1 — Malware simulation | Isolated lab + safe Zeus emulator | `lab/docker-compose.yml`, `lab/victim/zeus_emulator.py`, `lab/c2/fake_c2_server.py` |
| 2 — Network monitoring (Suricata) | 9 custom Zeus rules, all firing | `suricata/suricata.yaml`, `suricata/rules/zeus-custom.rules` |
| 3 — Log correlation (Splunk) | App with 3 dashboards + 6 correlation rules | `splunk/zeus_soc/` |
| 4 — Memory analysis (Volatility-style) | pslist / netscan / malfind / strings | `volatility/acquire_memory.py`, `evidence/mem_report.txt` |
| 5 — Detection (YARA) | 9 rules: binaries, config, registry, memory | `yara/zeus_rules.yar`, `yara/scan.py` |

## Run it yourself

```powershell
cd lab
$env:SPLUNK_PASSWORD = "ChangeMe_Lab2026!"
docker compose up -d --build          # dns, c2, victim, suricata, splunk

# detonate the safe emulator inside the victim
docker exec -d zeus-victim python3 /opt/lab/zeus_emulator.py

# watch Suricata detections
docker exec zeus-suricata sh -c "grep -oE '\"signature_id\":900[0-9]+' /var/log/suricata/eve.json | sort | uniq -c"

# memory forensics
docker exec zeus-victim python3 /opt/lab/acquire_memory.py

# YARA scan (from repo root)
python yara/scan.py

# Splunk: http://127.0.0.1:8000  (admin / ChangeMe_Lab2026!)  → app "Zeus SOC Detection"
```

Tear down: `docker compose -f lab/docker-compose.yml down -v`

## Detection summary (from the tested run)

- **Suricata:** sids 9000001–9000009 all fired (IOC DNS, config download, gate.php C2 check-in, beaconing threshold, exfil, C2 response, DGA rate, DGA pattern, IOC IP).
- **Splunk:** 438 Zeus alerts / 107 C2 beacons ingested; all 6 correlation rules (ZEUS-COR-01…06) return results, including the full **dropper → persistence → C2 kill-chain** (COR-04, critical).
- **Memory:** `sdra64.exe` + injected `svchost.exe` (W+X region) identified; decrypted config + bot-report strings carved from RAM.
- **YARA:** every artefact matched its rule (dropper, config store, registry persistence, memory config, memory C2 report).

See `docs/TECHNICAL_REPORT.md` for the full write-up and `screenshots/` for evidence.

## Tool substitutions (documented)
- **DumpIt → `/proc`-based acquisition.** The safe lab uses a container victim, not a Windows VM, so a full RAM image + native Volatility `windows.*` plugins is not applicable. `acquire_memory.py` performs the equivalent acquisition (pslist/netscan/malfind/yarascan) from the live process address space. Volatility 3 itself is documented as the tool of record for full memory images.
- Everything else (Suricata, Splunk, YARA) is the tool named in the brief.
