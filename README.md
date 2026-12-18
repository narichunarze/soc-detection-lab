# SOC Detection Lab

Detection engineering lab for Windows: **17 Sigma rules mapped to MITRE ATT&CK v20**, validated
against **~260,000 real attack and background events**, ported to **Wazuh**, and paired with an
**Atomic Red Team emulation plan** to test them live (purple team).

![CI](https://github.com/narichunarze/soc-detection-lab/actions/workflows/ci.yml/badge.svg)

## Results

| Set | Captures detected | ATT&CK techniques detected | Alerts in review queue |
|---|---|---|---|
| Development (12 captures, rules written against them) | 12/12 | 13/13 | 0 |
| Hold-out (12 captures, never opened while writing) | 7/12 | 4/9 | 5 of 15 (3 false positives) |

The hold-out set includes three techniques with no rule yet, on purpose, so the score shows real
gaps instead of a perfect number. Analysis, false positives and the tuning backlog:
[`docs/findings.md`](docs/findings.md). Full alert list: [`reports/detection_report.md`](reports/detection_report.md).

Coverage layer for the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/):
`reports/attack_navigator_layer.json` (Open Existing Layer > Upload from local).

## How it works

```
OTRF Security-Datasets (Sysmon + Security JSON)
        │  python -m soclab fetch
        ▼
SQLite event store (native field names) ◄── Sigma rules ── pySigma + processing pipeline ──► SQL
        │  python -m soclab run
        ▼
alerts.csv · detection_report.md · metrics.json · ATT&CK Navigator layer
        │
        ├── wazuh/local_rules.xml   same logic as Wazuh rules (checked offline: python -m soclab wazuh)
        └── atomic/                 Atomic Red Team plan → live run on a lab VM → purple team report
```

- **Sigma rules** (`rules/sigma/`): credential dumping (LSASS, SAM, NTDS), proxy execution (mshta),
  BITS downloads, firewall changes, scheduled tasks, Run keys, UAC bypass, account creation,
  WMI remote execution, hidden encoded PowerShell.
- **Processing pipeline** (`src/soclab/pipeline.py`): maps Sigma log sources to Sysmon event IDs and
  Windows channels, so the rules stay portable.
- **Evaluation** (`src/soclab/evaluate.py`): each capture is labelled with the techniques it really
  contains (`datasets.yaml`). An alert is *on target* if its technique is expected there; anything
  else goes to a review queue for analyst triage.
- **Wazuh** (`wazuh/`): the same detections as Wazuh 4.x rules (IDs 100100–100150, with a
  multi-technique correlation rule) and a setup guide for a live lab.
- **Adversary emulation** (`atomic/`): 14 Atomic Red Team tests, each with a prediction written
  before the run (detect / miss / unsure). `Run-Emulation.ps1` logs each execution and
  `python -m soclab emulation` measures detection and time to detect from Wazuh's alerts.

## Quick start

```bash
pip install -r requirements.txt
python -m pytest -q                       # 58 tests, no download needed
export PYTHONPATH=src
python -m soclab fetch                    # ~20 MB of public attack captures
python -m soclab run                      # all rules, all captures, reports/ updated
python -m soclab wazuh                    # Wazuh rules on the same captures
python -m soclab sql                      # see the SQL each Sigma rule compiles to
```

Live lab with Wazuh, Sysmon and Atomic Red Team: [`wazuh/SETUP.md`](wazuh/SETUP.md).

## Alert triage with a local LLM

The alerts this lab produces (`reports/alerts.csv`) are the input of
[csirt-triage-assistant](https://github.com/narichunarze/csirt-triage-assistant), which suggests a
verdict (true positive, false positive, needs investigation) with a local model, resists
instructions hidden in command lines, and is evaluated on these same labelled alerts.

## Limitations

- The captures come from a small lab (OTRF/Mordor), so the background noise is lighter than in a
  production network. False-positive rates here are a lower bound.
- Command-line rules cannot see in-memory techniques (for example Mimikatz `lsadump::sam`).
- The offline Wazuh check reproduces only the matching features these rules use; the final word
  is `wazuh-logtest` and the live emulation.

## Data and credits

Attack data: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (Roberto and Jose
Rodriguez). Emulation tests: [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).
Rule format: [Sigma](https://github.com/SigmaHQ/sigma), converted with
[pySigma](https://github.com/SigmaHQ/pySigma). Technique IDs: MITRE ATT&CK Enterprise v20.1.
