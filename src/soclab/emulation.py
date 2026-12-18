"""Scores an Atomic Red Team run against the alerts Wazuh produced.

Inputs:
  - the CSV written by atomic/Run-Emulation.ps1 (one row per executed test)
  - Wazuh's alerts.json (JSON lines, /var/ossec/logs/alerts/alerts.json on the manager)
Output: a purple-team table with detected / missed, time to detect and whether the
prediction made before the run was right.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PLAN = ROOT / "atomic" / "emulation_plan.yaml"


def parse_time(value: str) -> datetime:
    value = value.strip().replace("Z", "+00:00")
    # Wazuh writes +0000 without a colon
    if len(value) > 5 and value[-5] in "+-" and value[-3] != ":":
        value = value[:-2] + ":" + value[-2:]
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass
class TestRun:
    technique: str
    guid: str
    name: str
    host: str
    start: datetime
    end: datetime
    status: str
    prediction: str = "unsure"
    wazuh_rules: list[int] = field(default_factory=list)
    detected_by: list[str] = field(default_factory=list)
    time_to_detect: float | None = None

    @property
    def result(self) -> str:
        if not self.status.startswith("executed"):
            return "not run"
        return "detected" if self.detected_by else "missed"

    @property
    def prediction_right(self) -> bool | None:
        if self.result == "not run" or self.prediction == "unsure":
            return None
        return (self.prediction == "detect") == (self.result == "detected")


def load_runs(log_csv: Path, plan_path: Path = DEFAULT_PLAN) -> list[TestRun]:
    plan = {t["guid"]: t for t in yaml.safe_load(Path(plan_path).read_text(encoding="utf-8"))["tests"]}
    runs = []
    with Path(log_csv).open(encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            p = plan.get(row["guid"], {})
            runs.append(
                TestRun(
                    technique=row["technique"],
                    guid=row["guid"],
                    name=row["name"],
                    host=row["host"],
                    start=parse_time(row["start_utc"]),
                    end=parse_time(row["end_utc"]),
                    status=row["status"],
                    prediction=p.get("prediction", "unsure"),
                    wazuh_rules=[int(x) for x in p.get("wazuh_rules", [])],
                )
            )
    return runs


def load_alerts(alerts_json: Path) -> list[dict]:
    alerts = []
    with Path(alerts_json).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    alerts.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return alerts


def score(runs: list[TestRun], alerts: list[dict], window: timedelta = timedelta(minutes=5)) -> list[TestRun]:
    parsed = []
    for a in alerts:
        rule = a.get("rule", {})
        mitre = [m.upper() for m in rule.get("mitre", {}).get("id", [])]
        try:
            ts = parse_time(a.get("timestamp", ""))
        except ValueError:
            continue
        parsed.append((ts, str(a.get("agent", {}).get("name", "")).lower(), int(rule.get("id", 0)), mitre, rule.get("description", "")))
    for run in runs:
        hits = []
        for ts, agent, rule_id, mitre, desc in parsed:
            if agent != run.host.lower() or not (run.start - timedelta(seconds=5) <= ts <= run.end + window):
                continue
            if rule_id in run.wazuh_rules or run.technique.upper() in mitre:
                hits.append((ts, f"{rule_id} {desc}"))
        hits.sort()
        run.detected_by = list(dict.fromkeys(h[1] for h in hits))
        run.time_to_detect = (hits[0][0] - run.start).total_seconds() if hits else None
    return runs


def markdown(runs: list[TestRun]) -> str:
    executed = [r for r in runs if r.result != "not run"]
    detected = [r for r in executed if r.result == "detected"]
    judged = [r for r in executed if r.prediction_right is not None]
    right = [r for r in judged if r.prediction_right]
    ttd = sorted(r.time_to_detect for r in detected if r.time_to_detect is not None)
    median = ttd[len(ttd) // 2] if ttd else None
    lines = [
        "# Purple team report: Atomic Red Team vs Wazuh",
        "",
        f"- Tests executed: {len(executed)}",
        f"- Detected: {len(detected)}/{len(executed)}" + (f" ({len(detected) / len(executed):.0%})" if executed else ""),
        f"- Median time to detect: {median:.0f} s" if median is not None else "- Median time to detect: n/a",
        f"- Predictions confirmed: {len(right)}/{len(judged)}",
        "",
        "| Technique | Test | Prediction | Result | Time to detect | Alerts |",
        "|---|---|---|---|---|---|",
    ]
    for r in runs:
        t = f"{r.time_to_detect:.0f} s" if r.time_to_detect is not None else "—"
        fired = "<br>".join(r.detected_by[:3]) or "—"
        mark = {True: " ✔", False: " ✘", None: ""}[r.prediction_right]
        lines.append(f"| {r.technique} | {r.name} | {r.prediction}{mark} | {r.result} | {t} | {fired} |")
    lines += ["", "✔ / ✘ = the prediction written before the run was right / wrong. Every ✘ is a finding to explain."]
    return "\n".join(lines) + "\n"
