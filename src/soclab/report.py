"""Writes the detection report, alert export, metrics and ATT&CK Navigator layer."""

from __future__ import annotations

import csv
import json
from datetime import date
from pathlib import Path

from .engine import Alert
from .evaluate import Evaluation, alerts_by_dataset

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "reports"

TRIAGE_FIELDS = ("Hostname", "User", "ParentImage", "Image", "CommandLine", "TargetObject",
                 "SourceImage", "TargetImage", "GrantedAccess", "TargetUserName", "TaskName")


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _short(value, limit: int = 140) -> str:
    text = str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def write_alerts_csv(alerts: list[Alert], path: Path) -> None:
    cols = ["dataset", "row", "level", "rule_id", "rule_title", "techniques", *TRIAGE_FIELDS, "TimeCreated", "EventID", "Channel"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for a in alerts:
            w.writerow({
                "dataset": a.dataset, "row": a.row, "level": a.level, "rule_id": a.rule_id,
                "rule_title": a.rule_title, "techniques": ";".join(a.techniques),
                **{k: a.fields.get(k, "") for k in (*TRIAGE_FIELDS, "TimeCreated", "EventID", "Channel")},
            })


def navigator_layer(ev: Evaluation) -> dict:
    """ATT&CK Navigator layer: green = rule validated on real attack data,
    yellow = rule written but its technique is not in the test data."""
    techniques: dict[str, dict] = {}
    for rr in ev.rules:
        for t in rr.rule.techniques:
            entry = techniques.setdefault(t, {"rules": [], "validated": False})
            entry["rules"].append(rr.rule.title)
            entry["validated"] |= rr.validated
    layer_techniques = []
    for t, info in sorted(techniques.items()):
        layer_techniques.append({
            "techniqueID": t,
            "score": 100 if info["validated"] else 50,
            "color": "#4caf50" if info["validated"] else "#ffc107",
            "comment": ("Validated on attack data. " if info["validated"] else "Rule only, not validated. ") + "Rules: " + "; ".join(info["rules"]),
            "enabled": True,
        })
    return {
        "name": "SOC Detection Lab coverage",
        "versions": {"layer": "4.5", "attack": "20"},
        "domain": "enterprise-attack",
        "description": f"Sigma rules validated against OTRF Security-Datasets ({date.today().isoformat()}).",
        "techniques": layer_techniques,
        "gradient": {"colors": ["#ffc107", "#4caf50"], "minValue": 50, "maxValue": 100},
        "legendItems": [
            {"label": "Rule validated on attack data", "color": "#4caf50"},
            {"label": "Rule written, not validated", "color": "#ffc107"},
        ],
        "hideDisabled": False,
    }


SPLIT_TITLES = {
    "dev": "Development set (rules were written against these captures)",
    "holdout": "Hold-out set (captures never opened while writing the rules)",
}


def _summary(ev: Evaluation) -> list[str]:
    m = ev.as_dict()
    return [
        f"- Events analysed: {m['events']:,}",
        f"- Attack captures detected: {m['datasets_detected']}/{m['datasets']} ({_pct(m['detection_rate'])})",
        f"- ATT&CK techniques detected: {len(m['techniques_detected'])}/{len(m['techniques_expected'])} ({_pct(m['technique_coverage'])})",
        f"- Alerts: {m['alerts']}, of which {m['alerts_to_review']} outside the expected technique (review queue)",
    ]


def _coverage_table(ev: Evaluation) -> list[str]:
    lines = ["| Capture | Scenario | Expected | Detected | Missed | Alerts |", "|---|---|---|---|---|---|"]
    for d in ev.datasets:
        hit = sorted(d.techniques_detected & d.dataset.expected_upper)
        lines.append(
            f"| `{d.dataset.id}` | {d.dataset.scenario} | {', '.join(d.dataset.expected)} | "
            f"{', '.join(hit) or '—'} | {', '.join(sorted(d.missed)) or '—'} | {d.alerts} |"
        )
    return lines


def markdown_report(splits: dict[str, Evaluation], overall: Evaluation, alerts: list[Alert]) -> str:
    lines = [
        "# Detection report",
        "",
        f"Generated {date.today().isoformat()} by `python -m soclab run`. "
        "Data: OTRF Security-Datasets (Sysmon + Windows Security), see `datasets.yaml`.",
        "",
        f"Sigma rules: {len(overall.rules)} ({sum(r.validated for r in overall.rules)} fired on their own technique at least once).",
        "",
    ]
    for name, ev in splits.items():
        lines += [f"## {SPLIT_TITLES.get(name, name)}", "", *_summary(ev), "", *_coverage_table(ev), ""]
    lines += ["## Rules (all captures)", "", "| Rule | Level | Technique | Alerts | On target | To review |", "|---|---|---|---|---|---|"]
    for r in sorted(overall.rules, key=lambda r: r.rule.techniques):
        lines.append(
            f"| {r.rule.title} | {r.rule.level} | {', '.join(r.rule.techniques)} | {r.alerts} | {r.on_target} | {r.to_review} |"
        )
    lines += ["", "## Alerts for triage", ""]
    for ds_id, items in alerts_by_dataset(alerts).items():
        lines += [f"### `{ds_id}`", ""]
        for a in items:
            lines.append(f"- **[{a.level.upper()}] {a.rule_title}** ({', '.join(a.techniques)}), event #{a.row}")
            for k in TRIAGE_FIELDS:
                if k in a.fields:
                    lines.append(f"  - {k}: `{_short(a.fields[k])}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def write_all(splits: dict[str, Evaluation], overall: Evaluation, alerts: list[Alert], out_dir: Path = DEFAULT_OUT) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "report": out_dir / "detection_report.md",
        "alerts": out_dir / "alerts.csv",
        "metrics": out_dir / "metrics.json",
        "layer": out_dir / "attack_navigator_layer.json",
    }
    paths["report"].write_text(markdown_report(splits, overall, alerts), encoding="utf-8")
    write_alerts_csv(alerts, paths["alerts"])
    metrics = {name: ev.as_dict() for name, ev in splits.items()}
    metrics["rules"] = len(overall.rules)
    paths["metrics"].write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    paths["layer"].write_text(json.dumps(navigator_layer(overall), indent=2) + "\n", encoding="utf-8")
    return paths
