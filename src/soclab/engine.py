"""Converts Sigma rules to SQL with pySigma and runs them against the event store."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from .pipeline import windows_lab_pipeline
from .store import EventStore

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES = ROOT / "rules" / "sigma"

TECHNIQUE_TAG = re.compile(r"^t\d{4}(\.\d{3})?$")
LEVEL_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Fields copied into each alert so an analyst can triage without opening the raw event.
ALERT_FIELDS = (
    "TimeCreated", "UtcTime", "Hostname", "Channel", "EventID", "User", "Image",
    "CommandLine", "ParentImage", "ParentCommandLine", "TargetObject", "Details",
    "TargetImage", "SourceImage", "GrantedAccess", "TargetUserName", "SubjectUserName", "TaskName",
)


@dataclass
class Rule:
    id: str
    title: str
    level: str
    techniques: list[str]
    tactics: list[str]
    path: Path
    sql: list[str] = field(default_factory=list)

    @classmethod
    def from_sigma(cls, rule: SigmaRule, path: Path) -> "Rule":
        tags = [f"{t.namespace}.{t.name}".lower() for t in rule.tags]
        techniques = [t.split(".", 1)[1].upper() for t in tags if TECHNIQUE_TAG.match(t.split(".", 1)[1])]
        tactics = [t.split(".", 1)[1] for t in tags if t.startswith("attack.") and not TECHNIQUE_TAG.match(t.split(".", 1)[1])]
        return cls(
            id=str(rule.id),
            title=rule.title,
            level=rule.level.name.lower() if rule.level else "medium",
            techniques=techniques,
            tactics=tactics,
            path=path,
        )


@dataclass
class Alert:
    rule_id: str
    rule_title: str
    level: str
    techniques: list[str]
    dataset: str
    row: int
    fields: dict


def load_rules(rules_dir: Path = DEFAULT_RULES) -> list[Rule]:
    backend = sqliteBackend(processing_pipeline=windows_lab_pipeline())
    rules = []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
        for sigma_rule in collection.rules:
            rule = Rule.from_sigma(sigma_rule, path)
            rule.sql = backend.convert_rule(sigma_rule)
            rules.append(rule)
    return rules


def run_rules(store: EventStore, rules: list[Rule]) -> list[Alert]:
    alerts = []
    for rule in rules:
        for sql in rule.sql:
            for row in store.query(sql):
                keys = row.keys()
                fields = {k: row[k] for k in ALERT_FIELDS if k in keys and row[k] not in (None, "")}
                alerts.append(
                    Alert(
                        rule_id=rule.id,
                        rule_title=rule.title,
                        level=rule.level,
                        techniques=rule.techniques,
                        dataset=row["_dataset"],
                        row=row["_row"],
                        fields=fields,
                    )
                )
    alerts.sort(key=lambda a: (a.dataset, -LEVEL_ORDER.get(a.level, 0), a.row))
    return alerts
