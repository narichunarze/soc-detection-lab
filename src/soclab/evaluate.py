"""Scores the rules against the labelled captures.

- A dataset is *detected* when at least one alert maps to a technique expected in it.
- An alert is *on target* when its technique is expected in the dataset that fired it.
- Any other alert goes to the review queue: it may be a false positive or attacker
  activity the label did not list, and an analyst decides which.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .datasets import Dataset
from .engine import Alert, Rule


@dataclass
class RuleResult:
    rule: Rule
    alerts: int = 0
    on_target: int = 0
    to_review: int = 0
    datasets: set[str] = field(default_factory=set)

    @property
    def validated(self) -> bool:
        return self.on_target > 0


@dataclass
class DatasetResult:
    dataset: Dataset
    alerts: int = 0
    techniques_detected: set[str] = field(default_factory=set)

    @property
    def detected(self) -> bool:
        return bool(self.techniques_detected & self.dataset.expected_upper)

    @property
    def missed(self) -> set[str]:
        return self.dataset.expected_upper - self.techniques_detected


@dataclass
class Evaluation:
    rules: list[RuleResult]
    datasets: list[DatasetResult]
    events: int

    @property
    def alerts(self) -> int:
        return sum(r.alerts for r in self.rules)

    @property
    def to_review(self) -> int:
        return sum(r.to_review for r in self.rules)

    @property
    def detection_rate(self) -> float:
        return sum(d.detected for d in self.datasets) / len(self.datasets) if self.datasets else 0.0

    @property
    def expected_techniques(self) -> set[str]:
        return set().union(*(d.dataset.expected_upper for d in self.datasets)) if self.datasets else set()

    @property
    def detected_techniques(self) -> set[str]:
        return set().union(*(d.techniques_detected & d.dataset.expected_upper for d in self.datasets)) if self.datasets else set()

    @property
    def technique_coverage(self) -> float:
        expected = self.expected_techniques
        return len(self.detected_techniques) / len(expected) if expected else 0.0

    @property
    def alert_precision(self) -> float:
        return (self.alerts - self.to_review) / self.alerts if self.alerts else 0.0

    def as_dict(self) -> dict:
        return {
            "events": self.events,
            "rules": len(self.rules),
            "rules_validated": sum(r.validated for r in self.rules),
            "datasets": len(self.datasets),
            "datasets_detected": sum(d.detected for d in self.datasets),
            "detection_rate": round(self.detection_rate, 3),
            "techniques_expected": sorted(self.expected_techniques),
            "techniques_detected": sorted(self.detected_techniques),
            "technique_coverage": round(self.technique_coverage, 3),
            "alerts": self.alerts,
            "alerts_to_review": self.to_review,
            "alert_precision": round(self.alert_precision, 3),
        }


def evaluate(rules: list[Rule], datasets: list[Dataset], alerts: list[Alert], events: int) -> Evaluation:
    by_id = {d.id: d for d in datasets}
    rule_results = {r.id: RuleResult(rule=r) for r in rules}
    ds_results = {d.id: DatasetResult(dataset=d) for d in datasets}
    for alert in alerts:
        rr = rule_results[alert.rule_id]
        ds = by_id.get(alert.dataset)
        expected = ds.expected_upper if ds else set()
        rr.alerts += 1
        rr.datasets.add(alert.dataset)
        if set(alert.techniques) & expected:
            rr.on_target += 1
        else:
            rr.to_review += 1
        if alert.dataset in ds_results:
            dr = ds_results[alert.dataset]
            dr.alerts += 1
            dr.techniques_detected.update(alert.techniques)
    return Evaluation(rules=list(rule_results.values()), datasets=list(ds_results.values()), events=events)


def alerts_by_dataset(alerts: list[Alert]) -> dict[str, list[Alert]]:
    grouped: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        grouped[a.dataset].append(a)
    return grouped
