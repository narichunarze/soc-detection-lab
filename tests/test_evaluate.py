from soclab.datasets import Dataset
from soclab.engine import Alert, Rule
from soclab.evaluate import evaluate
from soclab.report import navigator_layer
from soclab.store import EventStore


def _rule(rid, tech):
    return Rule(id=rid, title=rid, level="high", techniques=[tech], tactics=[], path=None)


def _alert(rule, dataset):
    return Alert(rule.id, rule.title, rule.level, rule.techniques, dataset, 0, {})


def test_metrics():
    r1, r2, r3 = _rule("r1", "T1003.001"), _rule("r2", "T1059.001"), _rule("r3", "T1197")
    datasets = [Dataset("a", "", "", ["T1003.001"]), Dataset("b", "", "", ["T1197"])]
    alerts = [_alert(r1, "a"), _alert(r2, "a")]  # r2 fires where it is not expected
    ev = evaluate([r1, r2, r3], datasets, alerts, events=10)
    m = ev.as_dict()
    assert m["datasets_detected"] == 1
    assert m["detection_rate"] == 0.5
    assert m["alerts_to_review"] == 1
    assert m["alert_precision"] == 0.5
    assert m["techniques_detected"] == ["T1003.001"]
    assert {d.dataset.id: sorted(d.missed) for d in ev.datasets} == {"a": [], "b": ["T1197"]}


def test_navigator_layer_marks_unvalidated_rules():
    r1, r3 = _rule("r1", "T1003.001"), _rule("r3", "T1197")
    ev = evaluate([r1, r3], [Dataset("a", "", "", ["T1003.001"])], [_alert(r1, "a")], events=1)
    scores = {t["techniqueID"]: t["score"] for t in navigator_layer(ev)["techniques"]}
    assert scores == {"T1003.001": 100, "T1197": 50}


def test_store_handles_missing_columns():
    store = EventStore()
    store.add_events("x", [{"EventID": 1}])
    assert store.query("SELECT * FROM logs WHERE NotAField = 'y'") == []
