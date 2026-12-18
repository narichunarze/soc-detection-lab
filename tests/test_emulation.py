import csv
import json

from soclab.emulation import load_alerts, load_runs, markdown, parse_time, score


def test_parse_wazuh_timestamp():
    assert parse_time("2026-12-20T14:03:05.120+0000") == parse_time("2026-12-20T14:03:05.120Z")


def test_scoring(tmp_path):
    log = tmp_path / "log.csv"
    with log.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["technique", "guid", "name", "host", "start_utc", "end_utc", "status"])
        w.writeheader()
        w.writerow({"technique": "T1003.001", "guid": "2536dee2-12fb-459a-8c37-971844fa73be", "name": "comsvcs",
                    "host": "WIN-LAB", "start_utc": "2026-12-20T14:00:00.000Z", "end_utc": "2026-12-20T14:00:10.000Z", "status": "executed"})
        w.writerow({"technique": "T1686.003", "guid": "0ef45922-1cd8-4211-8595-3cb3bd87f5d8", "name": "fw com",
                    "host": "WIN-LAB", "start_utc": "2026-12-20T14:10:00.000Z", "end_utc": "2026-12-20T14:10:05.000Z", "status": "executed"})
    alerts = tmp_path / "alerts.json"
    rows = [
        {"timestamp": "2026-12-20T14:00:04.000+0000", "agent": {"name": "win-lab"}, "rule": {"id": "100100", "description": "LSASS dump", "mitre": {"id": ["T1003.001"]}}},
        {"timestamp": "2026-12-20T14:00:04.000+0000", "agent": {"name": "other"}, "rule": {"id": "100107", "description": "fw", "mitre": {"id": ["T1686.003"]}}},
        {"timestamp": "2026-12-20T13:00:00.000+0000", "agent": {"name": "win-lab"}, "rule": {"id": "100107", "description": "old", "mitre": {"id": ["T1686.003"]}}},
    ]
    alerts.write_text("\n".join(json.dumps(r) for r in rows))
    runs = score(load_runs(log), load_alerts(alerts))
    assert [r.result for r in runs] == ["detected", "missed"]
    assert runs[0].time_to_detect == 4
    assert runs[0].prediction_right is True   # plan predicted detect
    assert runs[1].prediction_right is True   # plan predicted miss
    assert "Detected: 1/2" in markdown(runs)
