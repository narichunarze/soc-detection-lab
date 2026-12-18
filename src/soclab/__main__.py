"""Command line entry point: `python -m soclab <command>`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import datasets as ds
from .engine import DEFAULT_RULES, load_rules, run_rules
from .evaluate import evaluate
from .report import DEFAULT_OUT, write_all
from .store import EventStore


def cmd_fetch(args) -> int:
    ds.fetch(Path(args.catalog), Path(args.raw), force=args.force)
    return 0


def cmd_run(args) -> int:
    _, catalog = ds.load_catalog(Path(args.catalog))
    raw = Path(args.raw)
    missing = [d.id for d in catalog if not (raw / f"{d.id}.zip").exists()]
    if missing:
        print(f"missing datasets: {', '.join(missing)}. Run `python -m soclab fetch` first.", file=sys.stderr)
        return 1
    store = EventStore(args.db)
    counts = {}
    for d in catalog:
        counts[d.id] = store.add_events(d.id, ds.iter_events(raw / f"{d.id}.zip"))
        print(f"loaded {counts[d.id]:>6} events  [{d.split}] {d.id}")
    rules = load_rules(Path(args.rules))
    alerts = run_rules(store, rules)
    overall = evaluate(rules, catalog, alerts, store.count())
    splits = {}
    for split in ("dev", "holdout"):
        subset = [d for d in catalog if d.split == split]
        if subset:
            ids = {d.id for d in subset}
            events = sum(counts[i] for i in ids)
            splits[split] = evaluate(rules, subset, [a for a in alerts if a.dataset in ids], events)
    paths = write_all(splits, overall, alerts, Path(args.out))
    print(f"\n{len(rules)} rules | {len(alerts)} alerts")
    for split, ev in splits.items():
        m = ev.as_dict()
        print(
            f"{split:>8}: captures detected {m['datasets_detected']}/{m['datasets']} | "
            f"techniques {len(m['techniques_detected'])}/{len(m['techniques_expected'])} | review queue {m['alerts_to_review']}"
        )
    for name, p in paths.items():
        print(f"{name:>8}: {p}")
    dev = splits.get("dev")
    if args.min_detection is not None and dev and dev.detection_rate < args.min_detection:
        print(f"dev detection rate {dev.detection_rate:.0%} is below the {args.min_detection:.0%} threshold", file=sys.stderr)
        return 2
    return 0


def cmd_wazuh(args) -> int:
    from .wazuh_check import load_wazuh_rules

    _, catalog = ds.load_catalog(Path(args.catalog))
    rules = load_wazuh_rules()
    raw = Path(args.raw)
    detected = 0
    for d in catalog:
        hits = set()
        for event in ds.iter_events(raw / f"{d.id}.zip"):
            for r in rules:
                if r.matches(event):
                    hits.update(r.techniques)
        ok = bool(hits & d.expected_upper)
        detected += ok
        print(f"[{d.split:>7}] {'OK  ' if ok else 'MISS'} {d.id}  expected={','.join(d.expected)}  wazuh={','.join(sorted(hits)) or '-'}")
    print(f"\n{len(rules)} Wazuh rules | captures detected {detected}/{len(catalog)}")
    return 0


def cmd_emulation(args) -> int:
    from .emulation import load_alerts, load_runs, markdown, score

    runs = score(load_runs(Path(args.log), Path(args.plan)), load_alerts(Path(args.alerts)))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(markdown(runs), encoding="utf-8")
    for r in runs:
        print(f"{r.result:>9}  {r.technique:<10} {r.name}")
    print(f"\nreport: {out}")
    return 0


def cmd_sql(args) -> int:
    for rule in load_rules(Path(args.rules)):
        print(f"-- {rule.title} ({', '.join(rule.techniques)})")
        for q in rule.sql:
            print(q + ";")
        print()
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="soclab", description="Sigma detection lab on real Windows attack data")
    p.add_argument("--catalog", default=str(ds.DEFAULT_CATALOG))
    p.add_argument("--raw", default=str(ds.DEFAULT_RAW_DIR))
    p.add_argument("--rules", default=str(DEFAULT_RULES))
    sub = p.add_subparsers(dest="command", required=True)

    f = sub.add_parser("fetch", help="download the attack datasets")
    f.add_argument("--force", action="store_true")
    f.set_defaults(func=cmd_fetch)

    r = sub.add_parser("run", help="load events, run every rule, write the reports")
    r.add_argument("--out", default=str(DEFAULT_OUT))
    r.add_argument("--db", default=":memory:", help="SQLite file to keep the events (default: in memory)")
    r.add_argument("--min-detection", type=float, default=None, help="fail if the detection rate is lower (0-1)")
    r.set_defaults(func=cmd_run)

    w = sub.add_parser("wazuh", help="check wazuh/local_rules.xml offline against the captures")
    w.set_defaults(func=cmd_wazuh)

    e = sub.add_parser("emulation", help="score an Atomic Red Team run against Wazuh alerts")
    e.add_argument("--log", required=True, help="CSV written by atomic/Run-Emulation.ps1")
    e.add_argument("--alerts", required=True, help="Wazuh alerts.json (JSON lines)")
    e.add_argument("--plan", default=str(Path(__file__).resolve().parents[2] / "atomic" / "emulation_plan.yaml"))
    e.add_argument("--out", default=str(DEFAULT_OUT / "purple_team_report.md"))
    e.set_defaults(func=cmd_emulation)

    s = sub.add_parser("sql", help="print the SQL each Sigma rule compiles to")
    s.set_defaults(func=cmd_sql)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
