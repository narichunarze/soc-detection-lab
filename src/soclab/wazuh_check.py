"""Offline check of wazuh/local_rules.xml against the same captures.

It reproduces the parts of Wazuh's matching that these rules use (if_group on the
Sysmon event ID, pcre2 field matches, negate) so the Wazuh and Sigma versions can be
compared without a running manager. Final validation still happens in Wazuh with
`wazuh-logtest` and the emulation plan in atomic/.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES = ROOT / "wazuh" / "local_rules.xml"

SYSMON = "Microsoft-Windows-Sysmon/Operational"
GROUP_EVENT_IDS = {"sysmon_event1": 1, "sysmon_event_10": 10, "sysmon_event_12": 12, "sysmon_event_13": 13}


@dataclass
class WazuhRule:
    id: str
    level: int
    group: str
    fields: list[tuple[str, re.Pattern, bool]]
    techniques: list[str]
    description: str

    def matches(self, event: dict) -> bool:
        if event.get("Channel") != SYSMON or event.get("EventID") != GROUP_EVENT_IDS[self.group]:
            return False
        for name, pattern, negate in self.fields:
            value = event.get(name)
            found = value is not None and pattern.search(str(value)) is not None
            if found == negate:
                return False
        return True


def _sysmon_field(wazuh_name: str) -> str:
    # win.eventdata.commandLine -> CommandLine
    short = wazuh_name.split(".")[-1]
    return short[0].upper() + short[1:]


def _pcre2_to_python(expr: str) -> re.Pattern:
    flags = 0
    if expr.startswith("(?i)"):
        flags, expr = re.IGNORECASE, expr[4:]
    return re.compile(expr, flags)


def load_wazuh_rules(path: Path = DEFAULT_RULES) -> list[WazuhRule]:
    text = Path(path).read_text(encoding="utf-8")
    root = ET.fromstring(f"<root>{text}</root>")
    rules = []
    for rule in root.iter("rule"):
        group = rule.findtext("if_group")
        if group not in GROUP_EVENT_IDS:
            continue  # correlation rules are checked in Wazuh itself
        fields = [
            (_sysmon_field(f.get("name")), _pcre2_to_python(f.text or ""), f.get("negate") == "yes")
            for f in rule.findall("field")
        ]
        rules.append(
            WazuhRule(
                id=rule.get("id"),
                level=int(rule.get("level")),
                group=group,
                fields=fields,
                techniques=[m.text.upper() for m in rule.iter("id") if m.text],
                description=rule.findtext("description") or "",
            )
        )
    return rules
