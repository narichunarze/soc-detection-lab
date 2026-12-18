"""The Wazuh rules must agree with the Sigma rules on the same test events."""

import pytest

from soclab.engine import load_rules
from soclab.wazuh_check import SYSMON, load_wazuh_rules
from test_rules import CASES


@pytest.fixture(scope="module")
def wazuh():
    return load_wazuh_rules()


@pytest.fixture(scope="module")
def sigma():
    return {r.title: r for r in load_rules()}


SYSMON_CASES = sorted(t for t, (bad, _) in CASES.items() if bad.get("Channel") == SYSMON)


def test_rule_ids_are_unique_and_in_custom_range(wazuh):
    ids = [int(r.id) for r in wazuh]
    assert len(ids) == len(set(ids))
    assert all(100000 <= i < 120000 for i in ids)


@pytest.mark.parametrize("title", SYSMON_CASES)
def test_wazuh_matches_sigma(wazuh, sigma, title):
    techniques = set(sigma[title].techniques)
    same_technique = [r for r in wazuh if set(r.techniques) & techniques]
    assert same_technique, f"no Wazuh rule for {title}"
    malicious, benign = CASES[title]
    assert any(r.matches(malicious) for r in same_technique), f"Wazuh misses the malicious case of {title}"
    assert not any(r.matches(benign) for r in same_technique), f"Wazuh fires on the benign case of {title}"
