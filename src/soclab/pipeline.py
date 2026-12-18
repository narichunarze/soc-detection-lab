"""Maps Sigma log sources to the Windows channels and event IDs found in the lab data.

Sigma rules describe *what* to look for (for example `category: process_creation`).
This pipeline adds *where* it lives in the logs (Sysmon Event ID 1), so the same
rules can run against any store that keeps the native Sysmon field names.
"""

from sigma.pipelines.base import Pipeline
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation

SYSMON = "Microsoft-Windows-Sysmon/Operational"

# Sigma category -> (channel, event ID)
SYSMON_CATEGORIES = {
    "process_creation": 1,
    "network_connection": 3,
    "image_load": 7,
    "create_remote_thread": 8,
    "process_access": 10,
    "file_event": 11,
    "registry_add": 12,
    "registry_delete": 12,
    "registry_set": 13,
    "registry_event": [12, 13, 14],
    "dns_query": 22,
}

SERVICE_CHANNELS = {
    "security": "Security",
    "sysmon": SYSMON,
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "system": "System",
}


def _item(identifier: str, conditions: dict, logsource: LogsourceCondition) -> ProcessingItem:
    return ProcessingItem(
        identifier=identifier,
        transformation=AddConditionTransformation(conditions),
        rule_conditions=[logsource],
    )


@Pipeline
def windows_lab_pipeline() -> ProcessingPipeline:
    items = []
    for category, event_id in SYSMON_CATEGORIES.items():
        items.append(
            _item(
                f"sysmon_{category}",
                {"Channel": SYSMON, "EventID": event_id},
                LogsourceCondition(category=category, product="windows"),
            )
        )
    for service, channel in SERVICE_CHANNELS.items():
        items.append(
            _item(
                f"service_{service}",
                {"Channel": channel},
                LogsourceCondition(service=service, product="windows"),
            )
        )
    return ProcessingPipeline(
        name="Windows lab: Sysmon and Security channels",
        priority=20,
        items=items,
    )
