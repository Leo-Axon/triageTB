from __future__ import annotations

from ..config import Settings
from .base import Connector
from .demo import demo_connectors
from .homer import HomerConnector, load_hosts

# Not yet ported to the portal. Shown in the UI so nobody mistakes "not connected" for "checked and clear".
PLANNED = [
    {"id": "voipmonitor", "label": "VoIPMonitor (media/RTP)", "status": "not_checked — integration pending"},
    {"id": "cloudwatch", "label": "AWS CloudWatch Logs", "status": "not_checked — integration pending"},
    {"id": "ccs_db_live", "label": "CCS database (live)", "status": "not_checked — integration pending"},
    {"id": "sbc_live", "label": "AudioCodes SBC (live INI)", "status": "not_checked — integration pending"},
    {"id": "ovoc", "label": "OVOC (SBC session traces)", "status": "manual — no API access"},
    {"id": "jira", "label": "Jira / Confluence", "status": "not_checked — integration pending"},
]


def build_connectors(settings: Settings) -> dict[str, Connector]:
    conns = demo_connectors() if not settings.live else [HomerConnector(load_hosts(settings.hosts_file))]
    return {c.id: c for c in conns}
