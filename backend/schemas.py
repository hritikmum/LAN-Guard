from typing import Literal
from pydantic import BaseModel, Field

AttackType = Literal["mac_flooding", "arp_spoofing", "rogue_dhcp", "stp_manipulation"]
Severity = Literal["critical", "high", "medium", "low", "info"]


class SystemStatus(BaseModel):
    monitoring: bool
    interface: str | None
    capture_started_at: str | None
    uptime_seconds: int
    backend_version: str
    isolated_test_network: bool
    websocket_available: bool = False


class TrafficPacket(BaseModel):
    id: str
    timestamp: str
    src_mac: str
    dst_mac: str
    src_ip: str | None
    dst_ip: str | None
    protocol: str
    size: int
    vlan: int | None
    classification: Literal["normal", "suspicious", "malicious"]


class EvidenceItem(BaseModel):
    label: str
    value: str


class SecurityAlert(BaseModel):
    id: str
    timestamp: str
    attack_type: AttackType
    src_ip: str | None
    src_mac: str
    severity: Severity
    reason: str
    status: Literal["open", "acknowledged", "mitigated", "resolved", "false_positive"]
    evidence: list[EvidenceItem]
    raw: dict | None = None


class MitigationHistoryEntry(BaseModel):
    timestamp: str
    event: str
    message: str


class Mitigation(BaseModel):
    id: str
    alert_id: str | None
    target_ip: str | None
    target_mac: str
    attack_type: AttackType
    evidence: str
    action: Literal["block_mac", "block_ip", "shutdown_port", "static_arp", "block_dhcp_server", "enable_bpdu_guard"]
    status: Literal["pending", "active", "failed", "removing", "removed", "not_executed"]
    requested_at: str
    confirmed_at: str | None
    result: Literal["success", "failure", "unconfirmed"]
    result_message: str
    executed_by_backend: bool
    history: list[MitigationHistoryEntry]


class MitigationRequest(BaseModel):
    alert_id: str | None = None
    target_ip: str | None = None
    target_mac: str = Field(min_length=17, max_length=17)
    attack_type: AttackType
    action: Literal["block_mac", "block_ip", "shutdown_port", "static_arp", "block_dhcp_server", "enable_bpdu_guard"]
    evidence: str = ""
