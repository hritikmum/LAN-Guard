from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone

try:
    from .database import session_scope
    from .models import AlertRow, DetectionEventRow
except ImportError:
    from database import session_scope
    from models import AlertRow, DetectionEventRow

try:
    from scapy.layers.l2 import STP
except Exception:
    STP = None

ATTACK_TYPES = ("mac_flooding", "arp_spoofing", "rogue_dhcp", "stp_manipulation")


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class DetectionEngine:
    def __init__(self):
        self.enabled = {name: True for name in ATTACK_TYPES}
        self.mac_events: deque[tuple[float, str]] = deque()
        self.mac_config = {"window_seconds": 10, "threshold_unique_macs": 20, "per_port_limit": 10}
        self.arp_config = {
            "gateway_ip": "",
            "gateway_mac": "",
            "conflict_window_seconds": 30,
            "gratuitous_arp_threshold": 5,
        }
        self.dhcp_config = {"authorized_servers": "", "offer_rate_threshold": 10}
        self.stp_config = {
            "expected_root_bridge_id": "",
            "bpdu_rate_threshold": 10,
            "bpdu_guard_ports": "",
        }
        self.ip_mac: dict[str, set[str]] = defaultdict(set)
        self.gateway_changes: list[dict] = []
        self.dhcp_messages: list[dict] = deque(maxlen=500)
        self.unauthorized_dhcp: dict[tuple[str, str], dict] = {}
        self.bpdus: list[dict] = deque(maxlen=500)
        self.root_changes: list[dict] = []
        self.current_root: str | None = None
        self.arp_untrusted_counts: deque[float] = deque()
        self.last_alert: dict[tuple[str, str], float] = {}

    def _cooldown(self, key: tuple[str, str], seconds: float = 30) -> bool:
        now = time.time()
        if now - self.last_alert.get(key, 0) < seconds:
            return False
        self.last_alert[key] = now
        return True

    def _record(self, attack_type: str, severity: str, summary: str, src_mac: str, src_ip: str | None, evidence: list[dict]):
        now = datetime.now(timezone.utc)
        alert_id = f"EVT-{uuid.uuid4().hex[:12].upper()}"
        event_id = f"DET-{uuid.uuid4().hex[:12].upper()}"
        packet_raw = {"synthetic": False}
        with session_scope() as db:
            db.add(AlertRow(
                id=alert_id,
                timestamp=now,
                attack_type=attack_type,
                src_ip=src_ip,
                src_mac=src_mac,
                severity=severity,
                reason=summary,
                status="open",
                evidence=evidence,
                raw=packet_raw,
            ))
            db.add(DetectionEventRow(
                id=event_id,
                timestamp=now,
                attack_type=attack_type,
                severity=severity,
                summary=summary,
                src_mac=src_mac,
                src_ip=src_ip,
                evidence=evidence,
            ))
        return alert_id

    def process(self, packet: dict) -> None:
        now = time.time()
        src_mac = packet["src_mac"]
        src_ip = packet.get("src_ip")
        protocol = packet["protocol"]

        if not self.enabled["mac_flooding"]:
            pass
        else:
            self.mac_events.append((now, src_mac))
            window = max(1, int(self.mac_config["window_seconds"]))
            while self.mac_events and now - self.mac_events[0][0] > window:
                self.mac_events.popleft()
            unique = len({mac for _, mac in self.mac_events})
            threshold = int(self.mac_config["threshold_unique_macs"])
            if unique > threshold and self._cooldown(("mac_flooding", src_mac)):
                evidence = [
                    {"label": "Unique source MACs", "value": str(unique)},
                    {"label": "Threshold", "value": str(threshold)},
                    {"label": "Window", "value": f"{window} seconds"},
                ]
                self._record("mac_flooding", "critical" if unique >= threshold * 2 else "high",
                             f"{unique} unique source MACs observed within {window} seconds",
                             src_mac, src_ip, evidence)

        if protocol == "ARP":
            raw = packet.get("raw_packet")
            op = getattr(raw, "op", None) if raw is not None else None
            psrc = packet.get("src_ip")
            hwdst = packet.get("dst_mac")
            if psrc:
                old = set(self.ip_mac[psrc])
                self.ip_mac[psrc].add(src_mac)
                if len(old) > 0 and src_mac not in old:
                    evidence = [
                        {"label": "IP address", "value": psrc},
                        {"label": "Previously observed MAC", "value": ", ".join(sorted(old))},
                        {"label": "Conflicting MAC", "value": src_mac},
                    ]
                    if self._cooldown(("arp_spoofing", psrc)):
                        self._record("arp_spoofing", "critical" if psrc == self.arp_config.get("gateway_ip") else "high",
                                     f"Conflicting IP-to-MAC mappings detected for {psrc}",
                                     src_mac, psrc, evidence)
                gateway_ip = self.arp_config.get("gateway_ip")
                gateway_mac = self.arp_config.get("gateway_mac")
                if gateway_ip == psrc and gateway_mac and src_mac != gateway_mac:
                    previous = gateway_mac
                    change = {"timestamp": iso(datetime.now(timezone.utc)), "previous_mac": previous, "new_mac": src_mac}
                    self.gateway_changes.append(change)

        if protocol == "DHCP":
            raw = packet.get("raw_packet")
            message_type = None
            server_ip = None
            if raw is not None:
                try:
                    dhcp = raw.getlayer("DHCP")
                    if dhcp:
                        options = dhcp.options
                        for key, value in options:
                            if key == "message-type":
                                message_type = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE",
                                                5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}.get(value)
                            if key == "server_id":
                                server_ip = value
                except Exception:
                    pass
            if message_type in ("OFFER", "ACK") or raw is None:
                if message_type is None:
                    message_type = "OFFER"
                server_ip = server_ip or src_ip
                authorized_text = str(self.dhcp_config.get("authorized_servers") or "")
                authorized_ips = {item.strip() for item in authorized_text.split(",") if item.strip()}
                authorized = not authorized_ips or (server_ip in authorized_ips)
                entry = {"timestamp": iso(datetime.now(timezone.utc)), "type": message_type,
                         "src_mac": src_mac, "server_ip": server_ip, "authorized": authorized}
                self.dhcp_messages.append(entry)
                if not authorized and server_ip:
                    key = (server_ip, src_mac)
                    record = self.unauthorized_dhcp.setdefault(key, {"ip": server_ip, "mac": src_mac,
                                                                       "first_seen": iso(datetime.now(timezone.utc)), "offers": 0})
                    record["offers"] += 1
                    if self._cooldown(("rogue_dhcp", f"{server_ip}:{src_mac}")):
                        evidence = [
                            {"label": "Server IP", "value": server_ip},
                            {"label": "Server MAC", "value": src_mac},
                            {"label": "Approved server IPs", "value": authorized_text or "None configured"},
                        ]
                        self._record("rogue_dhcp", "high", f"Unapproved DHCP server detected at {server_ip}",
                                     src_mac, server_ip, evidence)

        if protocol == "STP":
            raw = packet.get("raw_packet")
            record = None
            if raw is not None:
                stp_layer = None
                if hasattr(raw, "getlayer"):
                    try:
                        stp_layer = raw.getlayer(STP) if STP else None
                    except Exception:
                        stp_layer = None
                elif hasattr(raw, "rootid"):
                    stp_layer = raw
                if stp_layer:
                    root_id = getattr(stp_layer, "rootid", None)
                    bridge_id = getattr(stp_layer, "bridgeid", None)
                    record = {
                        "timestamp": iso(datetime.now(timezone.utc)),
                        "src_mac": src_mac,
                        "root_bridge_id": str(root_id) if root_id is not None else "",
                        "bridge_id": str(bridge_id) if bridge_id is not None else "",
                        "port_id": str(getattr(stp_layer, "portid", "")),
                        "path_cost": int(getattr(stp_layer, "pathcost", 0)),
                        "flags": str(getattr(stp_layer, "flags", "")),
                        "expected": True,
                    }
                    expected = str(self.stp_config.get("expected_root_bridge_id") or "")
                    record["expected"] = not expected or record["root_bridge_id"] == expected
                    self.bpdus.append(record)
                    if not record["expected"]:
                        if self._cooldown(("stp_manipulation", record["root_bridge_id"])):
                            evidence = [
                                {"label": "Advertised root", "value": record["root_bridge_id"]},
                                {"label": "Expected root", "value": expected},
                                {"label": "Source MAC", "value": src_mac},
                            ]
                            self._record("stp_manipulation", "critical",
                                         f"Unexpected STP root bridge {record['root_bridge_id']}",
                                         src_mac, src_ip, evidence)

    def update_config(self, module: str, config: dict) -> bool:
        if module == "mac_flooding":
            self.mac_config.update(config)
        elif module == "arp_spoofing":
            self.arp_config.update(config)
        elif module == "rogue_dhcp":
            self.dhcp_config.update(config)
        elif module == "stp_manipulation":
            self.stp_config.update(config)
        else:
            return False
        return True

    def get_events(self, attack_type: str) -> list[dict]:
        with session_scope() as db:
            rows = db.query(DetectionEventRow).filter(
                DetectionEventRow.attack_type == attack_type
            ).order_by(DetectionEventRow.timestamp.desc()).limit(100).all()
        return [{
            "id": r.id,
            "timestamp": iso(r.timestamp),
            "severity": r.severity,
            "summary": r.summary,
            "src_mac": r.src_mac,
            "src_ip": r.src_ip,
            "evidence": r.evidence or [],
        } for r in rows]

    def status_for(self, attack_type: str) -> str:
        events = self.get_events(attack_type)
        if not self.enabled[attack_type]:
            return "disabled"
        if events and events[0]["severity"] in ("critical", "high"):
            return "triggered"
        if events:
            return "warning"
        return "normal"
