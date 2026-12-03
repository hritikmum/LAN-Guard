from __future__ import annotations

import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy.exc import SQLAlchemyError

try:
    from .database import session_scope
    from .models import DeviceRow, TrafficPacketRow
except ImportError:
    from database import session_scope
    from models import DeviceRow, TrafficPacketRow

try:
    from scapy.all import conf as scapy_conf
    from scapy.all import sniff
    from scapy.layers.l2 import ARP, Ether, STP
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.inet import IP
    SCAPY_AVAILABLE = True
except Exception:
    scapy_conf = None
    sniff = None
    ARP = BOOTP = DHCP = Ether = STP = IP = None
    SCAPY_AVAILABLE = False


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def normal_mac(value: object) -> str:
    try:
        return str(value).lower()
    except Exception:
        return "00:00:00:00:00:00"


class PacketCaptureEngine:
    def __init__(self, packet_callback: Callable[[dict], None] | None = None):
        self.monitoring = False
        self.interface: str | None = None
        self.capture_started_at: datetime | None = None
        self.thread: threading.Thread | None = None
        self.packet_callback = packet_callback
        self.last_error: str | None = None
        self.packets_captured = 0
        self.packet_timestamps: list[float] = []
        self._stop = threading.Event()

    def available_interfaces(self) -> list[dict]:
        if not SCAPY_AVAILABLE or scapy_conf is None:
            return []
        result = []
        for iface in getattr(scapy_conf, "interfaces", []):
            name = getattr(iface, "name", None) or getattr(iface, "description", None)
            description = getattr(iface, "description", None) or str(name or "")
            if name:
                result.append({"name": str(name), "description": str(description)})
        return result

    def start(self, interface: str | None = None) -> dict:
        if self.monitoring:
            return {"started": True, "interface": self.interface, "already_running": True}
        if not SCAPY_AVAILABLE or sniff is None:
            self.last_error = "Scapy is unavailable or could not load packet-layer support."
            raise RuntimeError(self.last_error)
        interfaces = self.available_interfaces()
        selected = interface or (interfaces[0]["name"] if interfaces else None)
        if not selected:
            self.last_error = "No capture interface is available. Install Npcap and verify adapter visibility."
            raise RuntimeError(self.last_error)
        if interface and interface not in {item["name"] for item in interfaces}:
            self.last_error = f"Unknown interface: {interface}"
            raise RuntimeError(self.last_error)

        self.interface = selected
        self.capture_started_at = datetime.now(timezone.utc)
        self._stop.clear()
        self.monitoring = True
        self.last_error = None
        self.thread = threading.Thread(
            target=self._capture_loop,
            args=(selected,),
            name="layerguard-packet-capture",
            daemon=True,
        )
        self.thread.start()
        return {"started": True, "interface": selected, "already_running": False}

    def stop(self) -> dict:
        self._stop.set()
        self.monitoring = False
        return {"started": False, "interface": self.interface}

    def _capture_loop(self, interface: str) -> None:
        try:
            sniff(iface=interface, prn=self._process_packet, store=False, stop_filter=lambda _packet: self._stop.is_set())
        except Exception as exc:
            self.last_error = f"Packet capture stopped: {type(exc).__name__}: {exc}"
        finally:
            self.monitoring = False

    def _process_packet(self, packet) -> None:
        now = datetime.now(timezone.utc)
        src_mac = normal_mac(packet.src) if hasattr(packet, "src") else "00:00:00:00:00:00"
        dst_mac = normal_mac(packet.dst) if hasattr(packet, "dst") else "ff:ff:ff:ff:ff:ff"
        src_ip = getattr(packet, "psrc", None)
        dst_ip = getattr(packet, "pdst", None)
        if IP is not None and packet.haslayer(IP):
            ip_layer = packet.getlayer(IP)
            src_ip = getattr(ip_layer, "src", None) or src_ip
            dst_ip = getattr(ip_layer, "dst", None) or dst_ip

        protocol = "OTHER"
        if ARP is not None and packet.haslayer(ARP):
            protocol = "ARP"
        elif DHCP is not None and packet.haslayer(DHCP):
            protocol = "DHCP"
        elif BOOTP is not None and packet.haslayer(BOOTP):
            protocol = "DHCP"
        elif STP is not None and packet.haslayer(STP):
            protocol = "STP"
        elif IP is not None and packet.haslayer(IP):
            ip_layer = packet.getlayer(IP)
            protocol = str(getattr(ip_layer, "proto", "IP"))
            protocol = {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(protocol, "IP")

        vlan = None
        dot1q = getattr(packet, "dot1q", None)
        if Ether is not None and packet.haslayer(Ether):
            ether_layer = packet.getlayer(Ether)
            if hasattr(ether_layer, "type") and dot1q is not None:
                try:
                    vlan = int(packet.getlayer(dot1q).vlan)
                except Exception:
                    vlan = None

        size = int(len(packet))
        packet_id = str(uuid.uuid4())
        row = TrafficPacketRow(
            id=packet_id,
            timestamp=now,
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=str(src_ip) if src_ip else None,
            dst_ip=str(dst_ip) if dst_ip else None,
            protocol=protocol,
            size=size,
            vlan=vlan,
            classification="normal",
        )
        try:
            with session_scope() as db:
                db.merge(row)
                device = db.get(DeviceRow, src_mac)
                if not device:
                    device = DeviceRow(mac=src_mac, ip=str(src_ip) if src_ip else None, first_seen=now, last_seen=now, packets=1)
                    db.add(device)
                else:
                    if src_ip:
                        device.ip = str(src_ip)
                    device.last_seen = now
                    device.packets = (device.packets or 0) + 1
        except SQLAlchemyError:
            pass

        self.packets_captured += 1
        stamp = time.time()
        self.packet_timestamps = [x for x in self.packet_timestamps if stamp - x <= 60]
        self.packet_timestamps.append(stamp)
        metadata = {
            "id": packet_id,
            "timestamp": iso(now),
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "src_ip": str(src_ip) if src_ip else None,
            "dst_ip": str(dst_ip) if dst_ip else None,
            "protocol": protocol,
            "size": size,
            "vlan": vlan,
            "classification": "normal",
            "raw_packet": packet,
        }
        if self.packet_callback:
            try:
                self.packet_callback(metadata)
            except Exception:
                pass

    def current_packets_per_second(self) -> int:
        stamp = time.time()
        recent = [x for x in self.packet_timestamps if stamp - x <= 1]
        self.packet_timestamps = [x for x in self.packet_timestamps if stamp - x <= 60]
        return len(recent)
