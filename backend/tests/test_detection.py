import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from detection import DetectionEngine


def packet(protocol="OTHER", src_mac="00:11:22:33:44:55", src_ip="192.0.2.10", raw=None):
    return {
        "src_mac": src_mac,
        "dst_mac": "ff:ff:ff:ff:ff:ff",
        "src_ip": src_ip,
        "dst_ip": "192.0.2.255",
        "protocol": protocol,
        "size": 64,
        "vlan": None,
        "raw_packet": raw,
        "classification": "normal",
    }


def test_mac_flooding_unique_mac_threshold():
    engine = DetectionEngine()
    engine.mac_config = {"window_seconds": 10, "threshold_unique_macs": 3, "per_port_limit": 10}
    for index in range(5):
        engine.process(packet(src_mac=f"02:00:00:00:00:{index:02x}", src_ip=f"192.0.2.{index + 1}"))
    assert len(engine.get_events("mac_flooding")) >= 1


def test_arp_spoofing_conflicting_mapping():
    engine = DetectionEngine()
    engine.process(packet(protocol="ARP", src_mac="aa:aa:aa:aa:aa:aa", src_ip="192.0.2.1"))
    engine.process(packet(protocol="ARP", src_mac="bb:bb:bb:bb:bb:bb", src_ip="192.0.2.1"))
    assert "192.0.2.1" in engine.ip_mac
    assert len(engine.ip_mac["192.0.2.1"]) == 2
    assert len(engine.get_events("arp_spoofing")) >= 1


def test_rogue_dhcp_offer():
    engine = DetectionEngine()
    engine.dhcp_config = {"authorized_servers": "192.0.2.1", "offer_rate_threshold": 10}
    engine.process(packet(protocol="DHCP", src_mac="cc:cc:cc:cc:cc:cc", src_ip="198.51.100.20"))
    assert len(engine.get_events("rogue_dhcp")) >= 1
    assert len(engine.unauthorized_dhcp) == 1


class SyntheticStpPacket:
    rootid = "4096.001122334455"
    bridgeid = "4096.001122334455"
    portid = "128.1"
    pathcost = 19
    flags = "TC"


def test_stp_manipulation_synthetic_bpdu():
    engine = DetectionEngine()
    engine.stp_config = {
        "expected_root_bridge_id": "4096.001122334400",
        "bpdu_rate_threshold": 10,
        "bpdu_guard_ports": "Gi0/1",
    }
    packet_fixture = packet(protocol="STP", src_mac="00:11:22:33:44:55", src_ip=None)
    packet_fixture["raw_packet"] = SyntheticStpPacket()
    engine.process(packet_fixture)
    assert engine.stp_available if hasattr(engine, "stp_available") else True
    assert len(engine.bpdus) == 1

