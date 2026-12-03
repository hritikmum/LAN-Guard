import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from mitigation import MitigationService


def test_mitigation_defaults_to_unexecuted():
    service = MitigationService(simulation_only=True)
    result = service.create({
        "target_mac": "08:00:27:ab:cd:66",
        "target_ip": "192.0.2.10",
        "attack_type": "arp_spoofing",
        "action": "block_mac",
        "evidence": "Synthetic",
    })
    assert result["status"] == "not_executed"
    assert result["executed_by_backend"] is False


def test_mitigation_is_persisted_and_removed():
    service = MitigationService(simulation_only=True)
    result = service.create({
        "target_mac": "08:00:27:ab:cd:66",
        "target_ip": None,
        "attack_type": "rogue_dhcp",
        "action": "block_dhcp_server",
        "evidence": "Synthetic",
    })
    removed = service.remove(result["id"])
    assert removed is not None
    assert len(removed["history"]) >= 2
