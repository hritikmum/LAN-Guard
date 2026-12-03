try:
    from ..database import session_scope
    from ..models import AlertRow, DeviceRow, MitigationRow, TrafficPacketRow
    from ..traffic_analyzer import attack_distribution, events_timeline, traffic_timeline
except ImportError:
    from database import session_scope
    from models import AlertRow, DeviceRow, MitigationRow, TrafficPacketRow
    from traffic_analyzer import attack_distribution, events_timeline, traffic_timeline


def get_metrics(capture_engine) -> dict:
    with session_scope() as db:
        packet_count = db.query(TrafficPacketRow).count()
        alerts = db.query(AlertRow).all()
        active_mitigations = db.query(MitigationRow).filter(MitigationRow.status == "active").count()
        devices = db.query(DeviceRow).count()
    severity = {name: 0 for name in ("critical", "high", "medium", "low", "info")}
    for alert in alerts:
        if alert.severity in severity:
            severity[alert.severity] += 1
    return {
        "packets_captured": capture_engine.packets_captured if capture_engine.monitoring else packet_count,
        "packets_per_second": capture_engine.current_packets_per_second(),
        "total_alerts": len(alerts),
        "alerts_by_severity": severity,
        "active_mitigations": active_mitigations,
        "detected_devices": devices,
        "traffic_timeline": traffic_timeline(),
        "events_timeline": events_timeline(),
        "attack_distribution": attack_distribution(),
    }
