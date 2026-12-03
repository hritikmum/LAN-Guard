from datetime import datetime, timezone
try:
    from ..database import session_scope
    from ..models import TrafficPacketRow
except ImportError:
    from database import session_scope
    from models import TrafficPacketRow


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def get_traffic(limit: int = 500) -> list[dict]:
    limit = max(1, min(limit, 5000))
    with session_scope() as db:
        rows = db.query(TrafficPacketRow).order_by(TrafficPacketRow.timestamp.desc()).limit(limit).all()
    return [{
        "id": r.id,
        "timestamp": iso(r.timestamp),
        "src_mac": r.src_mac,
        "dst_mac": r.dst_mac,
        "src_ip": r.src_ip,
        "dst_ip": r.dst_ip,
        "protocol": r.protocol,
        "size": r.size,
        "vlan": r.vlan,
        "classification": r.classification,
    } for r in rows]
