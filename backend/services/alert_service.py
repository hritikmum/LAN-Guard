from datetime import datetime, timezone
try:
    from ..database import session_scope
    from ..models import AlertRow
except ImportError:
    from database import session_scope
    from models import AlertRow


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def get_alerts() -> list[dict]:
    with session_scope() as db:
        rows = db.query(AlertRow).order_by(AlertRow.timestamp.desc()).all()
    return [{
        "id": r.id,
        "timestamp": iso(r.timestamp),
        "attack_type": r.attack_type,
        "src_ip": r.src_ip,
        "src_mac": r.src_mac,
        "severity": r.severity,
        "reason": r.reason,
        "status": r.status,
        "evidence": r.evidence or [],
        "raw": r.raw,
    } for r in rows]
