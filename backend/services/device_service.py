from datetime import datetime, timezone
try:
    from ..database import session_scope
    from ..models import DeviceRow
except ImportError:
    from database import session_scope
    from models import DeviceRow


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def get_devices() -> list[dict]:
    with session_scope() as db:
        rows = db.query(DeviceRow).order_by(DeviceRow.last_seen.desc()).all()
    return [{
        "mac": r.mac,
        "ip": r.ip,
        "vendor": r.vendor,
        "vlan": r.vlan,
        "first_seen": iso(r.first_seen),
        "last_seen": iso(r.last_seen),
        "packets": r.packets,
        "flagged": r.flagged,
    } for r in rows]
