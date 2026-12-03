from collections import defaultdict
from datetime import datetime, timedelta, timezone

try:
    from .database import session_scope
    from .models import AlertRow, TrafficPacketRow
except ImportError:
    from database import session_scope
    from models import AlertRow, TrafficPacketRow


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def traffic_timeline(minutes: int = 30) -> list[dict]:
    now = datetime.now(timezone.utc)
    buckets = defaultdict(lambda: {"packets": 0, "bytes": 0})
    with session_scope() as db:
        start = now - timedelta(minutes=minutes)
        rows = db.query(TrafficPacketRow).filter(TrafficPacketRow.timestamp >= start).all()
        for row in rows:
            stamp = row.timestamp
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            bucket = stamp.replace(second=0, microsecond=0)
            buckets[bucket]["packets"] += 1
            buckets[bucket]["bytes"] += row.size
    return [
        {"timestamp": iso(now - timedelta(minutes=minutes - i)), "packets": buckets[(now - timedelta(minutes=minutes - i)).replace(second=0, microsecond=0)].get("packets", 0),
         "bytes": buckets[(now - timedelta(minutes=minutes - i)).replace(second=0, microsecond=0)].get("bytes", 0)}
        for i in range(minutes)
    ]


def events_timeline(buckets: int = 12) -> list[dict]:
    now = datetime.now(timezone.utc)
    result = []
    with session_scope() as db:
        for i in range(buckets):
            end = now - timedelta(minutes=(buckets - i - 1) * 30)
            start = end - timedelta(minutes=30)
            rows = db.query(AlertRow).filter(AlertRow.timestamp >= start, AlertRow.timestamp < end).all()
            counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for row in rows:
                if row.severity in counts:
                    counts[row.severity] += 1
            result.append({"timestamp": iso(end), **counts})
    return result


def attack_distribution() -> list[dict]:
    names = ("mac_flooding", "arp_spoofing", "rogue_dhcp", "stp_manipulation")
    with session_scope() as db:
        return [
            {"attack_type": name, "count": db.query(AlertRow).filter(AlertRow.attack_type == name).count()}
            for name in names
        ]
