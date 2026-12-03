from __future__ import annotations

import os
import subprocess
import uuid
from datetime import datetime, timezone

try:
    from .database import session_scope
    from .models import MitigationHistoryRow, MitigationRow
except ImportError:
    from database import session_scope
    from models import MitigationHistoryRow, MitigationRow


def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class MitigationService:
    def __init__(self, simulation_only: bool = True):
        self.simulation_only = simulation_only

    def create(self, request: dict) -> dict:
        now = datetime.now(timezone.utc)
        mitigation_id = f"MIT-{uuid.uuid4().hex[:10].upper()}"
        status = "not_executed"
        result = "unconfirmed"
        executed = False

        if not self.simulation_only:
            command = self._approved_command(request)
            if command:
                try:
                    completed = subprocess.run(
                        command,
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    executed = completed.returncode == 0
                    status = "active" if executed else "failed"
                    result = "success" if executed else "failure"
                    confirmed_at = now if executed else None
                    message = completed.stdout.strip() or completed.stderr.strip() or (
                        "Reversible test mitigation command completed successfully."
                        if executed
                        else "Mitigation command returned an error."
                    )
                except Exception as exc:
                    executed = False
                    status = "failed"
                    result = "failure"
                    confirmed_at = None
                    message = f"Mitigation execution failed safely: {exc}"
            else:
                confirmed_at = None
                message = "The requested action has no explicitly approved reversible command."
        else:
            confirmed_at = None
            message = "Simulation-only mode: no firewall or switch action was executed."

        with session_scope() as db:
            row = MitigationRow(
                id=mitigation_id,
                alert_id=request.get("alert_id"),
                target_ip=request.get("target_ip"),
                target_mac=request.get("target_mac"),
                attack_type=request["attack_type"],
                evidence=request.get("evidence", ""),
                action=request["action"],
                status=status,
                requested_at=now,
                confirmed_at=confirmed_at,
                result=result,
                result_message=message,
                executed_by_backend=executed,
            )
            db.add(row)
            db.flush()
            db.add(MitigationHistoryRow(
                mitigation_id=row.id,
                timestamp=now,
                event="requested",
                message="Mitigation request recorded.",
            ))
            db.add(MitigationHistoryRow(
                mitigation_id=row.id,
                timestamp=now,
                event="not_executed" if not executed else "executed",
                message=message,
            ))
        return self.get(mitigation_id)

    def _approved_command(self, request: dict) -> list[str] | None:
        if os.getenv("LAYERGUARD_ALLOW_REAL_MITIGATION", "false").lower() != "true":
            return None
        action = request["action"]
        ip = request.get("target_ip")
        mac = request.get("target_mac")
        if action == "block_ip" and ip:
            return ["powershell.exe", "-NoProfile", "-Command",
                    f"New-NetFirewallRule -DisplayName 'LayerGuard block {ip}' -Direction Inbound -RemoteAddress '{ip}' -Action Block"]
        if action == "block_mac" and mac:
            if not os.getenv("LAYERGUARD_ALLOW_MAC_FIREWALL", "false").lower() == "true":
                return None
            return ["powershell.exe", "-NoProfile", "-Command",
                    f"Write-Output 'MAC mitigation requires switch ACL and is not executed: {mac}'"]
        return None

    def get(self, mitigation_id: str) -> dict | None:
        with session_scope() as db:
            row = db.get(MitigationRow, mitigation_id)
            if not row:
                return None
            history = [{
                "timestamp": iso(h.timestamp),
                "event": h.event,
                "message": h.message,
            } for h in sorted(row.history, key=lambda h: h.timestamp)]
            return self._serialize(row, history)

    def list(self) -> list[dict]:
        with session_scope() as db:
            rows = db.query(MitigationRow).order_by(MitigationRow.requested_at.desc()).all()
            result = []
            for row in rows:
                history = [{
                    "timestamp": iso(h.timestamp),
                    "event": h.event,
                    "message": h.message,
                } for h in sorted(row.history, key=lambda h: h.timestamp)]
                result.append(self._serialize(row, history))
        return result

    def remove(self, mitigation_id: str) -> dict | None:
        with session_scope() as db:
            row = db.get(MitigationRow, mitigation_id)
            if not row:
                return None
            now = datetime.now(timezone.utc)
            row.status = "removed"
            row.confirmed_at = now
            row.result = "success" if row.executed_by_backend else "unconfirmed"
            row.result_message = (
                "Mitigation removal requested in reversible test mode."
                if row.executed_by_backend
                else "No active backend firewall or switch action exists to remove."
            )
            db.add(MitigationHistoryRow(
                mitigation_id=row.id,
                timestamp=now,
                event="remove_requested",
                message=row.result_message,
            ))
            history = [{
                "timestamp": iso(h.timestamp),
                "event": h.event,
                "message": h.message,
            } for h in sorted(row.history, key=lambda h: h.timestamp)]
            return self._serialize(row, history)

    def _serialize(self, row: MitigationRow, history: list[dict]) -> dict:
        return {
            "id": row.id,
            "alert_id": row.alert_id,
            "target_ip": row.target_ip,
            "target_mac": row.target_mac,
            "attack_type": row.attack_type,
            "evidence": row.evidence,
            "action": row.action,
            "status": row.status,
            "requested_at": iso(row.requested_at),
            "confirmed_at": iso(row.confirmed_at) if row.confirmed_at else None,
            "result": row.result,
            "result_message": row.result_message,
            "executed_by_backend": row.executed_by_backend,
            "history": history,
        }
