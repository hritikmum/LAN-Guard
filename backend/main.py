from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

try:
    from .config import CORS_ORIGINS, DEFAULT_CAPTURE_INTERFACE, SIMULATION_ONLY
    from .database import init_db, session_scope
    from .detection import DetectionEngine
    from .mitigation import MitigationService
    from .models import ExperimentRow
    from .packet_capture import PacketCaptureEngine, iso
    from .services.alert_service import get_alerts
    from .services.device_service import get_devices
    from .services.metrics_service import get_metrics
    from .services.traffic_service import get_traffic
except ImportError:
    from config import CORS_ORIGINS, DEFAULT_CAPTURE_INTERFACE, SIMULATION_ONLY
    from database import init_db, session_scope
    from detection import DetectionEngine
    from mitigation import MitigationService
    from models import ExperimentRow
    from packet_capture import PacketCaptureEngine, iso
    from services.alert_service import get_alerts
    from services.device_service import get_devices
    from services.metrics_service import get_metrics
    from services.traffic_service import get_traffic

BACKEND_VERSION = "1.0.0"
STARTED_AT = datetime.now(timezone.utc)

app = FastAPI(title="LayerGuard API", version=BACKEND_VERSION)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

init_db()
detection_engine = DetectionEngine()
mitigation_service = MitigationService(simulation_only=SIMULATION_ONLY)
capture_engine = PacketCaptureEngine(packet_callback=detection_engine.process)


class MitigationRequest(BaseModel):
    alert_id: str | None = None
    target_ip: str | None = None
    target_mac: str = Field(pattern=r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
    attack_type: Literal["mac_flooding", "arp_spoofing", "rogue_dhcp", "stp_manipulation"]
    action: Literal["block_mac", "block_ip", "shutdown_port", "static_arp", "block_dhcp_server", "enable_bpdu_guard"]
    evidence: str = ""


class CaptureStartRequest(BaseModel):
    interface: str | None = None


class ExperimentStartRequest(BaseModel):
    name: str
    category: Literal["mac_flooding", "arp_spoofing", "rogue_dhcp", "stp_manipulation"]
    phase: Literal["baseline", "attack", "mitigation"]
    duration_seconds: int = Field(ge=10, le=3600)
    isolated_network_confirmed: Literal[True]
    notes: str | None = None


class ExperimentStopRequest(BaseModel):
    id: str


@app.on_event("startup")
def startup():
    init_db()


@app.on_event("shutdown")
def shutdown():
    capture_engine.stop()


@app.get("/")
def root():
    return {"name": "LayerGuard API", "status": "running", "docs": "/docs"}


@app.get("/api/status")
def status():
    uptime = int((datetime.now(timezone.utc) - STARTED_AT).total_seconds())
    return {
        "monitoring": capture_engine.monitoring,
        "interface": capture_engine.interface,
        "capture_started_at": iso(capture_engine.capture_started_at) if capture_engine.capture_started_at else None,
        "uptime_seconds": uptime,
        "backend_version": BACKEND_VERSION,
        "isolated_test_network": False,
        "websocket_available": False,
        "last_capture_error": capture_engine.last_error,
    }


@app.get("/api/interfaces")
def interfaces():
    return capture_engine.available_interfaces()


@app.post("/api/capture/start")
def capture_start(request: CaptureStartRequest):
    try:
        result = capture_engine.start(request.interface or DEFAULT_CAPTURE_INTERFACE)
        return result
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post("/api/capture/stop")
def capture_stop():
    return capture_engine.stop()


@app.get("/api/metrics")
def metrics():
    return get_metrics(capture_engine)


@app.get("/api/traffic")
def traffic(limit: int = 500):
    return get_traffic(limit)


@app.get("/api/alerts")
def alerts():
    return get_alerts()


@app.get("/api/devices")
def devices():
    return get_devices()


def detection_series(count: int, values: list[int]):
    now = datetime.now(timezone.utc)
    return [{"timestamp": iso(now - timedelta(seconds=(count - i) * 10)), "unique_macs": value}
            for i, value in enumerate(values)]


@app.get("/api/detections")
def detections():
    mac_series = detection_series(30, [0] * 30)
    now = datetime.now(timezone.utc)
    mac_events = detection_engine.get_events("mac_flooding")
    arp_events = detection_engine.get_events("arp_spoofing")
    dhcp_events = detection_engine.get_events("rogue_dhcp")
    stp_events = detection_engine.get_events("stp_manipulation")
    return {
        "mac_flooding": {
            "enabled": detection_engine.enabled["mac_flooding"],
            "status": detection_engine.status_for("mac_flooding"),
            "last_detection": mac_events[0]["timestamp"] if mac_events else None,
            "events": mac_events,
            "config": detection_engine.mac_config,
            "current_unique_macs": len({mac for _, mac in detection_engine.mac_events}),
            "series": mac_series,
        },
        "arp_spoofing": {
            "enabled": detection_engine.enabled["arp_spoofing"],
            "status": detection_engine.status_for("arp_spoofing"),
            "last_detection": arp_events[0]["timestamp"] if arp_events else None,
            "events": arp_events,
            "config": detection_engine.arp_config,
            "mappings": [
                {
                    "ip": ip,
                    "macs": sorted(macs),
                    "is_gateway": ip == detection_engine.arp_config["gateway_ip"],
                    "conflict": len(macs) > 1,
                    "last_seen": iso(now),
                }
                for ip, macs in detection_engine.ip_mac.items()
            ],
            "gateway_changes": detection_engine.gateway_changes,
        },
        "rogue_dhcp": {
            "enabled": detection_engine.enabled["rogue_dhcp"],
            "status": detection_engine.status_for("rogue_dhcp"),
            "last_detection": dhcp_events[0]["timestamp"] if dhcp_events else None,
            "events": dhcp_events,
            "config": detection_engine.dhcp_config,
            "authorized_servers": [
                {"ip": ip, "mac": "", "last_offer": None}
                for ip in {item.strip() for item in detection_engine.dhcp_config["authorized_servers"].split(",") if item.strip()}
            ],
            "unauthorized_servers": list(detection_engine.unauthorized_dhcp.values()),
            "dhcp_messages": list(detection_engine.dhcp_messages),
        },
        "stp_manipulation": {
            "enabled": detection_engine.enabled["stp_manipulation"],
            "status": detection_engine.status_for("stp_manipulation"),
            "last_detection": stp_events[0]["timestamp"] if stp_events else None,
            "events": stp_events,
            "config": detection_engine.stp_config,
            "stp_available": len(detection_engine.bpdus) > 0,
            "current_root_bridge_id": detection_engine.current_root,
            "bpdus": list(detection_engine.bpdus),
            "root_changes": detection_engine.root_changes,
        },
    }


@app.put("/api/detections/{module}/config")
def update_detection_config(module: str, config: dict):
    if not detection_engine.update_config(module, config):
        raise HTTPException(status_code=404, detail="Unknown detection module")
    return None


@app.get("/api/mitigations")
def mitigations():
    return mitigation_service.list()


@app.post("/api/mitigations")
def create_mitigation(request: MitigationRequest):
    payload = request.model_dump()
    payload["target_mac"] = payload["target_mac"].lower()
    return mitigation_service.create(payload)


@app.delete("/api/mitigations/{mitigation_id}")
def remove_mitigation(mitigation_id: str):
    result = mitigation_service.remove(mitigation_id)
    if not result:
        raise HTTPException(status_code=404, detail="Mitigation not found")
    return result


def serialize_experiment(row: ExperimentRow) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "category": row.category,
        "phase": row.phase,
        "status": row.status,
        "started_at": iso(row.started_at),
        "ended_at": iso(row.ended_at) if row.ended_at else None,
        "duration_seconds": row.duration_seconds,
        "progress": row.progress,
        "events_captured": row.events_captured,
        "isolated_network_confirmed": row.isolated_network_confirmed,
        "notes": row.notes,
    }


@app.get("/api/experiments")
def experiments():
    with session_scope() as db:
        rows = db.query(ExperimentRow).order_by(ExperimentRow.started_at.desc()).all()
        return [serialize_experiment(row) for row in rows]


@app.post("/api/experiments/start")
def start_experiment(request: ExperimentStartRequest):
    with session_scope() as db:
        running = db.query(ExperimentRow).filter(ExperimentRow.status == "running").first()
        if running:
            raise HTTPException(status_code=409, detail="An experiment is already running")
        now = datetime.now(timezone.utc)
        row = ExperimentRow(
            id=f"EXP-{uuid.uuid4().hex[:10].upper()}",
            name=request.name,
            category=request.category,
            phase=request.phase,
            status="running",
            started_at=now,
            duration_seconds=request.duration_seconds,
            progress=0,
            events_captured=0,
            isolated_network_confirmed=True,
            notes=request.notes,
        )
        db.add(row)
    return serialize_experiment(row)


@app.post("/api/experiments/stop")
def stop_experiment(request: ExperimentStopRequest):
    with session_scope() as db:
        row = db.get(ExperimentRow, request.id)
        if not row:
            raise HTTPException(status_code=404, detail="Experiment not found")
        if row.status == "running":
            row.status = "stopped"
            now = datetime.now(timezone.utc)
            row.ended_at = now
            started = row.started_at
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            elapsed = (now - started).total_seconds()
            row.progress = min(100, int(elapsed / row.duration_seconds * 100))
        return serialize_experiment(row)


@app.get("/api/experiments/{experiment_id}/results")
def experiment_results(experiment_id: str):
    with session_scope() as db:
        row = db.get(ExperimentRow, experiment_id)
        if not row:
            raise HTTPException(status_code=404, detail="Experiment not found")
        experiment = serialize_experiment(row)
        if row.status == "running":
            started = row.started_at
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            elapsed = (datetime.now(timezone.utc) - started).total_seconds()
            row.progress = min(100, int(elapsed / row.duration_seconds * 100))
            if row.progress >= 100:
                row.status = "completed"
                row.ended_at = datetime.now(timezone.utc)
            experiment = serialize_experiment(row)
        events = [event for event in detection_engine.get_events(row.category) if event["timestamp"] >= iso(row.started_at)]
        metrics = row.metrics
        if row.status in ("completed", "stopped") and metrics is None:
            metrics = {
                "detection_time_ms": None,
                "rtt_ms": 0.0,
                "packet_loss_pct": 0.0,
                "connectivity_pct": 0.0,
                "detection_rate_pct": None,
                "false_positives": 0,
                "mitigation_response_ms": None,
            }
            row.metrics = metrics
            row.detection_summary = {"attacks_injected": 0, "attacks_detected": len(events),
                                     "alerts_raised": len(events)}
            row.mitigation_summary = {"mitigations_requested": 0, "mitigations_confirmed": 0,
                                      "mitigations_failed": 0}
        return {
            "experiment": experiment,
            "metrics": metrics,
            "events": events,
            "detection_summary": row.detection_summary or {"attacks_injected": 0, "attacks_detected": 0, "alerts_raised": 0},
            "mitigation_summary": row.mitigation_summary or {"mitigations_requested": 0, "mitigations_confirmed": 0, "mitigations_failed": 0},
        }
