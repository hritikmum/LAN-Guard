from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship

try:
    from .database import Base
except ImportError:
    from database import Base


def utcnow():
    return datetime.now(timezone.utc)


class TrafficPacketRow(Base):
    __tablename__ = "traffic_packets"
    id = Column(String, primary_key=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    src_mac = Column(String, nullable=False)
    dst_mac = Column(String, nullable=False)
    src_ip = Column(String, nullable=True)
    dst_ip = Column(String, nullable=True)
    protocol = Column(String, nullable=False)
    size = Column(Integer, nullable=False)
    vlan = Column(Integer, nullable=True)
    classification = Column(String, nullable=False, default="normal")


class DeviceRow(Base):
    __tablename__ = "devices"
    mac = Column(String, primary_key=True)
    ip = Column(String, nullable=True)
    vendor = Column(String, nullable=True)
    vlan = Column(Integer, nullable=True)
    first_seen = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    packets = Column(Integer, nullable=False, default=0)
    flagged = Column(Boolean, nullable=False, default=False)


class AlertRow(Base):
    __tablename__ = "alerts"
    id = Column(String, primary_key=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    attack_type = Column(String, nullable=False)
    src_ip = Column(String, nullable=True)
    src_mac = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    reason = Column(Text, nullable=False)
    status = Column(String, nullable=False, default="open")
    evidence = Column(JSON, nullable=False, default=list)
    raw = Column(JSON, nullable=True)


class DetectionEventRow(Base):
    __tablename__ = "detection_events"
    id = Column(String, primary_key=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    attack_type = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    summary = Column(Text, nullable=False)
    src_mac = Column(String, nullable=False)
    src_ip = Column(String, nullable=True)
    evidence = Column(JSON, nullable=False, default=list)


class MitigationRow(Base):
    __tablename__ = "mitigations"
    id = Column(String, primary_key=True)
    alert_id = Column(String, nullable=True)
    target_ip = Column(String, nullable=True)
    target_mac = Column(String, nullable=False)
    attack_type = Column(String, nullable=False)
    evidence = Column(Text, nullable=False, default="")
    action = Column(String, nullable=False)
    status = Column(String, nullable=False, default="pending")
    requested_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    confirmed_at = Column(DateTime(timezone=True), nullable=True)
    result = Column(String, nullable=False, default="unconfirmed")
    result_message = Column(Text, nullable=False, default="")
    executed_by_backend = Column(Boolean, nullable=False, default=False)
    history = relationship("MitigationHistoryRow", back_populates="mitigation", cascade="all, delete-orphan")


class MitigationHistoryRow(Base):
    __tablename__ = "mitigation_history"
    id = Column(Integer, primary_key=True, autoincrement=True)
    mitigation_id = Column(String, ForeignKey("mitigations.id"), nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    event = Column(String, nullable=False)
    message = Column(Text, nullable=False)
    mitigation = relationship("MitigationRow", back_populates="history")


class ExperimentRow(Base):
    __tablename__ = "experiments"
    id = Column(String, primary_key=True)
    name = Column(String, nullable=False)
    category = Column(String, nullable=False)
    phase = Column(String, nullable=False)
    status = Column(String, nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    ended_at = Column(DateTime(timezone=True), nullable=True)
    duration_seconds = Column(Integer, nullable=False)
    progress = Column(Integer, nullable=False, default=0)
    events_captured = Column(Integer, nullable=False, default=0)
    isolated_network_confirmed = Column(Boolean, nullable=False)
    notes = Column(Text, nullable=True)
    metrics = Column(JSON, nullable=True)
    detection_summary = Column(JSON, nullable=True)
    mitigation_summary = Column(JSON, nullable=True)


class ConfigurationRow(Base):
    __tablename__ = "configuration"
    key = Column(String, primary_key=True)
    value = Column(JSON, nullable=False)
