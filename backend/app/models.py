import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


class TargetHost(Base):
    __tablename__ = "target_hosts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    os_name: Mapped[str] = mapped_column(String(100), default="")
    os_version: Mapped[str] = mapped_column(String(100), default="")
    status: Mapped[str] = mapped_column(String(50), default="DISCOVERED")
    last_scanned: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    auth_successful: Mapped[bool] = mapped_column(Boolean, default=False)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(50), nullable=False)
    pkg_name: Mapped[str] = mapped_column(String(255), nullable=False)
    installed_version: Mapped[str] = mapped_column(String(100), nullable=False)
    fixed_version: Mapped[str] = mapped_column(String(100), default="")
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    is_zero_day: Mapped[bool] = mapped_column(Boolean, default=False)
    published_date: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class HostVulnerability(Base):
    __tablename__ = "host_vulnerabilities"
    __table_args__ = (UniqueConstraint("host_id", "vulnerability_id", name="uq_host_vuln"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("target_hosts.id", ondelete="CASCADE"))
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"))
    detected_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    is_patched: Mapped[bool] = mapped_column(Boolean, default=False)
    patched_at: Mapped[datetime.datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class ScanLog(Base):
    __tablename__ = "scan_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int | None] = mapped_column(ForeignKey("target_hosts.id"), default=None)
    scan_timestamp: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    scan_output_json: Mapped[dict | None] = mapped_column(JSONB, default=None)
    status: Mapped[str] = mapped_column(String(50), default="")
