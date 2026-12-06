import os


def _csv(name, default):
    return [x.strip() for x in os.environ.get(name, default).split(",") if x.strip()]


CIDR_TARGETS = _csv("CIDR_TARGETS", "10.250.10.0/24,10.30.10.0/24,172.16.2.0/24,172.40.10.0/24,10.247.0.0/16")
SSH_USER = os.environ.get("SSH_USER", "root")
SSH_PASSWORDS = _csv("SSH_PASSWORDS", "Eqlhlpg4,3nt31321.J3ldr3s,n0l4c0mp4rt0c0nn4d13$$,Killua.001")
NMAP_ARGS = os.environ.get("NMAP_ARGS", "-n -sn -PE -T4")
SCAN_INTERVAL_HOURS = float(os.environ.get("SCAN_INTERVAL_HOURS", "24"))
SCAN_CONCURRENCY = int(os.environ.get("SCAN_CONCURRENCY", "5"))
ZERO_DAY_MAX_DAYS = int(os.environ.get("ZERO_DAY_MAX_DAYS", "14"))
HEARTBEAT_SECONDS = int(os.environ.get("HEARTBEAT_SECONDS", "15"))
TELEMETRY_SECONDS = int(os.environ.get("TELEMETRY_SECONDS", "300"))
TRIVY_TIMEOUT = os.environ.get("TRIVY_TIMEOUT", "10m")
AUTO_SCAN_ON_START = os.environ.get("AUTO_SCAN_ON_START", "1") == "1"
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql+asyncpg://unifix_admin:n0l4c0mp4rt0c0nn4d13$$@db:5432/unifix_secops")
LOG_PATH = os.environ.get("LOG_PATH", "/app/logs/app.log")
