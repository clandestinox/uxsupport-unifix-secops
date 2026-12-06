import asyncio
import datetime as dt
import json
import logging
import uuid
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import (Depends, FastAPI, HTTPException, Query, Response,
                     WebSocket, WebSocketDisconnect)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import and_, case, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .config import CIDR_TARGETS, HEARTBEAT_SECONDS, SCAN_INTERVAL_HOURS
from .database import get_session, init_db
from .models import HostVulnerability, ScanLog, TargetHost, Vulnerability
from .reporters import REPORT_KINDS, build_report
from .scan_engine import get_scan_state, run_full_scan
from .scheduler import heartbeat_loop, scheduled_scan_loop
from .telemetry import log_memory, setup_logging, telemetry_loop
from .ws_manager import manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging()
    logger = logging.getLogger("secops.main")
    logger.info("=== Unifix SecOps backend iniciando ===")
    await init_db()
    tasks = [
        asyncio.create_task(heartbeat_loop()),
        asyncio.create_task(telemetry_loop()),
        asyncio.create_task(scheduled_scan_loop()),
    ]
    log_memory("startup")
    yield
    for t in tasks:
        t.cancel()


logger = logging.getLogger("secops.main")
app = FastAPI(title="Unifix SecOps Platform", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])


def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat()


@app.get("/api/health")
async def health():
    return {"status": "ok", "time": now_iso(), **manager.stats()}


@app.get("/api/config")
async def get_config():
    return {"cidr_targets": CIDR_TARGETS,
            "scan_interval_hours": SCAN_INTERVAL_HOURS,
            "heartbeat_seconds": HEARTBEAT_SECONDS}


@app.get("/api/dashboard")
async def dashboard(session: AsyncSession = Depends(get_session)):
    total_hosts = (await session.execute(select(func.count(TargetHost.id)))).scalar()
    auth_ok = (await session.execute(
        select(func.count(TargetHost.id)).where(TargetHost.auth_successful == True))).scalar()

    sev_rows = (await session.execute(
        select(Vulnerability.severity, func.count(HostVulnerability.id))
        .join(HostVulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
        .where(HostVulnerability.is_patched == False)
        .group_by(Vulnerability.severity))).all()
    sev = {s: c for s, c in sev_rows}

    total_links = (await session.execute(select(func.count(HostVulnerability.id)))).scalar()
    patched = (await session.execute(
        select(func.count(HostVulnerability.id)).where(HostVulnerability.is_patched == True))).scalar()
    compliance = round(100.0 * patched / total_links, 1) if total_links else 100.0

    zd = (await session.execute(
        select(func.count(HostVulnerability.id))
        .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
        .where(and_(Vulnerability.is_zero_day == True, HostVulnerability.is_patched == False)))).scalar()

    since = dt.datetime.now(dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) - dt.timedelta(days=13)
    det_rows = (await session.execute(
        select(func.date(HostVulnerability.detected_at), func.count(HostVulnerability.id))
        .where(HostVulnerability.detected_at >= since)
        .group_by(func.date(HostVulnerability.detected_at)))).all()
    pat_rows = (await session.execute(
        select(func.date(HostVulnerability.patched_at), func.count(HostVulnerability.id))
        .where(HostVulnerability.patched_at >= since)
        .group_by(func.date(HostVulnerability.patched_at)))).all()
    det_map = {str(d): c for d, c in det_rows}
    pat_map = {str(d): c for d, c in pat_rows}
    trend = []
    for i in range(14):
        day = (since + dt.timedelta(days=i)).date().isoformat()
        trend.append({"date": day, "detected": det_map.get(day, 0), "patched": pat_map.get(day, 0)})

    top_rows = (await session.execute(
        select(TargetHost.ip_address, TargetHost.hostname,
               func.sum(case((and_(Vulnerability.severity == "CRITICAL",
                                    HostVulnerability.is_patched == False), 1), else_=0)),
               func.sum(case((and_(Vulnerability.severity == "HIGH",
                                    HostVulnerability.is_patched == False), 1), else_=0)),
               func.count(HostVulnerability.id))
        .join(HostVulnerability, HostVulnerability.host_id == TargetHost.id)
        .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
        .group_by(TargetHost.id, TargetHost.ip_address, TargetHost.hostname)
        .limit(500))).all()
    hosts_top = [{"ip": r[0], "hostname": r[1] or "", "critical": int(r[2] or 0),
                  "high": int(r[3] or 0), "total": int(r[4] or 0)} for r in top_rows]
    hosts_top.sort(key=lambda h: (-h["critical"], -h["high"], h["ip"]))
    top10 = hosts_top[:10]

    host_ips = (await session.execute(select(TargetHost.ip_address))).scalars().all()
    subnets = {}
    for ip in host_ips:
        parts = ip.split(".")
        if len(parts) == 4:
            sn = ".".join(parts[:3]) + ".0/24"
            subnets[sn] = subnets.get(sn, 0) + 1

    return {"hosts": {"total": total_hosts, "auth_ok": auth_ok},
            "severity": sev, "compliance": compliance,
            "total_links": total_links, "patched": patched,
            "open": total_links - patched, "zero_days_open": zd,
            "trend": trend, "top_hosts": top10, "subnets": subnets,
            "scan": get_scan_state()}


@app.get("/api/hosts")
async def list_hosts(q: Optional[str] = None, subnet: Optional[str] = None,
                     session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(TargetHost,
               func.count(HostVulnerability.id),
               func.sum(case((and_(Vulnerability.severity == "CRITICAL",
                                    HostVulnerability.is_patched == False), 1), else_=0)),
               func.sum(case((and_(Vulnerability.severity == "HIGH",
                                    HostVulnerability.is_patched == False), 1), else_=0)),
               func.sum(case((HostVulnerability.is_patched == True, 1), else_=0)))
        .outerjoin(HostVulnerability, HostVulnerability.host_id == TargetHost.id)
        .outerjoin(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
        .group_by(TargetHost.id))).all()
    items = []
    for host, total, crit, high, patched in rows:
        items.append({
            "id": host.id, "ip": host.ip_address, "hostname": host.hostname or "",
            "os": f"{host.os_name or ''} {host.os_version or ''}".strip(),
            "status": host.status, "last_scanned": host.last_scanned,
            "auth": host.auth_successful,
            "open": int(total or 0) - int(patched or 0),
            "critical": int(crit or 0), "high": int(high or 0),
            "patched": int(patched or 0)})
    if subnet:
        items = [i for i in items if i["ip"].startswith(subnet + ".")]
    if q:
        needle = q.lower()
        items = [i for i in items if needle in i["ip"].lower() or needle in (i["hostname"] or "").lower()]
    items.sort(key=lambda i: (-i["critical"], -i["high"], i["ip"]))
    return {"total": len(items), "items": items}


@app.get("/api/vulns")
async def list_vulns(severity: Optional[str] = None, zero_day: Optional[bool] = None,
                     patched: Optional[bool] = False, cve: Optional[str] = None,
                     host_ip: Optional[str] = None, subnet: Optional[str] = None,
                     limit: int = Query(300, le=2000), offset: int = 0,
                     session: AsyncSession = Depends(get_session)):
    q = (select(HostVulnerability, Vulnerability, TargetHost)
         .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id)
         .join(TargetHost, HostVulnerability.host_id == TargetHost.id))
    if patched is not None:
        q = q.where(HostVulnerability.is_patched == patched)
    if severity:
        q = q.where(Vulnerability.severity == severity.upper())
    if zero_day is not None:
        q = q.where(Vulnerability.is_zero_day == zero_day)
    if cve:
        q = q.where(Vulnerability.cve_id.ilike(f"%{cve}%"))
    if host_ip:
        q = q.where(TargetHost.ip_address == host_ip)
    if subnet:
        q = q.where(TargetHost.ip_address.like(subnet + ".%"))
    total = (await session.execute(select(func.count()).select_from(q.subquery()))).scalar()
    rows = (await session.execute(
        q.order_by(Vulnerability.severity, TargetHost.ip_address)
        .offset(offset).limit(limit))).all()
    items = [{
        "id": hv.id, "host_id": host.id, "ip": host.ip_address,
        "hostname": host.hostname or "", "cve": vuln.cve_id,
        "severity": vuln.severity, "pkg": vuln.pkg_name,
        "installed": vuln.installed_version, "fixed": vuln.fixed_version or "",
        "title": vuln.title or "", "zero_day": vuln.is_zero_day,
        "patched": hv.is_patched, "detected_at": hv.detected_at,
        "patched_at": hv.patched_at, "published_date": vuln.published_date,
    } for hv, vuln, host in rows]
    return {"total": total, "items": items}


@app.patch("/api/host_vulnerabilities/{hv_id}")
async def toggle_patch(hv_id: int, body: dict, session: AsyncSession = Depends(get_session)):
    hv = await session.get(HostVulnerability, hv_id)
    if hv is None:
        raise HTTPException(404, "host_vulnerability no encontrado")
    hv.is_patched = bool(body.get("is_patched", True))
    hv.patched_at = dt.datetime.now(dt.timezone.utc) if hv.is_patched else None
    await session.commit()
    await manager.broadcast({"type": "patch_updated", "id": hv_id, "is_patched": hv.is_patched})
    return {"ok": True, "id": hv_id, "is_patched": hv.is_patched}


@app.post("/api/scan/start")
async def start_scan(body: dict):
    subnets = body.get("subnets")
    single_host = body.get("single_host")
    if get_scan_state()["running"]:
        raise HTTPException(409, "Ya hay un escaneo en ejecucion")
    if single_host:
        single_host = single_host.strip()
    manager.background_tasks += 1
    task = asyncio.create_task(run_full_scan(subnets=subnets, single_host=single_host, trigger="manual"))

    def _done(_fut):
        manager.background_tasks = max(0, manager.background_tasks - 1)

    task.add_done_callback(_done)
    return {"ok": True, "started": now_iso()}


@app.get("/api/scan/status")
async def scan_status():
    return get_scan_state()


@app.get("/api/scan/logs")
async def scan_logs(limit: int = Query(100, le=500), session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(ScanLog, TargetHost.ip_address)
        .outerjoin(TargetHost, ScanLog.host_id == TargetHost.id)
        .order_by(desc(ScanLog.scan_timestamp)).limit(limit))).all()
    return [{"id": sl.id, "ip": ip, "status": sl.status,
             "timestamp": sl.scan_timestamp, "summary": sl.scan_output_json}
            for sl, ip in rows]


@app.get("/api/reports/csv")
async def report_csv(kind: str = "executive", subnet: Optional[str] = None,
                     host_ip: Optional[str] = None, session: AsyncSession = Depends(get_session)):
    text, filename = await build_report(session, kind, "csv", subnet=subnet, host_ip=host_ip)
    return Response(content=text, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/reports/pdf")
async def report_pdf(kind: str = "executive", subnet: Optional[str] = None,
                     host_ip: Optional[str] = None, session: AsyncSession = Depends(get_session)):
    blob, filename = await build_report(session, kind, "pdf", subnet=subnet, host_ip=host_ip)
    return Response(content=blob, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    cid = str(uuid.uuid4())
    await manager.connect(websocket, cid)
    try:
        snap = {"type": "snapshot", "scan": get_scan_state(), "stats": manager.stats(), "ts": now_iso()}
        await websocket.send_text(json.dumps(snap, default=str))
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text(json.dumps({"type": "pong", "ts": now_iso()}))
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        await manager.disconnect(cid)
