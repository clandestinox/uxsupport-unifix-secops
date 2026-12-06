import asyncio
import base64
import datetime as dt
import json
import logging
import os
import shutil
from concurrent.futures import ThreadPoolExecutor

import nmap as libnmap
import paramiko
from sqlalchemy import select

from .config import (CIDR_TARGETS, NMAP_ARGS, SCAN_CONCURRENCY, SSH_PASSWORDS,
                     SSH_USER, TRIVY_TIMEOUT, ZERO_DAY_MAX_DAYS)
from .database import SessionFactory
from .models import HostVulnerability, ScanLog, TargetHost, Vulnerability
from .telemetry import log_memory
from .ws_manager import manager
from .zeroday import classify_zero_day

logger = logging.getLogger("secops.scanner")

EXECUTOR = ThreadPoolExecutor(max_workers=16)

SCAN_STATE = {
    "running": False, "trigger": None, "started_at": None, "finished_at": None,
    "phase": "IDLE", "subnets": [], "discovered": 0, "hosts_total": 0,
    "hosts_done": 0, "current": None, "errors": [], "last_summary": None,
}


def get_scan_state():
    return dict(SCAN_STATE)


def _now():
    return dt.datetime.now(dt.timezone.utc)


async def broadcast(msg):
    try:
        await manager.broadcast(msg)
    except Exception:
        logger.exception("broadcast fallo")


def _nmap_sync(subnet):
    nm = libnmap.PortScanner()
    nm.scan(hosts=subnet, arguments=NMAP_ARGS)
    return [h for h in nm.all_hosts() if nm[h].state() == "up"]


async def discover_alive_hosts(subnet):
    loop = asyncio.get_running_loop()
    try:
        return await loop.run_in_executor(EXECUTOR, _nmap_sync, subnet)
    except Exception as e:
        logger.error(f"nmap fallo en {subnet}: {e}")
        return []


async def check_port(ip, port=22, timeout=3.0):
    try:
        fut = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(fut, timeout)
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


def _ssh_probe_sync(ip):
    for pwd in SSH_PASSWORDS:
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            cli.connect(ip, port=22, username=SSH_USER, password=pwd, timeout=6,
                        banner_timeout=6, auth_timeout=6, allow_agent=False,
                        look_for_keys=False)
            info = {"hostname": "", "os_name": "", "os_version": ""}
            try:
                _in, out, _err = cli.exec_command(
                    'hostname; . /etc/os-release 2>/dev/null; echo "$PRETTY_NAME"; echo "$VERSION_ID"',
                    timeout=6)
                lines = [l.strip() for l in out.read().decode(errors="replace").splitlines() if l.strip()]
                info["hostname"] = lines[0] if lines else ""
                info["os_name"] = lines[1] if len(lines) > 1 else ""
                info["os_version"] = lines[2] if len(lines) > 2 else ""
            except Exception:
                pass
            cli.close()
            return pwd, info
        except Exception:
            try:
                cli.close()
            except Exception:
                pass
            continue
    return None, {}


async def _ssh_run(ip, password, cmd, timeout=120):
    env = dict(os.environ)
    env["SSHPASS"] = password
    proc = await asyncio.create_subprocess_exec(
        "sshpass", "-e", "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=8",
        "-o", "PubkeyAuthentication=no",
        "-o", "LogLevel=ERROR",
        f"{SSH_USER}@{ip}", cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env)
    try:
        out, _err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        return 124, ""
    return proc.returncode, out.decode(errors="replace")


async def run_trivy_ssh_scan(ip, password):
    work = f"/tmp/scan_{ip.replace('.', '_')}"
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    try:
        rc, rel_bundle = await _ssh_run(
            ip, password,
            'for f in /etc/os-release /etc/debian_version /etc/redhat-release /etc/centos-release /etc/alpine-release; do '
            'if [ -s "$f" ]; then echo "===FILE:$f==="; cat "$f"; echo "===ENDFILE==="; fi; done',
            timeout=30)
        if rc == 0 and rel_bundle.strip():
            for block in rel_bundle.split("===FILE:"):
                if "===ENDFILE===" in block and "===" in block:
                    fname, rest = block.split("===\n", 1)
                    content = rest.split("===ENDFILE===")[0]
                    dest = os.path.join(work, fname.strip("/ "))
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "w") as f:
                        f.write(content)

        rc, probe = await _ssh_run(ip, password, "test -s /var/lib/dpkg/status && echo HAS_DPKG", timeout=30)
        if "HAS_DPKG" in probe:
            _rc, dpkg_status = await _ssh_run(ip, password, "cat /var/lib/dpkg/status", timeout=240)
            os.makedirs(f"{work}/var/lib/dpkg", exist_ok=True)
            with open(f"{work}/var/lib/dpkg/status", "w") as f:
                f.write(dpkg_status)
        else:
            rc, marker = await _ssh_run(
                ip, password,
                'for f in /var/lib/rpm/rpmdb.sqlite /var/lib/rpm/Packages; do '
                'if [ -f "$f" ]; then echo "FILE:$f"; base64 -w0 "$f"; echo; break; fi; done',
                timeout=300)
            m = marker.find("FILE:")
            if m >= 0:
                nl = marker.find("\n", m)
                fname = marker[m + 5:nl].strip()
                b64data = marker[nl + 1:].strip()
                if b64data:
                    try:
                        raw = base64.b64decode(b64data)
                        rel = fname.strip("/")
                        dest = os.path.join(work, rel)
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        with open(dest, "wb") as f:
                            f.write(raw)
                    except Exception as e:
                        logger.warning(f"rpmdb decode fallo en {ip}: {e}")

        if not (os.path.exists(f"{work}/var/lib/dpkg/status")
                or os.path.exists(f"{work}/var/lib/rpm/rpmdb.sqlite")
                or os.path.exists(f"{work}/var/lib/rpm/Packages")):
            return None, "no-package-manager"

        proc = await asyncio.create_subprocess_exec(
            "trivy", "fs", "--scanners", "vuln", "--format", "json", "--quiet",
            "--timeout", TRIVY_TIMEOUT, work,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), timeout=660)
        txt = out.decode(errors="replace").strip()
        if proc.returncode == 0 and txt.startswith("{"):
            return json.loads(txt), "trivy-fs"
        logger.error(f"trivy fs rc={proc.returncode} en {ip}: {err.decode(errors='replace')[:240]}")
    except Exception as e:
        logger.error(f"trivy fs excepcion en {ip}: {e}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return None, "scan-failed"


SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def _parse_published(s):
    if not s:
        return None
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d
    except Exception:
        return None


DB_INGEST_LOCK = asyncio.Lock()


async def ingest_trivy(ip, ssh_info, data, method):
    async with DB_INGEST_LOCK:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0,
                  "zero_day": 0, "new": 0, "reopened": 0, "auto_patched": 0}
        now = _now()
        async with SessionFactory() as session:
            host = (await session.execute(
                select(TargetHost).where(TargetHost.ip_address == ip))).scalars().first()
            if host is None:
                host = TargetHost(ip_address=ip)
                session.add(host)
                await session.flush()
            host.hostname = ssh_info.get("hostname") or host.hostname or ""
            host.os_name = ssh_info.get("os_name") or host.os_name or ""
            host.os_version = ssh_info.get("os_version") or host.os_version or ""
            host.status = "SCANNED"
            host.auth_successful = True
            host.last_scanned = now

            seen_ids = set()
            for result in data.get("Results") or []:
                for v in result.get("Vulnerabilities") or []:
                    cve = (v.get("VulnerabilityID") or "").strip()
                    pkg = (v.get("PkgName") or "").strip()
                    if not cve or not pkg:
                        continue
                    installed = v.get("InstalledVersion") or ""
                    fixed = v.get("FixedVersion") or ""
                    sev = (v.get("Severity") or "UNKNOWN").upper()
                    if sev not in SEV_RANK:
                        sev = "UNKNOWN"
                    title = (v.get("Title") or "").strip()
                    desc = (v.get("Description") or "").strip()[:4000]
                    published = _parse_published(v.get("PublishedDate"))
                    is_zd = classify_zero_day(cve, sev, fixed, published, ZERO_DAY_MAX_DAYS)

                    vuln = (await session.execute(
                        select(Vulnerability).where(
                            Vulnerability.cve_id == cve,
                            Vulnerability.pkg_name == pkg,
                            Vulnerability.installed_version == installed))).scalars().first()
                    if vuln is None:
                        vuln = Vulnerability(
                            cve_id=cve, pkg_name=pkg, installed_version=installed,
                            fixed_version=fixed, severity=sev, title=title,
                            description=desc, is_zero_day=is_zd, published_date=published)
                        session.add(vuln)
                        await session.flush()
                    else:
                        vuln.fixed_version = fixed or vuln.fixed_version
                        if SEV_RANK.get(sev, 9) < SEV_RANK.get(vuln.severity, 9):
                            vuln.severity = sev
                        vuln.is_zero_day = vuln.is_zero_day or is_zd
                        if title and not vuln.title:
                            vuln.title = title
                        if desc and not vuln.description:
                            vuln.description = desc
                        if published and not vuln.published_date:
                            vuln.published_date = published

                    link = (await session.execute(
                        select(HostVulnerability).where(
                            HostVulnerability.host_id == host.id,
                            HostVulnerability.vulnerability_id == vuln.id))).scalars().first()
                    if link is None:
                        link = HostVulnerability(host_id=host.id,
                                                 vulnerability_id=vuln.id,
                                                 detected_at=now, is_patched=False)
                        session.add(link)
                        await session.flush()
                        counts["new"] += 1
                    else:
                        if link.is_patched:
                            link.is_patched = False
                            link.patched_at = None
                            link.detected_at = now
                            counts["reopened"] += 1
                    key = sev.lower()
                    if key in counts:
                        counts[key] += 1
                    if is_zd and not link.is_patched:
                        counts["zero_day"] += 1
                    seen_ids.add(link.id)

            stale = (await session.execute(
                select(HostVulnerability).where(
                    HostVulnerability.host_id == host.id,
                    HostVulnerability.is_patched == False))).scalars().all()
            for link in stale:
                if link.id not in seen_ids:
                    link.is_patched = True
                    link.patched_at = now
                    counts["auto_patched"] += 1

            session.add(ScanLog(
                host_id=host.id, scan_timestamp=now,
                scan_output_json={"method": method, "counts": counts, "open": len(seen_ids)},
                status="OK"))
            await session.commit()
    return counts


async def _upsert_host_status(ip, status, auth_ok):
    async with SessionFactory() as session:
        host = (await session.execute(
            select(TargetHost).where(TargetHost.ip_address == ip))).scalar_one_or_none()
        if host is None:
            host = TargetHost(ip_address=ip)
            session.add(host)
            await session.flush()
        host.status = status
        host.auth_successful = auth_ok
        host.last_scanned = _now()
        session.add(ScanLog(host_id=host.id, scan_timestamp=_now(),
                            scan_output_json={"status": status}, status=status))
        await session.commit()
        return host.id


async def run_full_scan(subnets=None, single_host=None, trigger="manual"):
    if SCAN_STATE["running"]:
        return {"error": "already_running"}
    SCAN_STATE.update({
        "running": True, "trigger": trigger,
        "started_at": _now().isoformat(), "finished_at": None,
        "phase": "DISCOVERY", "subnets": subnets or [], "discovered": 0,
        "hosts_total": 0, "hosts_done": 0, "current": None, "errors": [],
        "last_summary": None})
    t0 = _now()
    log_memory("scan-start")
    await broadcast({"type": "scan_started", "trigger": trigger, "ts": SCAN_STATE["started_at"]})
    try:
        if single_host:
            targets = [single_host]
        else:
            subnets = subnets or CIDR_TARGETS
            SCAN_STATE["subnets"] = subnets
            ips = []
            for sn in subnets:
                SCAN_STATE["phase"] = f"DISCOVERY {sn}"
                await broadcast({"type": "scan_phase", "phase": "discovery", "subnet": sn})
                live = await discover_alive_hosts(sn)
                ips.extend(live)
                SCAN_STATE["discovered"] = len(ips)
                await broadcast({"type": "discovery_done", "subnet": sn, "alive": len(live), "total": len(ips)})
                logger.info(f"descubrimiento {sn}: {len(live)} vivos")
            targets = []
            BATCH = 200
            for i in range(0, len(ips), BATCH):
                chunk = ips[i:i + BATCH]
                res = await asyncio.gather(*[check_port(ip) for ip in chunk])
                targets.extend([ip for ip, ok in zip(chunk, res) if ok])
                SCAN_STATE["phase"] = f"SSH_FILTER {min(i + BATCH, len(ips))}/{len(ips)}"
            logger.info(f"objetivos con SSH: {len(targets)}")
            await broadcast({"type": "ssh_filter_done", "ssh_hosts": len(targets)})

        SCAN_STATE["hosts_total"] = len(targets)
        sem = asyncio.Semaphore(SCAN_CONCURRENCY)

        async def worker(ip):
            async with sem:
                SCAN_STATE["current"] = ip
                await broadcast({"type": "host_status", "ip": ip, "status": "SSH_TEST"})
                loop = asyncio.get_running_loop()
                pwd, info = await loop.run_in_executor(EXECUTOR, _ssh_probe_sync, ip)
                if pwd is None:
                    await _upsert_host_status(ip, "SSH_AUTH_FAILED", False)
                    SCAN_STATE["hosts_done"] += 1
                    await broadcast({"type": "host_status", "ip": ip, "status": "SSH_AUTH_FAILED"})
                    return
                await broadcast({"type": "host_status", "ip": ip, "status": "TRIVY_SCAN"})
                data, method = await run_trivy_ssh_scan(ip, pwd)
                if data is None:
                    await _upsert_host_status(ip, "SCAN_FAILED", True)
                    SCAN_STATE["hosts_done"] += 1
                    SCAN_STATE["errors"].append(ip)
                    await broadcast({"type": "host_status", "ip": ip, "status": "SCAN_FAILED", "detail": method})
                    return
                try:
                    counts = await ingest_trivy(ip, info, data, method)
                    SCAN_STATE["hosts_done"] += 1
                    await broadcast({"type": "host_status", "ip": ip, "status": "DONE", "counts": counts})
                except Exception as e:
                    logger.exception(f"ingesta fallo en {ip}")
                    await _upsert_host_status(ip, "INGEST_FAILED", True)
                    SCAN_STATE["hosts_done"] += 1
                    SCAN_STATE["errors"].append(ip)
                    await broadcast({"type": "host_status", "ip": ip, "status": "INGEST_FAILED", "detail": str(e)[:200]})

        await asyncio.gather(*[worker(ip) for ip in targets])
        SCAN_STATE["phase"] = "COMPLETE"
        SCAN_STATE["finished_at"] = _now().isoformat()
        summary = {"duration_s": int((_now() - t0).total_seconds()),
                   "hosts_total": len(targets),
                   "hosts_done": SCAN_STATE["hosts_done"],
                   "errors": len(SCAN_STATE["errors"])}
        SCAN_STATE["last_summary"] = summary
        await broadcast({"type": "scan_complete", "summary": summary})
        logger.info(f"scan completo ({trigger}): {summary}")
        return summary
    except Exception as e:
        logger.exception("run_full_scan fallo")
        SCAN_STATE["phase"] = "ERROR"
        SCAN_STATE["errors"].append(str(e))
        await broadcast({"type": "scan_error", "error": str(e)[:300]})
        return {"error": str(e)}
    finally:
        SCAN_STATE["running"] = False
        SCAN_STATE["current"] = None
        log_memory("scan-end")
