import csv
import datetime as dt
import io

from fastapi import HTTPException
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import HostVulnerability, TargetHost, Vulnerability

REPORT_KINDS = {"executive", "technical", "patching", "zeroday", "hosts"}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
UNIFIX_BLUE = colors.HexColor("#0052FF")
DARK = colors.HexColor("#0F172A")


async def _gather(session, subnet=None, host_ip=None):
    q = (select(TargetHost, HostVulnerability, Vulnerability)
         .join(HostVulnerability, HostVulnerability.host_id == TargetHost.id)
         .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id))
    if host_ip:
        q = q.where(TargetHost.ip_address == host_ip)
    if subnet:
        q = q.where(TargetHost.ip_address.like(subnet + ".%"))
    rows = (await session.execute(q)).all()
    out = []
    for host, hv, vuln in rows:
        out.append({
            "ip": host.ip_address, "hostname": host.hostname or "",
            "os": f"{host.os_name or ''} {host.os_version or ''}".strip(),
            "cve": vuln.cve_id, "pkg": vuln.pkg_name,
            "installed": vuln.installed_version, "fixed": vuln.fixed_version or "-",
            "severity": vuln.severity, "zero_day": vuln.is_zero_day,
            "patched": hv.is_patched, "detected": hv.detected_at,
            "patched_at": hv.patched_at,
            "title": (vuln.title or vuln.description or "")[:110]})
    out.sort(key=lambda r: (SEV_ORDER.get(r["severity"], 9), r["ip"], r["cve"]))
    return out


async def _gather_hosts(session, subnet=None):
    q = select(TargetHost)
    if subnet:
        q = q.where(TargetHost.ip_address.like(subnet + ".%"))
    hosts = (await session.execute(q)).scalars().all()
    links = (await session.execute(
        select(HostVulnerability, Vulnerability)
        .join(Vulnerability, HostVulnerability.vulnerability_id == Vulnerability.id))).all()
    agg = {}
    for hv, vuln in links:
        a = agg.setdefault(hv.host_id, {"open": 0, "crit": 0, "high": 0, "patched": 0})
        if hv.is_patched:
            a["patched"] += 1
        else:
            a["open"] += 1
            if vuln.severity == "CRITICAL":
                a["crit"] += 1
            elif vuln.severity == "HIGH":
                a["high"] += 1
    out = []
    for h in hosts:
        a = agg.get(h.id, {"open": 0, "crit": 0, "high": 0, "patched": 0})
        out.append({"ip": h.ip_address, "hostname": h.hostname or "",
                    "os": f"{h.os_name or ''} {h.os_version or ''}".strip(),
                    "status": h.status, "last_scanned": h.last_scanned, **a})
    out.sort(key=lambda r: (-r["crit"], -r["high"], r["ip"]))
    return out


def _csv(kind, rows, hosts_rows, subnet, host_ip, stamp):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\n")
    scope = subnet or (host_ip or "todos los segmentos")

    if kind == "executive":
        open_rows = [r for r in rows if not r["patched"]]
        total = len(rows)
        patched = total - len(open_rows)
        sev = {}
        for r in open_rows:
            sev[r["severity"]] = sev.get(r["severity"], 0) + 1
        zd = len([r for r in open_rows if r["zero_day"]])
        comp = round(100.0 * patched / total, 1) if total else 100.0
        top = {}
        for r in open_rows:
            t = top.setdefault(r["ip"], {"crit": 0, "high": 0, "n": 0})
            t["n"] += 1
            if r["severity"] == "CRITICAL":
                t["crit"] += 1
            elif r["severity"] == "HIGH":
                t["high"] += 1
        top10 = sorted(top.items(), key=lambda kv: (-kv[1]["crit"], -kv[1]["high"]))[:10]
        w.writerow(["REPORTE EJECUTIVO UNIFIX SECOPS"])
        w.writerow(["Generado", dt.datetime.now(dt.timezone.utc).isoformat()])
        w.writerow(["Alcance", scope])
        w.writerow([])
        w.writerow(["Indicador", "Valor"])
        w.writerow(["Hosts en alcance", len(hosts_rows)])
        w.writerow(["Vulnerabilidades totales", total])
        w.writerow(["Abiertas", len(open_rows)])
        w.writerow(["Parchadas", patched])
        w.writerow(["% Cumplimiento", comp])
        w.writerow(["Zero-Days abiertos", zd])
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
            w.writerow([f"Abiertas {s}", sev.get(s, 0)])
        w.writerow([])
        w.writerow(["TOP 10 HOSTS MAS EXPUESTOS"])
        w.writerow(["Host", "Criticas abiertas", "Altas abiertas", "Total abiertas"])
        for ip, t in top10:
            w.writerow([ip, t["crit"], t["high"], t["n"]])
    elif kind == "technical":
        w.writerow(["Host", "Hostname", "SO", "CVE", "Severidad", "Zero-Day",
                    "Paquete", "Instalada", "Fija", "Detectada", "Parchada", "Titulo"])
        for r in rows:
            w.writerow([r["ip"], r["hostname"], r["os"], r["cve"], r["severity"],
                        "SI" if r["zero_day"] else "NO", r["pkg"], r["installed"],
                        r["fixed"], r["detected"], r["patched_at"] or "", r["title"]])
    elif kind == "patching":
        pend = [r for r in rows if not r["patched"]]
        w.writerow(["Host", "Hostname", "CVE", "Severidad", "Paquete", "Instalada", "Fija", "Detectada"])
        for r in sorted(pend, key=lambda x: (x["ip"], SEV_ORDER.get(x["severity"], 9))):
            w.writerow([r["ip"], r["hostname"], r["cve"], r["severity"], r["pkg"],
                        r["installed"], r["fixed"], r["detected"]])
    elif kind == "zeroday":
        zd = [r for r in rows if r["zero_day"] and not r["patched"]]
        w.writerow(["Host", "Hostname", "CVE", "Severidad", "Paquete", "Fija", "Detectada", "Titulo"])
        for r in zd:
            w.writerow([r["ip"], r["hostname"], r["cve"], r["severity"], r["pkg"],
                        r["fixed"], r["detected"], r["title"]])
    elif kind == "hosts":
        w.writerow(["Host", "Hostname", "SO", "Estado", "Ultimo escaneo",
                    "Abiertas", "Criticas", "Altas", "Parchadas"])
        for h in hosts_rows:
            w.writerow([h["ip"], h["hostname"], h["os"], h["status"],
                        h["last_scanned"] or "", h["open"], h["crit"], h["high"], h["patched"]])
    return buf.getvalue(), f"unifix_{kind}_{stamp}.csv"


def _pdf(kind, rows, hosts_rows, subnet, host_ip, stamp):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=14, rightMargin=14,
                            topMargin=16, bottomMargin=16, title=f"Unifix SecOps {kind}")
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("uxh1", parent=styles["Title"], fontSize=16,
                        textColor=colors.white, alignment=1, spaceAfter=2)
    h2 = ParagraphStyle("uxh2", parent=styles["Normal"], fontSize=9,
                        textColor=colors.HexColor("#CBD5E1"), alignment=1)
    normal = ParagraphStyle("uxn", parent=styles["Normal"], fontSize=8, textColor=DARK)
    scope = subnet or (host_ip or "Todos los segmentos auditados")
    story = []

    header = Table(
        [[Paragraph(f"UNIFIX SpA - SecOps: Reporte {kind.upper()}", h1)],
         [Paragraph(f"Generado: {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} | "
                    f"Alcance: {scope} | Plataforma de Parchado y Zero-Day", h2)]],
        colWidths=[landscape(A4)[0] - 28])
    header.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), UNIFIX_BLUE),
        ("TOPPADDING", (0, 0), (-1, 0), 10),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 8)]))
    story.append(header)
    story.append(Spacer(1, 10))

    open_rows = [r for r in rows if not r["patched"]]
    total = len(rows)
    patched = total - len(open_rows)
    sev = {}
    for r in open_rows:
        sev[r["severity"]] = sev.get(r["severity"], 0) + 1
    zd = len([r for r in open_rows if r["zero_day"]])
    comp = round(100.0 * patched / total, 1) if total else 100.0

    kpi = Table([
        ["Hosts", "Vulns totales", "Abiertas", "Parchadas", "% Cumplim.",
         "Zero-Days", "Criticas", "Altas"],
        [str(len(hosts_rows)), str(total), str(len(open_rows)), str(patched),
         f"{comp}%", str(zd), str(sev.get("CRITICAL", 0)), str(sev.get("HIGH", 0))]],
        colWidths=[(landscape(A4)[0] - 28) / 8.0] * 8)
    kpi.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EFF6FF")])]))
    story.append(kpi)
    story.append(Spacer(1, 10))

    def table_of(headers, data, widths):
        t = Table([headers] + data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F1F5F9")])]))
        return t

    width = landscape(A4)[0] - 28
    if kind == "executive":
        story.append(Paragraph("Top 10 hosts mas expuestos (criticas / altas abiertas)",
                               ParagraphStyle("s", parent=normal, fontSize=10,
                                              textColor=UNIFIX_BLUE, fontName="Helvetica-Bold")))
        story.append(Spacer(1, 4))
        top = {}
        for r in open_rows:
            t_ = top.setdefault(r["ip"], {"crit": 0, "high": 0, "n": 0, "hn": r["hostname"]})
            t_["n"] += 1
            if r["severity"] == "CRITICAL":
                t_["crit"] += 1
            elif r["severity"] == "HIGH":
                t_["high"] += 1
        top10 = sorted(top.items(), key=lambda kv: (-kv[1]["crit"], -kv[1]["high"]))[:10]
        data = [[ip, t["hn"], str(t["crit"]), str(t["high"]), str(t["n"])]
                for ip, t in top10] or [["-", "-", "-", "-", "-"]]
        story.append(table_of(["Host", "Hostname", "Criticas", "Altas", "Total abiertas"],
                              data, [width * 0.22, width * 0.30, width * 0.16, width * 0.16, width * 0.16]))
    elif kind == "technical":
        data = [[r["ip"], r["cve"], r["severity"], "SI" if r["zero_day"] else "",
                 r["pkg"], r["installed"], r["fixed"], "SI" if r["patched"] else "NO"]
                for r in rows[:600]]
        story.append(table_of(["Host", "CVE", "Sev", "ZD", "Paquete", "Instalada", "Fija", "Parchada"],
                              data, [width * 0.15, width * 0.15, width * 0.08, width * 0.04,
                                     width * 0.22, width * 0.12, width * 0.12, width * 0.08]))
    elif kind == "patching":
        pend = [r for r in rows if not r["patched"]]
        data = [[r["ip"], r["cve"], r["severity"], r["pkg"], r["installed"], r["fixed"]]
                for r in sorted(pend, key=lambda x: (x["ip"], SEV_ORDER.get(x["severity"], 9)))[:600]]
        story.append(table_of(["Host", "CVE", "Sev", "Paquete", "Version instalada", "Version fija"],
                              data, [width * 0.16, width * 0.16, width * 0.08, width * 0.28,
                                     width * 0.16, width * 0.16]))
    elif kind == "zeroday":
        zrows = [r for r in rows if r["zero_day"] and not r["patched"]]
        data = [[r["ip"], r["cve"], r["severity"], r["pkg"], r["fixed"], r["title"]]
                for r in zrows[:400]]
        story.append(table_of(["Host", "CVE", "Sev", "Paquete", "Parche", "Titulo"],
                              data, [width * 0.15, width * 0.15, width * 0.07, width * 0.20,
                                     width * 0.10, width * 0.33]))
    elif kind == "hosts":
        data = [[h["ip"], h["hostname"], h["os"], h["status"], str(h["open"]),
                 str(h["crit"]), str(h["high"]), str(h["patched"])]
                for h in hosts_rows[:400]]
        story.append(table_of(["Host", "Hostname", "SO", "Estado", "Abiertas", "Criticas", "Altas", "Parchadas"],
                              data, [width * 0.14, width * 0.20, width * 0.24, width * 0.12,
                                     width * 0.08, width * 0.08, width * 0.07, width * 0.07]))

    story.append(Spacer(1, 12))
    story.append(Paragraph("Documento generado automaticamente por la Plataforma Unifix SecOps - "
                           "Auditoria Trivy + Nmap - Confidencial",
                           ParagraphStyle("f", parent=normal, fontSize=7,
                                          textColor=colors.HexColor("#64748B"), alignment=1)))
    doc.build(story)
    return buf.getvalue(), f"unifix_{kind}_{stamp}.pdf"


async def build_report(session, kind, fmt, subnet=None, host_ip=None):
    if kind not in REPORT_KINDS:
        raise HTTPException(400, f"kind invalido; usar uno de {sorted(REPORT_KINDS)}")
    rows = await _gather(session, subnet=subnet, host_ip=host_ip)
    hosts_rows = await _gather_hosts(session, subnet=subnet if not host_ip else None)
    if host_ip:
        hosts_rows = [h for h in hosts_rows if h["ip"] == host_ip] or hosts_rows
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M")
    if fmt == "csv":
        return _csv(kind, rows, hosts_rows, subnet, host_ip, stamp)
    return _pdf(kind, rows, hosts_rows, subnet, host_ip, stamp)
