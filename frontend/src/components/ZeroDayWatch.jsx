import React, { useEffect, useState, useMemo } from 'react'
import { apiGet, SevBadge, fmtDate } from '../api.jsx'

export default function ZeroDayWatch({ wsEvents }) {
  const [vulns, setVulns] = useState([])
  const [err, setErr] = useState(null)

  const load = async () => {
    try { setVulns((await apiGet('/api/vulns?zero_day=true&limit=1000')).items); setErr(null) }
    catch (e) { setErr(String(e)) }
  }
  useEffect(() => { load() }, [])

  const stats = useMemo(() => {
    const open = vulns.filter(v => !v.patched)
    return {
      total: vulns.length,
      open: open.length,
      crit: open.filter(v => v.severity === 'CRITICAL').length,
      noPatch: open.filter(v => !v.fixed).length
    }
  }, [vulns])

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold text-white">Zero-Day Watch 🚨</h1>
        <p className="text-sm text-slate-400">CVEs críticos con vector de explotación activo o sin parche oficial disponible</p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="card p-4"><div className="text-[11px] uppercase text-slate-400 font-semibold">Zero-Days detectados</div><div className="kpi-value text-red-500 mt-1">{stats.total}</div></div>
        <div className="card p-4"><div className="text-[11px] uppercase text-slate-400 font-semibold">Abiertos</div><div className="kpi-value text-orange-400 mt-1">{stats.open}</div></div>
        <div className="card p-4"><div className="text-[11px] uppercase text-slate-400 font-semibold">Críticos abiertos</div><div className="kpi-value text-red-500 mt-1">{stats.crit}</div></div>
        <div className="card p-4"><div className="text-[11px] uppercase text-slate-400 font-semibold">Sin parche oficial</div><div className="kpi-value text-amber-400 mt-1">{stats.noPatch}</div></div>
      </div>

      {err && <div className="card p-3 text-amber-400 text-sm">{err}</div>}

      <div className="card overflow-hidden">
        <div className="max-h-[60vh] overflow-y-auto">
          <table className="w-full">
            <thead className="bg-slate-800/80 sticky top-0">
              <tr>
                <th className="th">CVE</th><th className="th">Sev</th><th className="th">Host</th>
                <th className="th">Paquete</th><th className="th">Versión fija</th>
                <th className="th">Detectada</th><th className="th">Estado</th>
              </tr>
            </thead>
            <tbody>
              {vulns.map(v => (
                <tr key={v.id} className={v.patched ? 'opacity-50' : ''}>
                  <td className="td font-mono text-xs text-red-300 font-semibold">{v.cve}</td>
                  <td className="td"><SevBadge sev={v.severity} /></td>
                  <td className="td font-mono text-xs text-unifix-blue2">{v.ip}</td>
                  <td className="td">{v.pkg}</td>
                  <td className="td text-xs">{v.fixed
                    ? <span className="text-emerald-400">{v.fixed}</span>
                    : <span className="text-red-400 font-semibold">Sin parche</span>}</td>
                  <td className="td text-slate-400 text-xs">{fmtDate(v.detected_at)}</td>
                  <td className="td">
                    {v.patched
                      ? <span className="text-emerald-400 text-xs font-semibold">✓ Parchada</span>
                      : <span className="text-red-400 text-xs font-semibold font-pulse">Explotación activa</span>}
                  </td>
                </tr>
              ))}
              {vulns.length === 0 && (
                <tr><td className="td text-center text-slate-500 py-8" colSpan={7}>
                  Sin Zero-Days registrados — buen trabajo 🛡️
                </td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
