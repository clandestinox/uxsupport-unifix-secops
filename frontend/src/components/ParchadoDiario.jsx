import React, { useEffect, useState, useMemo } from 'react'
import { apiGet, apiPatch, SevBadge, fmtDate } from '../api.jsx'

export default function ParchadoDiario() {
  const [hosts, setHosts] = useState([])
  const [sel, setSel] = useState(null)
  const [vulns, setVulns] = useState([])
  const [q, setQ] = useState('')
  const [onlyOpen, setOnlyOpen] = useState(true)
  const [loading, setLoading] = useState(false)
  const [notice, setNotice] = useState(null)

  const loadHosts = async () => {
    try { setHosts((await apiGet('/api/hosts')).items) } catch (e) { setNotice(String(e)) }
  }

  useEffect(() => { loadHosts() }, [])

  const loadVulns = async (ip) => {
    setLoading(true)
    try {
      const r = await apiGet(`/api/vulns?host_ip=${encodeURIComponent(ip)}&limit=1000&patched=${!onlyOpen}`)
      setVulns(r.items)
    } catch (e) { setNotice(String(e)) }
    setLoading(false)
  }

  useEffect(() => { if (sel) loadVulns(sel) }, [sel, onlyOpen])

  const filtered = useMemo(() => {
    if (!q) return hosts
    const n = q.toLowerCase()
    return hosts.filter(h => h.ip.includes(n) || (h.hostname || '').toLowerCase().includes(n))
  }, [hosts, q])

  const togglePatch = async (v) => {
    try {
      await apiPatch(`/api/host_vulnerabilities/${v.id}`, { is_patched: !v.patched })
      loadVulns(sel)
      loadHosts()
    } catch (e) { setNotice(String(e)) }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Parchado Diario</h1>
          <p className="text-sm text-slate-400">Parches requeridos vs aplicados por máquina, tiempos de desactualización y paquetes pendientes</p>
        </div>
        <input className="input w-64" placeholder="Buscar IP o hostname…"
               value={q} onChange={e => setQ(e.target.value)} />
      </div>

      {notice && <div className="card p-3 text-amber-400 text-sm">{notice}</div>}

      <div className="card overflow-hidden">
        <div className="max-h-80 overflow-y-auto">
          <table className="w-full">
            <thead className="bg-slate-800/80 sticky top-0">
              <tr>
                <th className="th">Host</th><th className="th">Hostname</th><th className="th">SO</th>
                <th className="th">Abiertas</th><th className="th">Críticas</th><th className="th">Altas</th>
                <th className="th">Parchadas</th><th className="th">Último escaneo</th><th className="th"></th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(h => (
                <tr key={h.ip} className={`cursor-pointer hover:bg-slate-800/50 ${sel === h.ip ? 'bg-slate-800/70' : ''}`}
                    onClick={() => setSel(h.ip)}>
                  <td className="td font-mono text-unifix-blue2">{h.ip}</td>
                  <td className="td">{h.hostname || '-'}</td>
                  <td className="td text-slate-400">{h.os || '-'}</td>
                  <td className="td font-bold text-orange-400">{h.open}</td>
                  <td className="td font-bold text-red-400">{h.critical}</td>
                  <td className="td font-bold" style={{ color: '#F97316' }}>{h.high}</td>
                  <td className="td text-emerald-400">{h.patched}</td>
                  <td className="td text-slate-400 text-xs">{fmtDate(h.last_scanned)}</td>
                  <td className="td"><button className="btn-ghost text-xs"
                      onClick={(e) => { e.stopPropagation(); setSel(h.ip) }}>Detalle</button></td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr><td className="td text-center text-slate-500" colSpan={9}>
                  Sin hosts — ejecute un escaneo desde el Módulo de Scan
                </td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {sel && (
        <div className="card p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-bold text-white">
              Vulnerabilidades de <span className="font-mono text-unifix-blue2">{sel}</span>
              <span className="text-slate-500 font-normal ml-2">({vulns.length})</span>
            </h2>
            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input type="checkbox" checked={onlyOpen} onChange={e => setOnlyOpen(e.target.checked)}
                     className="accent-blue-600" />
              Solo pendientes de parche
            </label>
          </div>
          {loading ? <div className="text-slate-400 text-sm py-4">Cargando…</div> : (
            <div className="max-h-96 overflow-y-auto">
              <table className="w-full">
                <thead className="bg-slate-800/80 sticky top-0">
                  <tr>
                    <th className="th">CVE</th><th className="th">Sev</th><th className="th">Paquete</th>
                    <th className="th">Instalada</th><th className="th">Fija</th>
                    <th className="th">Detectada</th><th className="th">Estado</th><th className="th"></th>
                  </tr>
                </thead>
                <tbody>
                  {vulns.map(v => (
                    <tr key={v.id}>
                      <td className="td font-mono text-xs">{v.cve}</td>
                      <td className="td"><SevBadge sev={v.severity} /></td>
                      <td className="td">{v.pkg}</td>
                      <td className="td text-slate-400 text-xs">{v.installed}</td>
                      <td className="td text-emerald-400 text-xs">{v.fixed || '-'}</td>
                      <td className="td text-slate-400 text-xs">{fmtDate(v.detected_at)}</td>
                      <td className="td">
                        {v.patched
                          ? <span className="text-emerald-400 text-xs font-semibold">✓ Parchada</span>
                          : <span className="text-red-400 text-xs font-semibold">Pendiente</span>}
                      </td>
                      <td className="td">
                        <button className="btn-ghost text-xs" onClick={() => togglePatch(v)}>
                          {v.patched ? 'Reabrir' : 'Marcar parchada'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
