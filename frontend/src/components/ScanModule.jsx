import React, { useEffect, useState, useRef, useMemo } from 'react'
import { apiGet, apiPost } from '../api.jsx'

const SUBNET_LABELS = {
  '10.250.10.0/24': '10.250.10.0/24 · Core',
  '10.30.10.0/24': '10.30.10.0/24 · Sucursal A',
  '172.16.2.0/24': '172.16.2.0/24 · DMZ',
  '172.40.10.0/24': '172.40.10.0/24 · Servidores',
  '10.247.0.0/16': '10.247.0.0/16 · Corporativa'
}

export default function ScanModule({ wsEvents, scanState }) {
  const [config, setConfig] = useState(null)
  const [subnets, setSubnets] = useState({})
  const [singleHost, setSingleHost] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState(null)
  const [logs, setLogs] = useState([])
  const consoleRef = useRef(null)

  useEffect(() => {
    apiGet('/api/config').then(c => {
      setConfig(c)
      const sel = {}
      ;(c.cidr_targets || []).forEach(s => { sel[s] = true })
      setSubnets(sel)
    }).catch(e => setErr(String(e)))
  }, [])

  useEffect(() => {
    apiGet('/api/scan/logs?limit=60').then(setLogs).catch(() => {})
  }, [])

  useEffect(() => {
    if (consoleRef.current) consoleRef.current.scrollTop = consoleRef.current.scrollHeight
  }, [wsEvents])

  const live = useMemo(() => wsEvents.slice(-150), [wsEvents])

  const start = async () => {
    setBusy(true); setErr(null)
    try {
      const body = {}
      if (singleHost.trim()) body.single_host = singleHost.trim()
      else body.subnets = Object.entries(subnets).filter(([, v]) => v).map(([k]) => k)
      await apiPost('/api/scan/start', body)
    } catch (e) { setErr(String(e.message || e)) }
    setBusy(false)
  }

  const running = scanState?.running
  const pct = scanState && scanState.hosts_total > 0
    ? Math.round(100 * (scanState.hosts_done || 0) / scanState.hosts_total) : 0

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold text-white">Módulo de Scan (Trivy Engine)</h1>
        <p className="text-sm text-slate-400">Disparador manual y programado de barridos de red con consola en vivo</p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="card p-5 space-y-4">
          <h2 className="text-sm font-bold text-white">Selector de subredes</h2>
          {Object.entries(SUBNET_LABELS).map(([sn, label]) => (
            <label key={sn} className="flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
              <input type="checkbox" checked={!!subnets[sn]} disabled={running}
                     onChange={e => setSubnets({ ...subnets, [sn]: e.target.checked })}
                     className="accent-blue-600 w-4 h-4" />
              <span className="font-mono text-xs">{label}</span>
            </label>
          ))}
          <div className="pt-2 border-t border-slate-700/60">
            <label className="text-[11px] uppercase text-slate-400 font-semibold">Host individual (opcional)</label>
            <input className="input w-full mt-1" placeholder="10.250.10.25"
                   value={singleHost} onChange={e => setSingleHost(e.target.value)} disabled={running} />
          </div>
          <button className="btn-primary w-full" onClick={start} disabled={busy || running}>
            {running ? 'Scan en ejecución…' : busy ? 'Iniciando…' : '▶ Iniciar barrido'}
          </button>
          {err && <div className="text-red-400 text-xs">{err}</div>}
          {config && (
            <div className="text-[11px] text-slate-500 space-y-1 pt-2 border-t border-slate-700/60">
              <div>Intervalo programado: cada {config.scan_interval_hours}h</div>
              <div>Heartbeat WS: {config.heartbeat_seconds}s</div>
            </div>
          )}
        </div>

        <div className="card p-5 xl:col-span-2 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-bold text-white">Consola en vivo (WebSocket)</h2>
            <div className="flex items-center gap-3 text-xs">
              {running && <span className="text-unifix-blue2 font-semibold animate-pulse">● {scanState.phase}</span>}
              {scanState && !running && scanState.last_summary && (
                <span className="text-slate-400">
                  Último: {scanState.last_summary.hosts_done}/{scanState.last_summary.hosts_total} hosts · {scanState.last_summary.duration_s}s
                </span>
              )}
            </div>
          </div>

          {scanState && running && (
            <div className="mb-3">
              <div className="flex justify-between text-xs text-slate-400 mb-1">
                <span>Progreso: {scanState.hosts_done}/{scanState.hosts_total} hosts</span>
                <span>{pct}%</span>
              </div>
              <div className="h-2 bg-slate-800 rounded overflow-hidden">
                <div className="h-full bg-unifix-blue transition-all" style={{ width: `${pct}%` }} />
              </div>
              {scanState.current && (
                <div className="text-[11px] text-slate-500 mt-1">Escaneando: {scanState.current}</div>
              )}
            </div>
          )}

          <div ref={consoleRef} className="flex-1 bg-slate-950 rounded-lg p-3 font-mono text-[11px] h-72 overflow-y-auto border border-slate-700/60">
            {live.length === 0 && <div className="text-slate-600">Esperando eventos… (heartbeat cada 15s)</div>}
            {live.map((ev, i) => {
              const color = ev.type === 'host_status'
                ? (ev.status === 'DONE' ? 'text-emerald-400'
                  : ev.status === 'SSH_AUTH_FAILED' ? 'text-amber-400'
                  : ev.status?.includes('FAILED') ? 'text-red-400' : 'text-blue-400')
                : ev.type === 'scan_complete' ? 'text-emerald-400 font-bold'
                : ev.type === 'telemetry' ? 'text-slate-500'
                : ev.type === 'heartbeat' ? 'text-slate-700' : 'text-slate-300'
              let txt = `[${ev._t?.toLocaleTimeString('es-CL')}] ${ev.type}`
              if (ev.type === 'host_status') txt += ` ${ev.ip}: ${ev.status}${ev.counts ? ` (crit:${ev.counts.critical} high:${ev.counts.high} zd:${ev.counts.zero_day})` : ''}`
              if (ev.type === 'discovery_done') txt += ` ${ev.subnet}: ${ev.alive} vivos`
              if (ev.type === 'ssh_filter_done') txt += ` ${ev.ssh_hosts} con SSH`
              if (ev.type === 'scan_complete') txt += ` ${JSON.stringify(ev.summary)}`
              if (ev.type === 'telemetry') txt += ` ${ev.message}`
              return <div key={i} className={color}>{txt}</div>
            })}
          </div>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-700/60 text-sm font-bold text-white">Log de auditoría (últimos escaneos)</div>
        <div className="max-h-72 overflow-y-auto">
          <table className="w-full">
            <thead className="bg-slate-800/80 sticky top-0">
              <tr>
                <th className="th">Timestamp</th><th className="th">Host</th>
                <th className="th">Estado</th><th className="th">Resumen</th>
              </tr>
            </thead>
            <tbody>
              {logs.map(l => (
                <tr key={l.id}>
                  <td className="td text-xs text-slate-400">{new Date(l.timestamp).toLocaleString('es-CL')}</td>
                  <td className="td font-mono text-xs">{l.ip || '-'}</td>
                  <td className="td text-xs">{l.status}</td>
                  <td className="td text-xs text-slate-400">{l.summary ? JSON.stringify(l.summary).slice(0, 90) : '-'}</td>
                </tr>
              ))}
              {logs.length === 0 && <tr><td className="td text-center text-slate-500" colSpan={4}>Sin logs aún</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
