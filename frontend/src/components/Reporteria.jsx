import React, { useState } from 'react'
import { reportUrl } from '../api.jsx'

const KINDS = [
  { id: 'executive', label: 'Ejecutivo', desc: 'KPIs de cumplimiento, top 10 hosts expuestos, resumen por severidad' },
  { id: 'technical', label: 'Técnico', desc: 'Detalle completo CVE → host → paquete → versiones' },
  { id: 'patching', label: 'Parchado', desc: 'Listado accionable de pendientes por host ordenado por severidad' },
  { id: 'zeroday', label: 'Zero-Day', desc: 'CVEs con explotación activa, afectación y parche disponible' },
  { id: 'hosts', label: 'Inventario de Hosts', desc: 'Estado por host, conteos abiertas/críticas/parchadas' }
]

const SUBNETS = ['', '10.250.10', '10.30.10', '172.16.2', '172.40.10', '10.247']

export default function Reporteria() {
  const [kind, setKind] = useState('executive')
  const [fmt, setFmt] = useState('pdf')
  const [subnet, setSubnet] = useState('')
  const [hostIp, setHostIp] = useState('')

  const url = reportUrl(fmt, kind, { subnet, host_ip: hostIp })

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Reportería</h1>
        <p className="text-sm text-slate-400">Generación de informes ejecutivos y técnicos (PDF/CSV) por host o segmento</p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="card p-5 space-y-4">
          <h2 className="text-sm font-bold text-white">1 · Tipo de reporte</h2>
          <div className="space-y-2">
            {KINDS.map(k => (
              <button key={k.id} onClick={() => setKind(k.id)}
                className={`w-full text-left p-3 rounded-lg border transition ${
                  kind === k.id ? 'border-unifix-blue bg-blue-600/20' : 'border-slate-600 hover:bg-slate-800'}`}>
                <div className="text-sm font-semibold text-white">{k.label}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">{k.desc}</div>
              </button>
            ))}
          </div>
        </div>

        <div className="card p-5 space-y-4">
          <h2 className="text-sm font-bold text-white">2 · Alcance</h2>
          <label className="block">
            <span className="text-[11px] uppercase text-slate-400 font-semibold">Segmento</span>
            <select className="input w-full mt-1" value={subnet} onChange={e => setSubnet(e.target.value)}>
              <option value="">Todos los segmentos</option>
              {SUBNETS.slice(1).map(s => <option key={s} value={s}>{s}.0/24</option>)}
            </select>
          </label>
          <label className="block">
            <span className="text-[11px] uppercase text-slate-400 font-semibold">Host específico (opcional)</span>
            <input className="input w-full mt-1" placeholder="10.250.10.25"
                   value={hostIp} onChange={e => setHostIp(e.target.value)} />
          </label>
          <div className="pt-2">
            <span className="text-[11px] uppercase text-slate-400 font-semibold">Formato</span>
            <div className="flex gap-2 mt-2">
              {['pdf', 'csv'].map(f => (
                <button key={f} onClick={() => setFmt(f)}
                  className={`px-4 py-1.5 rounded-lg text-sm font-semibold transition border ${
                    fmt === f ? 'bg-unifix-blue text-white border-unifix-blue' : 'border-slate-600 text-slate-300 hover:bg-slate-800'}`}>
                  {f.toUpperCase()}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="card p-5 flex flex-col">
          <h2 className="text-sm font-bold text-white mb-2">3 · Generar</h2>
          <div className="text-xs text-slate-400 mb-4">
            {KINDS.find(k => k.id === kind)?.label} · {fmt.toUpperCase()} · {hostIp || subnet + '.0/24' || 'Todos'}
          </div>
          <a href={url} target="_blank" rel="noreferrer" className="btn-primary text-center block">
            ⬇ Descargar {fmt.toUpperCase()}
          </a>
          <div className="mt-auto pt-4 text-[11px] text-slate-500">
            Los reportes se generan al vuelo con los datos actuales de PostgreSQL.
            El PDF usa formato apaisado con portada corporativa azul Unifix.
          </div>
        </div>
      </div>
    </div>
  )
}
