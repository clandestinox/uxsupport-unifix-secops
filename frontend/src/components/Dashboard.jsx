import React, { useEffect, useState } from 'react'
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend
} from 'recharts'
import { apiGet, SEV_COLORS, fmtDate } from '../api.jsx'

function Kpi({ label, value, color, sub }) {
  return (
    <div className="card p-4">
      <div className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">{label}</div>
      <div className="kpi-value mt-1" style={{ color }}>{value}</div>
      {sub && <div className="text-[11px] text-slate-500 mt-1">{sub}</div>}
    </div>
  )
}

export default function Dashboard() {
  const [data, setData] = useState(null)
  const [err, setErr] = useState(null)

  const load = async () => {
    try { setData(await apiGet('/api/dashboard')); setErr(null) }
    catch (e) { setErr(String(e.message || e)) }
  }

  useEffect(() => {
    load()
    const t = setInterval(load, 15000)
    return () => clearInterval(t)
  }, [])

  if (err) return <div className="card p-6 text-red-400">Error cargando dashboard: {err}</div>
  if (!data) return <div className="card p-6 text-slate-400">Cargando métricas…</div>

  const sevData = Object.entries(data.severity || {}).map(([name, value]) => ({ name, value }))
  const trend = (data.trend || []).map(t => ({ ...t, label: t.date.slice(5) }))
  const top = (data.top_hosts || []).map(h => ({
    ip: h.ip, criticas: h.critical, altas: h.high }))

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Dashboard General</h1>
          <p className="text-sm text-slate-400">Estado del parque, cumplimiento de parches y métricas globales</p>
        </div>
        {data.scan && (
          <div className="card px-4 py-2 text-xs">
            <span className={data.scan.running ? 'text-unifix-blue2 font-semibold' : 'text-slate-400'}>
              {data.scan.running ? `● Scan en curso: ${data.scan.phase}` : '○ Sin scan activo'}
            </span>
            {data.scan.last_scanned_hosts_done ? null : null}
          </div>
        )}
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-6 gap-4">
        <Kpi label="Hosts descubiertos" value={data.hosts?.total ?? 0} color="#0052FF"
             sub={`${data.hosts?.auth_ok ?? 0} con credenciales válidas`} />
        <Kpi label="% Cumplimiento" value={`${data.compliance ?? 0}%`}
             color={data.compliance >= 80 ? '#10B981' : data.compliance >= 50 ? '#F59E0B' : '#EF4444'} />
        <Kpi label="Vulns abiertas" value={data.open ?? 0} color="#F97316" />
        <Kpi label="Parchadas" value={data.patched ?? 0} color="#10B981" />
        <Kpi label="Zero-Days abiertos" value={data.zero_days_open ?? 0} color="#EF4444" />
        <Kpi label="Críticas abiertas" value={data.severity?.CRITICAL ?? 0} color="#EF4444" />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="card p-5">
          <h2 className="text-sm font-bold text-white mb-3">Distribución por severidad (abiertas)</h2>
          {sevData.length === 0 ? <div className="text-slate-500 text-sm py-8 text-center">Sin datos aún</div> : (
            <ResponsiveContainer width="100%" height={240}>
              <PieChart>
                <Pie data={sevData} dataKey="value" nameKey="name" cx="50%" cy="50%"
                     innerRadius={55} outerRadius={90} paddingAngle={3}>
                  {sevData.map((s, i) => <Cell key={i} fill={SEV_COLORS[s.name] || '#94A3B8'} />)}
                </Pie>
                <Tooltip contentStyle={{ background: '#1E293B', border: '1px solid #334155' }} />
                <Legend />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="card p-5 xl:col-span-2">
          <h2 className="text-sm font-bold text-white mb-3">Tendencia 14 días: detectadas vs parchadas</h2>
          <ResponsiveContainer width="100%" height={240}>
            <AreaChart data={trend}>
              <defs>
                <linearGradient id="gDet" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#EF4444" stopOpacity={0.7} />
                  <stop offset="100%" stopColor="#EF4444" stopOpacity={0.05} />
                </linearGradient>
                <linearGradient id="gPat" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#10B981" stopOpacity={0.7} />
                  <stop offset="100%" stopColor="#10B981" stopOpacity={0.05} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#334155" strokeDasharray="3 3" />
              <XAxis dataKey="label" stroke="#64748B" fontSize={10} />
              <YAxis stroke="#64748B" fontSize={10} allowDecimals={false} />
              <Tooltip contentStyle={{ background: '#1E293B', border: '1px solid #334155' }} />
              <Legend />
              <Area type="monotone" dataKey="detected" name="Detectadas" stroke="#EF4444" fill="url(#gDet)" />
              <Area type="monotone" dataKey="patched" name="Parchadas" stroke="#10B981" fill="url(#gPat)" />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div className="card p-5">
          <h2 className="text-sm font-bold text-white mb-3">Top 10 hosts más expuestos</h2>
          {top.length === 0 ? <div className="text-slate-500 text-sm py-8 text-center">Sin datos aún</div> : (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={top} layout="vertical" margin={{ left: 30 }}>
                <CartesianGrid stroke="#334155" strokeDasharray="3 3" />
                <XAxis type="number" stroke="#64748B" fontSize={10} allowDecimals={false} />
                <YAxis type="category" dataKey="ip" stroke="#64748B" fontSize={10} width={110} />
                <Tooltip contentStyle={{ background: '#1E293B', border: '1px solid #334155' }} />
                <Legend />
                <Bar dataKey="criticas" name="Críticas" fill="#EF4444" radius={[0, 3, 3, 0]} />
                <Bar dataKey="altas" name="Altas" fill="#F97316" radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="card p-5">
          <h2 className="text-sm font-bold text-white mb-3">Hosts por segmento de red</h2>
          {Object.keys(data.subnets || {}).length === 0 ? (
            <div className="text-slate-500 text-sm py-8 text-center">Sin datos aún</div>
          ) : (
            <div className="space-y-2">
              {Object.entries(data.subnets).sort((a, b) => b[1] - a[1]).map(([sn, n]) => (
                <div key={sn} className="flex items-center gap-3">
                  <div className="w-36 text-xs text-slate-300 font-mono">{sn}</div>
                  <div className="flex-1 h-4 bg-slate-800 rounded overflow-hidden">
                    <div className="h-full bg-unifix-blue" style={{ width: `${Math.min(100, n * 8)}%` }} />
                  </div>
                  <div className="text-xs text-slate-400 w-8 text-right">{n}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
