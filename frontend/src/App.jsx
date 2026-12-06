import React, { useState, useEffect, useRef } from 'react'
import { LiveSocket } from './api.jsx'
import Dashboard from './components/Dashboard.jsx'
import ParchadoDiario from './components/ParchadoDiario.jsx'
import ZeroDayWatch from './components/ZeroDayWatch.jsx'
import ScanModule from './components/ScanModule.jsx'
import Reporteria from './components/Reporteria.jsx'

const VIEWS = [
  { id: 'dashboard', label: 'Dashboard General', icon: '📊' },
  { id: 'parchado', label: 'Parchado Diario', icon: '🛠️' },
  { id: 'zeroday', label: 'Zero-Day Watch', icon: '🚨' },
  { id: 'scan', label: 'Módulo de Scan', icon: '📡' },
  { id: 'reportes', label: 'Reportería', icon: '📄' }
]

export default function App() {
  const [view, setView] = useState('dashboard')
  const [wsEvents, setWsEvents] = useState([])
  const [wsStatus, setWsStatus] = useState('connecting')
  const [scanState, setScanState] = useState(null)
  const wsRef = useRef(null)

  useEffect(() => {
    let live
    const onMsg = (msg) => {
      setWsEvents(prev => [...prev.slice(-400), { ...msg, _t: new Date() }])
      if (msg.type === 'snapshot' && msg.scan) setScanState(msg.scan)
      if (msg.type === 'scan_started') setScanState(msg.scan || null)
    }
    live = new LiveSocket(onMsg, setWsStatus)
    wsRef.current = live
    return () => live.close()
  }, [])

  useEffect(() => {
    const t = setInterval(async () => {
      try {
        const s = await fetch('/api/scan/status').then(r => r.json())
        setScanState(s)
      } catch (e) {}
    }, 10000)
    return () => clearInterval(t)
  }, [])

  return (
    <div className="flex h-screen overflow-hidden">
      <aside className="w-60 shrink-0 bg-unifix-panel border-r border-slate-700/60 flex flex-col">
        <div className="px-5 py-5 border-b border-slate-700/60">
          <div className="flex items-center gap-2">
            <div className="w-9 h-9 rounded-lg bg-unifix-blue flex items-center justify-center text-white font-extrabold text-lg">U</div>
            <div>
              <div className="text-white font-bold leading-tight">Unifix SecOps</div>
              <div className="text-[10px] text-slate-400 leading-tight">Gestión de Vulnerabilidades</div>
            </div>
          </div>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {VIEWS.map(v => (
            <button key={v.id} onClick={() => setView(v.id)}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                view === v.id ? 'bg-unifix-blue text-white shadow' : 'text-slate-300 hover:bg-slate-800'}`}>
              <span className="text-base">{v.icon}</span>{v.label}
            </button>
          ))}
        </nav>
        <div className="p-4 border-t border-slate-700/60 text-[11px] text-slate-500">
          <div className="flex items-center gap-2">
            <span className={`w-2 h-2 rounded-full ${
              wsStatus === 'connected' ? 'bg-emerald-500' : 'bg-amber-500 animate-pulse'}`} />
            WebSocket: {wsStatus}
          </div>
          {scanState && scanState.running && (
            <div className="mt-2 text-unifix-blue2">Scan en curso: {scanState.phase}</div>
          )}
          <div className="mt-1">Trivy · Nmap · PostgreSQL 16</div>
        </div>
      </aside>
      <main className="flex-1 overflow-y-auto p-6">
        {view === 'dashboard' && <Dashboard wsEvents={wsEvents} />}
        {view === 'parchado' && <ParchadoDiario wsEvents={wsEvents} />}
        {view === 'zeroday' && <ZeroDayWatch wsEvents={wsEvents} />}
        {view === 'scan' && <ScanModule wsEvents={wsEvents} scanState={scanState} />}
        {view === 'reportes' && <Reporteria />}
      </main>
    </div>
  )
}
