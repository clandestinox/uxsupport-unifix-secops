const API = ''

export async function apiGet(path) {
  const r = await fetch(API + path)
  if (!r.ok) throw new Error(`GET ${path} -> ${r.status}`)
  return r.json()
}

export async function apiPost(path, body) {
  const r = await fetch(API + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {})
  })
  if (!r.ok) {
    let detail = `${r.status}`
    try { const j = await r.json(); detail = j.detail || detail } catch (e) {}
    throw new Error(detail)
  }
  return r.json()
}

export async function apiPatch(path, body) {
  const r = await fetch(API + path, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {})
  })
  if (!r.ok) throw new Error(`PATCH ${path} -> ${r.status}`)
  return r.json()
}

export function reportUrl(fmt, kind, params = {}) {
  const q = new URLSearchParams()
  q.set('kind', kind)
  if (params.subnet) q.set('subnet', params.subnet)
  if (params.host_ip) q.set('host_ip', params.host_ip)
  return `${API}/api/reports/${fmt}?${q.toString()}`
}

export const SEV_COLORS = {
  CRITICAL: '#EF4444', HIGH: '#F97316', MEDIUM: '#F59E0B',
  LOW: '#38BDF8', UNKNOWN: '#94A3B8'
}

export function SevBadge({ sev }) {
  const c = SEV_COLORS[sev] || '#94A3B8'
  return (
    <span className="px-2 py-0.5 rounded text-[11px] font-bold text-white"
          style={{ background: c }}>
      {sev}
    </span>
  )
}

export function fmtDate(s) {
  if (!s) return '-'
  try {
    const d = new Date(s)
    return d.toLocaleString('es-CL', { dateStyle: 'short', timeStyle: 'short' })
  } catch (e) { return String(s) }
}

export class LiveSocket {
  constructor(onMsg, onStatus) {
    this.onMsg = onMsg
    this.onStatus = onStatus
    this.connect()
  }
  connect() {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws'
    this.ws = new WebSocket(`${proto}://${location.host}/ws`)
    this.ws.onopen = () => this.onStatus && this.onStatus('connected')
    this.ws.onmessage = (ev) => {
      try { this.onMsg(JSON.parse(ev.data)) } catch (e) {}
    }
    this.ws.onclose = () => {
      this.onStatus && this.onStatus('reconnecting')
      setTimeout(() => this.connect(), 3000)
    }
    this.ws.onerror = () => { try { this.ws.close() } catch (e) {} }
  }
  send(txt) { try { this.ws.send(txt) } catch (e) {} }
  close() { this.onStatus = null; this.onMsg = null; try { this.ws.close() } catch (e) {} }
}
