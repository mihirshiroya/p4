export interface Alert {
  id: number
  event_id: string
  timestamp: string
  src_ip: string
  dst_ip: string
  dst_port: number
  protocol: string
  label: string
  confidence: number
  anomaly: number
  risk: number
  model_version: string
  feature_version: string
  explanation: string
  intelligence?: Record<string, Intel>
  risk_breakdown?: { base: number; rules: number; reputation: number; reasons: string[] }
  incident_id: number
}

export interface Incident {
  id: number
  title: string
  status: string
  assignee: string | null
  disposition: string | null
  history: string[]
  severity: string
  tags: string[]
  notes: Entry[]
  decisions: Entry[]
}

export interface Dashboard {
  events: number
  alerts: Alert[]
  incidents: Incident[]
}

export function severity(risk: number) {
  return risk >= 80 ? 'High' : risk >= 60 ? 'Medium' : 'Low'
}

export function matches(alert: Alert, incident: Incident, query: string, status: string) {
  if (status && incident.status !== status) return false
  const text = [
    alert.id,
    alert.event_id,
    alert.label,
    alert.src_ip,
    alert.dst_ip,
    alert.dst_port,
    alert.protocol,
    severity(alert.risk),
    incident.id,
    incident.title,
    incident.assignee,
    incident.disposition,
    incident.status,
    incident.tags,
    incident.severity,
  ].join(' ')
  return text.toLowerCase().includes(query.trim().toLowerCase())
}

// Equal intervals across the full range of reported alert times.
export function buckets(alerts: Pick<Alert, 'timestamp'>[], count = 24) {
  const times = alerts.map((a) => Date.parse(a.timestamp)).filter(Number.isFinite)
  const bins = Array<number>(count).fill(0)
  const start = times.reduce((a, b) => Math.min(a, b), Infinity)
  const end = times.reduce((a, b) => Math.max(a, b), -Infinity)
  times.forEach(
    (t) =>
      bins[
        start === end ? count - 1 : Math.min(count - 1, Math.floor((count * (t - start)) / (end - start)))
      ]++,
  )
  return { bins, start, end }
}

export type RequestApi = <T>(path: string, init?: RequestInit) => Promise<T>
export const message = (err: unknown) => (err instanceof Error ? err.message : 'Request failed')
export const date = (t: string | number) =>
  new Date(t).toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
export const statuses = ['open', 'investigating', 'closed']
export const jsonBody = (body: unknown, method = 'POST') => ({
  method,
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
})

export type Entry = { author: string; created: string; text: string }
export type Intel = {
  provider: string
  status: string
  checked_at: string
  expires_at?: string
  malicious_votes?: number
}
export type NetworkEvent = Omit<Alert, 'incident_id'> & {
  incident_id: number | null
  received: string
  source: string
  packets: number
  bytes: number
}
export type Registry = {
  active: string
  models: {
    version: string
    features: string
    dataset: string
    metrics: Record<string, unknown>
    deployed: boolean
  }[]
  drift: Record<string, unknown>
}

export function contentType(name: string) {
  if (/\.parquet$/i.test(name)) return 'application/vnd.apache.parquet'
  if (/\.(jsonl|ndjson|log)$/i.test(name)) return 'application/x-ndjson'
  return 'text/csv'
}

// Parse complete SSE lines only. One revision per data line.
export function revisions(buffer: string) {
  const lines = buffer.split('\n')
  const pending = lines.pop()!
  const values = lines.filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trim())
  return { pending, values }
}

export function changes(initial: Incident, form: FormData) {
  const patch: Record<string, string | string[]> = {}
  for (const key of ['status', 'assignee', 'disposition', 'severity'] as const) {
    const value = String(form.get(key) ?? '').trim()
    if (value !== (initial[key] ?? '')) patch[key] = value
  }
  const tags = [
    ...new Set(
      String(form.get('tags') ?? '')
        .split(',')
        .map((tag) => tag.trim())
        .filter(Boolean),
    ),
  ]
  if (JSON.stringify(tags) !== JSON.stringify(initial.tags)) patch.tags = tags
  const note = String(form.get('note') ?? '').trim()
  if (note) patch.note = note
  return patch
}
