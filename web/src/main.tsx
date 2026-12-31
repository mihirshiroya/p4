import { useState, useRef, useCallback, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import {
  ShieldCheck,
  LogOut,
  Search,
  Upload,
  Play,
  ChevronRight,
  ArrowRight,
  Activity,
  X,
  KeyRound,
  UserRound,
  Layers,
  Siren,
  FolderOpen,
  Radio,
} from 'lucide-react'
import '@fontsource-variable/inter'
import {
  matches,
  severity,
  buckets,
  date,
  message,
  statuses,
  contentType,
  type RequestApi,
  type Alert,
  type Dashboard,
  type NetworkEvent,
} from './model'
import { Investigation } from './Investigation'
import { Events, Models } from './Tabs'
import { Accounts } from './Accounts'
import { useUpdates } from './updates'
import './style.css'

type Session = { name: string; role: string; auth: string; data: Dashboard }
async function request<T>(auth: string, path: string, init?: RequestInit): Promise<T> {
  const res = await fetch('/api/' + path, {
    cache: 'no-store',
    credentials: 'omit',
    signal: AbortSignal.timeout(30000),
    ...init,
    headers: { Authorization: auth, ...init?.headers },
  })
  if (res.status === 401) throw new Error('Sign-in failed. Check your username and password.')
  if (!res.ok) {
    const detail = (await res.json().catch(() => ({}))).detail
    if (Array.isArray(detail) && detail.length) throw new Error(detail[0].loc?.at(-1) + ' · ' + detail[0].msg)
    throw new Error(
      typeof detail === 'string' ? detail : 'Request failed (' + res.status + '). Check the API and input.',
    )
  }
  return res.json()
}

function Brand() {
  return (
    <div className="brand">
      <ShieldCheck size={30} />
      CyberGuard <span>AI</span>
    </div>
  )
}

function Radar() {
  return (
    <svg aria-hidden="true" viewBox="-260 -260 520 520" className="radar">
      <defs>
        <linearGradient id="sweep" x2="1" y2="1">
          <stop stopColor="#46f2d0" stopOpacity="0" />
          <stop offset="1" stopColor="#46f2d0" stopOpacity=".7" />
        </linearGradient>
      </defs>
      {[50, 100, 150, 200, 220].map((r) => (
        <circle key={r} r={r} fill="none" stroke="currentColor" />
      ))}
      {Array.from({ length: 120 }, (_, i) => (
        <path
          key={i}
          transform={'rotate(' + i * 3 + ')'}
          d={'M0 -220 V' + (i % 10 ? -212 : 0)}
          stroke="currentColor"
        />
      ))}
      <path d="M0 0 L-52 -193 A200 200 0 0 1 173 -100Z" fill="url(#sweep)" />
      <path d="M0 0 L173 -100" stroke="#46f2d0" strokeWidth="2" />
      {[
        [115, -80],
        [-101, 92],
        [58, 128],
        [-128, -65],
        [74, -110],
      ].map(([x, y]) => (
        <g key={x} transform={'translate(' + x + ' ' + y + ')'} fill="#46f2d0">
          <circle r={13} opacity=".13" />
          <circle r={4} />
        </g>
      ))}
    </svg>
  )
}

function Login({ enter }: { enter: (s: Session) => void }) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const f = new FormData(e.currentTarget)
    const name = String(f.get('name')).trim()
    setBusy(true)
    setError('')
    try {
      const auth =
        'Basic ' + btoa(String.fromCharCode(...new TextEncoder().encode(name + ':' + f.get('password'))))
      const me = await request<{ name: string; role: string }>(auth, 'me')
      const data =
        me.role === 'ml'
          ? { events: 0, alerts: [], incidents: [] }
          : await request<Dashboard>(auth, 'dashboard')
      enter({ ...me, auth, data })
    } catch (err) {
      setError(message(err))
      setBusy(false)
    }
  }
  return (
    <main className="login">
      <section>
        <Brand />
        <h1>Workspace sign in</h1>
        <p>Access your security operations workspace.</p>
        <form onSubmit={submit}>
          <label>
            Username
            <div className="field">
              <UserRound />
              <input name="name" required autoComplete="username" defaultValue="analyst" />
            </div>
          </label>
          <label>
            Password
            <div className="field">
              <KeyRound />
              <input
                type="password"
                name="password"
                placeholder="Enter your password"
                required
                autoComplete="current-password"
              />
            </div>
          </label>
          {error && <div role="alert">{error}</div>}
          <button className="primary" disabled={busy}>
            {busy ? 'Connecting…' : 'Sign in'} <ArrowRight />
          </button>
        </form>
      </section>
      <div className="art">
        <Radar />
        <small>NETWORK THREAT DETECTION</small>
      </div>
    </main>
  )
}

function Overview({ data }: { data: Dashboard }) {
  const { alerts, incidents, events } = data
  const { bins, start, end } = buckets(alerts)
  const max = Math.max(1, ...bins)
  return (
    <section className="overview">
      <div>
        <span>
          <Layers />
          Flows ingested
        </span>
        <strong>{events.toLocaleString()}</strong>
      </div>
      <div>
        <span>
          <Siren />
          Alerts
        </span>
        <strong>{alerts.length}</strong>
        <div className="levels">
          {['High', 'Medium', 'Low'].map((s) => (
            <small key={s} className={s}>
              {alerts.filter((a) => severity(a.risk) === s).length} {s}
            </small>
          ))}
        </div>
      </div>
      <div>
        <span>
          <FolderOpen />
          Active incidents
        </span>
        <strong>{incidents.filter((i) => i.status !== 'closed').length}</strong>
      </div>
      <div>
        <span>
          <Activity />
          Alert timeline
        </span>
        <div className="chart">
          {bins.map((n, i) => (
            <i key={i} style={{ height: Math.max(4, (100 * n) / max) + '%' }} title={n + ' alerts'} />
          ))}
        </div>
        <small>{alerts.length ? date(start) + ' – ' + date(end) : 'Waiting for alerts'}</small>
      </div>
    </section>
  )
}

function Console({ session, exit }: { session: Session; exit: () => void }) {
  const [data, setData] = useState(session.data)
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState('')
  const [selected, select] = useState<Alert | NetworkEvent>()
  const ml = session.role === 'ml'
  const [tab, setTab] = useState(ml ? 'Models & operations' : 'Alerts')
  const [revision, setRevision] = useState(0)
  const [notice, setNotice] = useState('')
  const [offline, setOffline] = useState('')
  const [busy, setBusy] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const sequence = useRef(0)
  const api: RequestApi = useCallback((path, init) => request(session.auth, path, init), [session.auth])
  const refresh = useCallback(async () => {
    const id = ++sequence.current
    try {
      const d = await api<Dashboard>('dashboard')
      if (id === sequence.current) {
        setData(d)
        setOffline('')
        setRevision((n) => n + 1)
      }
    } catch (err) {
      if (id === sequence.current) setOffline(message(err))
    }
  }, [api])
  const live = useUpdates(session.auth, refresh, !ml)

  async function ingest(file?: File) {
    setBusy(true)
    setNotice('')
    try {
      const result = await api<{
        accepted: number
        errors: string[]
        valid?: number
        duplicates?: number
        invalid?: number
        total?: number
      }>(file ? 'import' : 'demo', {
        method: 'POST',
        signal: AbortSignal.timeout(120000),
        ...(file ? { headers: { 'Content-Type': contentType(file.name) }, body: file } : {}),
      })
      const counts =
        result.total === undefined
          ? []
          : [
              result.total + ' rows',
              result.valid + ' valid',
              result.invalid + ' invalid',
              result.duplicates + ' duplicates',
            ]
      setNotice([...counts, result.accepted + ' flows accepted', ...result.errors.slice(0, 3)].join(' · '))
      await refresh()
    } catch (err) {
      setNotice(message(err))
    } finally {
      setBusy(false)
    }
  }
  const incidents = new Map(data.incidents.map((i) => [i.id, i]))
  const rows = data.alerts.filter((a) => matches(a, incidents.get(a.incident_id)!, query, status))
  const alert = selected
  return (
    <>
      <header>
        <div className="row wrap">
          <Brand />
          <div className="actions">
            {!ml && (
              <small className={offline ? 'High' : 'Low'}>
                <Radio />
                {offline ? 'Offline' : live ? 'Live' : 'Polling'}
              </small>
            )}
            <span>{session.name}</span>
            <button onClick={exit} aria-label="Sign out" title="Sign out">
              <LogOut />
            </button>
          </div>
        </div>
      </header>
      <main className="wrap">
        <div className="row heading">
          <h1>{ml ? 'Models & operations' : 'Security overview'}</h1>
          {!ml && (
            <div className="actions">
              <button disabled={busy} onClick={() => ingest()}>
                <Play />
                Replay demo
              </button>
              <button
                className="primary"
                disabled={busy}
                title="CSV, Parquet or Zeek JSONL"
                onClick={() => file.current?.click()}
              >
                <Upload />
                {busy ? 'Processing…' : 'Import flows'}
              </button>
              <input
                hidden
                type="file"
                accept=".csv,.parquet,.jsonl,.ndjson,.log"
                ref={file}
                onChange={(e) => {
                  const csv = e.target.files?.[0]
                  if (csv) ingest(csv)
                  e.target.value = ''
                }}
              />
            </div>
          )}
        </div>
        {!ml && (
          <nav aria-label="Workspace">
            {[
              'Alerts',
              'Events',
              'Models & operations',
              ...(session.role === 'admin' ? ['Accounts'] : []),
            ].map((t) => (
              <button key={t} aria-pressed={tab === t} onClick={() => setTab(t)}>
                {t}
              </button>
            ))}
          </nav>
        )}
        {offline && <p role="alert">Updates paused. {offline}</p>}
        {notice && (
          <div role="status" className="row">
            {notice}
            <button aria-label="Dismiss" onClick={() => setNotice('')}>
              <X />
            </button>
          </div>
        )}
        {tab === 'Models & operations' && <Models api={api} />}
        {tab === 'Events' && <Events api={api} revision={revision} onSelect={select} />}
        {session.role === 'admin' && tab === 'Accounts' && <Accounts api={api} actor={session.name} />}
        {tab === 'Alerts' && (
          <>
            {data.alerts.length === 500 && (
              <p>Showing the latest 500 alerts and their incidents. Flow count covers all events.</p>
            )}
            <Overview data={data} />
            <section className="queue">
              <div className="row toolbar">
                <h2>
                  Alert queue <small>{rows.length}</small>
                </h2>
                <div className="actions">
                  <div className="field">
                    <Search />
                    <input
                      type="search"
                      aria-label="Search alerts"
                      placeholder="Search IP, incident, assignee…"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                    />
                  </div>
                  <select
                    aria-label="Filter by status"
                    value={status}
                    onChange={(e) => setStatus(e.target.value)}
                  >
                    <option value="">All statuses</option>
                    {statuses.map((s) => (
                      <option key={s}>{s}</option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="table">
                <table className="alert-table">
                  <thead>
                    <tr>
                      {[
                        'Risk',
                        'Detection',
                        'Source IP',
                        'Destination',
                        'Time (local)',
                        'Incident',
                        'Status',
                        '',
                      ].map((h) => (
                        <th key={h}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((a) => {
                      const i = incidents.get(a.incident_id)!
                      return (
                        <tr key={a.id} onClick={() => select(a)}>
                          <td>
                            <b className={severity(a.risk)}>
                              {a.risk} {severity(a.risk)}
                            </b>
                          </td>
                          <td>
                            <button className="link">{a.label}</button>
                          </td>
                          <td className="mono">{a.src_ip}</td>
                          <td className="mono">
                            {a.dst_ip}:{a.dst_port}
                          </td>
                          <td>{date(a.timestamp)}</td>
                          <td>
                            #{i.id} · {i.assignee || 'Unassigned'}
                            {i.severity !== 'auto' && <small>Review priority · {i.severity}</small>}
                          </td>
                          <td>
                            <span className={'pill ' + i.status}>{i.status}</span>
                          </td>
                          <td>
                            <ChevronRight />
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
              {!rows.length && (
                <div className="empty">
                  <ShieldCheck size={42} />
                  <h3>{data.alerts.length ? 'No matching alerts' : 'No alerts yet'}</h3>
                  <p>
                    {data.alerts.length
                      ? 'Try another search or status.'
                      : 'Replay the demo or import CSV, Parquet or Zeek JSONL.'}
                  </p>
                </div>
              )}
            </section>
          </>
        )}
      </main>
      {alert && (
        <Investigation
          key={alert.id}
          revision={revision}
          alert={alert}
          role={session.role}
          incident={alert.incident_id ? incidents.get(alert.incident_id) : undefined}
          api={api}
          refresh={refresh}
          close={() => select(undefined)}
        />
      )}
    </>
  )
}

function App() {
  const [session, setSession] = useState<Session>()
  return session ? (
    <Console session={session} exit={() => setSession(undefined)} />
  ) : (
    <Login enter={setSession} />
  )
}

createRoot(document.getElementById('root')!).render(<App />)
