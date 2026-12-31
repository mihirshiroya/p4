import { useEffect, useState } from 'react'
import { Search, ChevronRight, ChevronLeft, Cpu, RefreshCw } from 'lucide-react'
import { date, message, severity, type NetworkEvent, type Registry, type RequestApi } from './model'

const limit = 25
type Results = { items: NetworkEvent[]; total: number }

export function Events({
  api,
  revision,
  onSelect,
}: {
  api: RequestApi
  revision: number
  onSelect: (event: NetworkEvent) => void
}) {
  const [query, setQuery] = useState('')
  const [offset, setOffset] = useState(0)
  const [filters, setFilters] = useState({ severity: '', status: '', start: '', end: '' })
  const [results, setResults] = useState<Results>()
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset), q: query.trim() })
    for (const [key, value] of Object.entries(filters)) {
      if (!value) continue
      if (key === 'start' || key === 'end') params.set(key, new Date(value).toISOString())
      else params.set(key, value)
    }
    const timer = window.setTimeout(async () => {
      try {
        const next = await api<Results>('events?' + params, {
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(20000)]),
        })
        if (!controller.signal.aborted) {
          setResults(next)
          setError('')
        }
      } catch (err) {
        if (!controller.signal.aborted) setError(message(err))
      }
    }, 250)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [api, query, offset, revision, filters])
  return (
    <section className="queue">
      <div className="row toolbar">
        <h2>
          Network events <small>{results?.total.toLocaleString()}</small>
        </h2>
        <div className="field">
          <Search />
          <input
            type="search"
            maxLength={100}
            aria-label="Search events"
            placeholder="Search IP, protocol, event ID…"
            value={query}
            onChange={(e) => {
              setResults(undefined)
              setQuery(e.target.value)
              setOffset(0)
            }}
          />
        </div>
      </div>
      <details className="filters">
        <summary>Filters · {Object.values(filters).filter(Boolean).length} active</summary>
        <div className="filter-row">
          <label>
            Risk level
            <select
              value={filters.severity}
              onChange={(e) => {
                setOffset(0)
                setFilters({ ...filters, severity: e.target.value })
              }}
            >
              <option value="">All levels</option>
              {['high', 'medium', 'low'].map((o) => (
                <option key={o}>{o}</option>
              ))}
            </select>
          </label>
          <label>
            Incident status
            <select
              value={filters.status}
              onChange={(e) => {
                setOffset(0)
                setFilters({ ...filters, status: e.target.value })
              }}
            >
              <option value="">All events</option>
              {['open', 'investigating', 'closed'].map((o) => (
                <option key={o}>{o}</option>
              ))}
            </select>
          </label>
          <label>
            Received from (local)
            <input
              type="datetime-local"
              value={filters.start}
              onChange={(e) => {
                setOffset(0)
                setFilters({ ...filters, start: e.target.value })
              }}
            />
          </label>
          <label>
            Received before (local)
            <input
              type="datetime-local"
              value={filters.end}
              onChange={(e) => {
                setOffset(0)
                setFilters({ ...filters, end: e.target.value })
              }}
            />
          </label>
          <button
            onClick={() => {
              setOffset(0)
              setFilters({ severity: '', status: '', start: '', end: '' })
            }}
          >
            Reset filters
          </button>
        </div>
      </details>
      {error && (
        <div className="toolbar" role="alert">
          {error}
        </div>
      )}
      {!results && !error && <div className="toolbar">Searching…</div>}
      {results && !error && (
        <>
          <div className="table">
            <table className="event-table">
              <thead>
                <tr>
                  {[
                    'Event ID',
                    'Risk',
                    'Source IP',
                    'Destination',
                    'Protocol',
                    'Packets',
                    'Bytes',
                    'Received',
                    '',
                  ].map((h) => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {results.items.map((a) => (
                  <tr key={a.id} onClick={() => onSelect(a)}>
                    <td>
                      <button className="link">{a.event_id}</button>
                      <small>{a.source}</small>
                    </td>
                    <td className={severity(a.risk)}>
                      {a.risk} · {a.label}
                    </td>
                    <td className="mono">{a.src_ip}</td>
                    <td className="mono">
                      {a.dst_ip}:{a.dst_port}
                    </td>
                    <td>{a.protocol}</td>
                    <td>{a.packets.toLocaleString()}</td>
                    <td>{a.bytes.toLocaleString()}</td>
                    <td>{date(a.received)}</td>
                    <td>
                      <ChevronRight />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="row toolbar">
            <small>
              {results.total
                ? offset + 1 + '–' + (offset + results.items.length) + ' of ' + results.total
                : 'No matching events'}
            </small>
            <div className="actions">
              <button
                aria-label="Previous page"
                disabled={!offset}
                onClick={() => {
                  setResults(undefined)
                  setOffset(offset - limit)
                }}
              >
                <ChevronLeft />
              </button>
              <button
                aria-label="Next page"
                disabled={offset + limit >= results.total}
                onClick={() => {
                  setResults(undefined)
                  setOffset(offset + limit)
                }}
              >
                <ChevronRight />
              </button>
            </div>
          </div>
        </>
      )}
    </section>
  )
}

function Metrics({ values }: { values: Record<string, unknown> }) {
  const entries = Object.entries(values)
  return entries.length ? (
    <dl>
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{key.replaceAll('_', ' ')}</dt>
          <dd>
            {value && typeof value === 'object' ? (
              <details>
                <summary>Details</summary>
                <Metrics values={value as Record<string, unknown>} />
              </details>
            ) : typeof value === 'number' ? (
              value.toLocaleString(undefined, { maximumSignificantDigits: 5 })
            ) : (
              String(value ?? 'Unavailable')
            )}
          </dd>
        </div>
      ))}
    </dl>
  ) : (
    <p>No measurements available.</p>
  )
}

export function Models({ api }: { api: RequestApi }) {
  const [data, setData] = useState<Registry>()
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    let active = true
    api<Registry>('models')
      .then((result) => {
        if (active) {
          setData(result)
          setError('')
        }
      })
      .catch((err) => {
        if (active) setError(message(err))
      })
    return () => {
      active = false
    }
  }, [api, revision])
  return (
    <>
      <div className="row">
        <h2>Model registry</h2>
        <button onClick={() => setRevision((r) => r + 1)}>
          <RefreshCw />
          Refresh
        </button>
      </div>
      {error && <p role="alert">{error}</p>}
      {!data && !error && <p>Loading model data…</p>}
      {data && (
        <div className="registry">
          <aside>
            <span className="actions">
              <Cpu />
              Active model
            </span>
            <h2>{data.active}</h2>
            <h3>Drift monitoring</h3>
            <Metrics values={data.drift} />
          </aside>
          <div>
            {data.models.map((m) => (
              <article key={m.version}>
                <div className="row">
                  <h2>{m.version}</h2>
                  <span className={'pill ' + (m.deployed ? 'open' : '')}>
                    {m.deployed ? 'Deployed' : 'Offline'}
                  </span>
                </div>
                <p>
                  Features · {m.features}
                  <br />
                  Dataset · {m.dataset}
                </p>
                <h3>Evaluation</h3>
                <Metrics values={m.metrics} />
              </article>
            ))}
          </div>
        </div>
      )}
    </>
  )
}
