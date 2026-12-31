import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Download, Search, Sparkles, X } from 'lucide-react'
import {
  changes,
  date,
  jsonBody,
  message,
  severity,
  statuses,
  type Entry,
  type Incident,
  type Intel,
  type NetworkEvent,
  type Alert,
  type RequestApi,
} from './model'

type Report = {
  summary: string
  mode: string
  interpretation: string
  uncertainty: string
  draft: string
  facts: string[]
  checks: string[]
  references: string[]
  trace: string[]
}

function Copilot({ api, path }: { api: RequestApi; path: string }) {
  const [report, setReport] = useState<Report>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function ask(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const question = new FormData(e.currentTarget).get('question')
    setBusy(true)
    setError('')
    setReport(undefined)
    try {
      setReport(
        await api<Report>(path + '/copilot', {
          ...jsonBody({ question }),
          signal: AbortSignal.timeout(90000),
        }),
      )
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }
  function download() {
    if (!report) return
    const link = document.createElement('a')
    link.href = URL.createObjectURL(new Blob([report.draft], { type: 'text/plain;charset=utf-8' }))
    link.download = 'incident-' + path.split('/')[1] + '-draft.txt'
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href), 5000)
  }
  return (
    <>
      <form onSubmit={ask}>
        <label>
          Investigation question
          <input name="question" required maxLength={500} defaultValue="Why was this incident flagged?" />
        </label>
        <button className="primary" disabled={busy}>
          <Sparkles />
          {busy ? 'Reviewing evidence…' : 'Summarize evidence'}
        </button>
      </form>
      {error && <p role="alert">{error}</p>}
      {report && (
        <article>
          <div className="row">
            <h3>Investigation summary</h3>
            <span className="pill">{report.mode}</span>
          </div>
          <p>{report.summary}</p>
          <h3>Observed facts</h3>
          {report.facts.map((f) => (
            <p key={f} className="audit">
              {f}
            </p>
          ))}
          <h3>Hypothesis</h3>
          <p>{report.interpretation}</p>
          <h3>Uncertainty</h3>
          <p>{report.uncertainty}</p>
          <h3>Recommended checks</h3>
          {report.checks.map((f) => (
            <p key={f}>{f}</p>
          ))}
          <details>
            <summary>References &amp; execution trace</summary>
            {report.references.map((f) => (
              <p key={f} className="mono">
                {f}
              </p>
            ))}
            {report.trace.map((f) => (
              <p key={f}>{f}</p>
            ))}
          </details>
          <p>Review before sharing. This draft includes sensitive network evidence.</p>
          <button onClick={download}>
            <Download />
            Export draft
          </button>
        </article>
      )}
    </>
  )
}

function IntelResult({ intel }: { intel: Intel }) {
  return (
    <p>
      {intel.provider} ·{' '}
      <b className={intel.status === 'listed' ? 'High' : ''}>{intel.status.replaceAll('_', ' ')}</b>
      {intel.malicious_votes !== undefined && ' · ' + intel.malicious_votes + ' malicious votes'}
      <br />
      <small>
        Checked {date(intel.checked_at)}
        {intel.expires_at && ' · Expires ' + date(intel.expires_at)}
      </small>
    </p>
  )
}

function Evidence({ a, api }: { a: Alert | NetworkEvent; api: RequestApi }) {
  const [result, setResult] = useState<Intel>()
  const [external, setExternal] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const risk = a.risk_breakdown
  async function check(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const indicator = new FormData(e.currentTarget).get('indicator')
    setError('')
    setResult(undefined)
    setBusy(true)
    try {
      setResult(await api<Intel>('intelligence', jsonBody({ indicator, external })))
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
      setExternal(false)
    }
  }
  return (
    <>
      <section>
        <div className="row">
          <b>Event {a.event_id}</b>
          <span className={severity(a.risk)}>Risk {a.risk}/100</span>
        </div>
        <p className="mono">
          {a.src_ip} → {a.dst_ip}:{a.dst_port} · {a.protocol}
        </p>
        <p>
          {date(a.timestamp)} · {a.label} · {(100 * a.confidence).toFixed(1)}% confidence ·{' '}
          {a.anomaly.toFixed(3)} anomaly
        </p>
        {'bytes' in a && (
          <p>
            {a.packets.toLocaleString()} packets · {a.bytes.toLocaleString()} bytes · {a.source}
          </p>
        )}
        <p>{a.explanation}</p>
        <small>
          Model {a.model_version} · Features {a.feature_version}
        </small>
        {risk && (
          <>
            <h3>Risk breakdown</h3>
            <p>
              Base {risk.base} · Rules +{risk.rules} · Reputation +{risk.reputation}
            </p>
            {risk.reasons.map((r) => (
              <p key={r} className="audit">
                {r}
              </p>
            ))}
          </>
        )}
      </section>
      <h3>Indicator intelligence</h3>
      {Object.entries(a.intelligence ?? {}).map(([key, value]) => (
        <div key={key} className="row">
          <span>{key === 'src_ip' ? 'Source' : 'Destination'}</span>
          <IntelResult intel={value} />
        </div>
      ))}
      <form onSubmit={check}>
        <label>
          IP address or domain
          <input
            name="indicator"
            defaultValue={a.src_ip}
            maxLength={253}
            required
            readOnly={busy}
            onChange={() => {
              setExternal(false)
              setResult(undefined)
            }}
          />
        </label>
        <label className="consent">
          <input
            type="checkbox"
            checked={external}
            disabled={busy}
            onChange={(e) => {
              setExternal(e.target.checked)
              setResult(undefined)
            }}
          />
          Send this indicator to VirusTotal for this lookup
        </label>
        <button disabled={busy}>
          <Search />
          {external ? 'Check VirusTotal' : 'Check offline reputation'}
        </button>
        {error && <div role="alert">{error}</div>}
        {result && <IntelResult intel={result} />}
      </form>
    </>
  )
}

function Entries({ title, entries }: { title: string; entries: Entry[] }) {
  return (
    <>
      <h3>{title}</h3>
      {entries.length ? (
        entries.map((entry, k) => (
          <p className="audit" key={k}>
            <b>
              {entry.author} · {date(entry.created)}
            </b>
            <br />
            {entry.text}
          </p>
        ))
      ) : (
        <p>No entries yet.</p>
      )}
    </>
  )
}

function Case({
  incident: i,
  api,
  path,
  refresh,
  canDecide,
}: {
  incident: Incident
  api: RequestApi
  path: string
  refresh: () => Promise<void>
  canDecide: boolean
}) {
  const [status, setStatus] = useState(i.status)
  const [base, setBase] = useState(i)
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  async function save(e: FormEvent<HTMLFormElement>, decision = false) {
    e.preventDefault()
    const form = e.currentTarget
    const data = new FormData(form)
    setNotice('')
    setBusy(true)
    try {
      if (decision) {
        await api(path + '/decisions', jsonBody({ text: data.get('text') }))
        form.reset()
      } else {
        const patch = changes(base, data)
        if (
          Object.keys(patch).some(
            (key) =>
              key !== 'note' &&
              JSON.stringify(base[key as keyof Incident]) !== JSON.stringify(i[key as keyof Incident]),
          )
        ) {
          setNotice('This field changed in another session. Reopen the incident to review before saving.')
          return
        }
        await api(path, jsonBody(patch, 'PATCH'))
        setBase({ ...base, ...patch })
        const note = form.elements.namedItem('note') as HTMLInputElement
        note.value = ''
      }
      await refresh()
      setNotice(decision ? 'Decision recorded' : 'Changes saved')
    } catch (err) {
      setNotice(message(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <form onSubmit={(e) => save(e)}>
        <div className="pair">
          <label>
            Status
            <select name="status" value={status} onChange={(e) => setStatus(e.target.value)}>
              {statuses.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
          <label>
            Severity
            <select name="severity" defaultValue={base.severity}>
              {['auto', 'low', 'medium', 'high', 'critical'].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
        </div>
        <label>
          Assignee
          <input maxLength={80} name="assignee" defaultValue={base.assignee ?? ''} placeholder="Unassigned" />
        </label>
        <label>
          Tags
          <input name="tags" defaultValue={base.tags.join(', ')} placeholder="Separate tags with commas" />
        </label>
        <label>
          Disposition
          <input
            maxLength={500}
            required={status === 'closed'}
            name="disposition"
            defaultValue={base.disposition ?? ''}
            placeholder="Record your findings"
          />
        </label>
        <label>
          Add note
          <input name="note" maxLength={500} placeholder="Share an observation" />
        </label>
        <button className="primary" disabled={busy}>
          Save changes
        </button>
      </form>
      {notice && <div role="status">{notice}</div>}
      <Entries title="Notes" entries={i.notes} />
      <Entries title="Decisions" entries={i.decisions} />
      {canDecide && (
        <form onSubmit={(e) => save(e, true)}>
          <small>Recording an approval does not perform any action.</small>
          <label>
            Decision
            <input name="text" maxLength={500} required placeholder="Document the review outcome" />
          </label>
          <button disabled={busy}>Record decision</button>
        </form>
      )}
      <h3>Audit history</h3>
      {i.history.map((line, k) => (
        <p className="audit" key={k}>
          {line}
        </p>
      ))}
    </>
  )
}

export function Investigation({
  incident,
  revision,
  alert: a,
  api,
  refresh,
  close,
  role,
}: {
  incident?: Incident
  revision: number
  alert: Alert | NetworkEvent
  api: RequestApi
  refresh: () => Promise<void>
  close: () => void
  role: string
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [tab, setTab] = useState('Evidence')
  const path = 'incidents/' + a.incident_id
  const [older, setOlder] = useState<Incident>()
  const [error, setError] = useState('')
  const i = incident ?? older
  useEffect(() => {
    if (incident || !a.incident_id) return
    let active = true
    api<Incident>(path).then(result => {
      if (active) {
        setOlder(result)
        setError('')
      }
    }).catch(err => { if (active) setError(message(err)) })
    return () => { active = false }
  }, [incident, a.incident_id, api, path, revision])
  useEffect(() => {
    dialog.current?.showModal()
  }, [])
  return (
    <dialog ref={dialog} onClose={close} aria-label="Incident investigation">
      <div className="row">
        <small>{a.incident_id ? 'INCIDENT #' + a.incident_id : 'NETWORK EVENT'}</small>
        <button onClick={close} aria-label="Close">
          <X />
        </button>
      </div>
      <h2>{i?.title ?? a.event_id}</h2>
      {error && <p role="alert">{error}</p>}
      {i && (
        <nav aria-label="Investigation">
          {['Evidence', 'Case', 'Copilot'].map((t) => (
            <button key={t} aria-pressed={t === tab} onClick={() => setTab(t)}>
              {t}
            </button>
          ))}
        </nav>
      )}
      <div hidden={tab !== 'Evidence'}>
        <Evidence a={a} api={api} />
      </div>
      {i && (
        <div hidden={tab !== 'Case'}>
          <Case
            incident={i}
            api={api}
            refresh={refresh}
            path={path}
            canDecide={role === 'admin' || role === 'lead'}
          />
        </div>
      )}
      {i && (
        <div hidden={tab !== 'Copilot'}>
          <Copilot api={api} path={path} />
        </div>
      )}
    </dialog>
  )
}
