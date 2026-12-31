import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { UserPlus } from 'lucide-react'
import { date, jsonBody, message, type RequestApi } from './model'

type Account = { name: string; role: string; enabled: boolean }
type Log = { id: number; actor: string; action: string; created: string }

export function Accounts({ api, actor }: { api: RequestApi; actor: string }) {
  const [users, setUsers] = useState<Account[]>([])
  const [logs, setLogs] = useState<Log[]>([])
  const [edit, setEdit] = useState<Account>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const refresh = useCallback(async () => {
    try {
      const [accounts, history] = await Promise.all([api<Account[]>('users'), api<Log[]>('system-log')])
      setUsers(accounts)
      setLogs(history)
    } catch (err) {
      setError(message(err))
    }
  }, [api])
  useEffect(() => {
    void refresh()
  }, [refresh])
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = e.currentTarget
    const fields = new FormData(form)
    const body = {
      name: fields.get('name'),
      role: fields.get('role'),
      enabled: fields.has('enabled'),
      password: fields.get('password') || undefined,
    }
    setBusy(true)
    setNotice('')
    setError('')
    try {
      await api('users', jsonBody(body))
      form.reset()
      setEdit(undefined)
      setNotice('Saved account ' + body.name)
      await refresh()
    } catch (err) {
      setError(message(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="registry">
      <aside>
        <h2>{edit ? 'Edit account' : 'Create account'}</h2>
        <p>Built-in accounts are managed through the server environment.</p>
        <form key={edit?.name || ''} onSubmit={submit}>
          <label>
            Username
            <input
              name="name"
              required
              pattern="[a-z][a-z0-9_.\-]{1,39}"
              readOnly={!!edit}
              defaultValue={edit?.name}
              autoComplete="off"
            />
          </label>
          <label>
            Role
            <select name="role" defaultValue={edit?.role ?? 'analyst'}>
              {['analyst', 'lead', 'ml', 'admin'].map((role) => (
                <option key={role}>{role}</option>
              ))}
            </select>
          </label>
          <label>
            {edit ? 'Replace password (optional)' : 'Password'}
            <input
              name="password"
              required={!edit}
              type="password"
              minLength={14}
              maxLength={256}
              autoComplete="new-password"
              placeholder="At least 14 characters"
            />
          </label>
          <label className="actions">
            <input type="checkbox" name="enabled" defaultChecked={edit?.enabled ?? true} />
            Enabled
          </label>
          <button className="primary" disabled={busy}>
            {edit ? (
              'Save account'
            ) : (
              <>
                <UserPlus />
                Create account
              </>
            )}
          </button>
          {edit && (
            <button type="button" disabled={busy} onClick={() => setEdit(undefined)}>
              Cancel
            </button>
          )}
        </form>
        {notice && <div role="status">{notice}</div>}
        {error && <p role="alert">{error}</p>}
      </aside>
      <div>
        <article>
          <h2>Managed accounts</h2>
          {!users.length && <p>No custom accounts.</p>}
          {users.map((user) => (
            <div className="row" key={user.name}>
              <p>
                <b>{user.name}</b> · {user.role} · {user.enabled ? 'Enabled' : 'Disabled'}
              </p>
              <button
                disabled={busy || actor === user.name}
                onClick={() => {
                  setEdit(user)
                  setNotice('')
                  setError('')
                }}
              >
                Edit
              </button>
            </div>
          ))}
        </article>
        <article>
          <h2>System log</h2>
          {!logs.length && <p>No entries yet.</p>}
          {logs.map((line) => (
            <p className="audit" key={line.id}>
              <b>
                {line.actor} · {date(line.created)}
              </b>
              <br />
              {line.action}
            </p>
          ))}
        </article>
      </div>
    </div>
  )
}
