import { useState, useEffect, useRef, useCallback, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import { ShieldCheck, LogOut, Search, Upload, Play, ChevronRight, ArrowRight, Activity,
  X, Sparkles, KeyRound, UserRound, Layers, Siren, FolderOpen, Radio } from 'lucide-react'
import '@fontsource-variable/inter'
import { matches, severity, buckets, type Alert, type Incident, type Dashboard } from './model'
import './style.css'

type RequestApi = <T>(path:string, init?:RequestInit)=>Promise<T>
type Session = { name:string, auth:string, data:Dashboard }
const message=(err:unknown)=>err instanceof Error ? err.message : 'Request failed'
const date=(t:string|number)=>new Date(t).toLocaleString([],{
  month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false
})
const statuses=['open','investigating','closed']

async function request<T>(auth:string, path:string, init?:RequestInit):Promise<T> {
  const res=await fetch('/api/'+path,{
    cache:'no-store', credentials:'omit', signal:AbortSignal.timeout(30000), ...init,
    headers:{Authorization:auth,...init?.headers}
  })
  if(res.status===401) throw new Error('Sign-in failed. Check your username and password.')
  if(!res.ok) {
    const detail=(await res.json().catch(()=>({}))).detail
    throw new Error(typeof detail==='string'?detail:'Request failed ('+res.status+'). Check the API and input.')
  }
  return res.json()
}

function Brand(){
  return <div className="brand"><ShieldCheck size={30}/>CyberGuard <span>AI</span></div>
}

function Radar(){
  return <svg aria-hidden="true" viewBox="-260 -260 520 520" className="radar">
    <defs>
      <linearGradient id="sweep" x2="1" y2="1">
        <stop stopColor="#46f2d0" stopOpacity="0"/>
        <stop offset="1" stopColor="#46f2d0" stopOpacity=".7"/>
      </linearGradient>
    </defs>
    {[50,100,150,200,220].map(r=><circle key={r} r={r} fill="none" stroke="currentColor"/>)}
    {Array.from({length:120},(_,i)=><path key={i} transform={'rotate('+i*3+')'}
      d={'M0 -220 V'+(i%10 ? -212:0)} stroke="currentColor" />)}
    <path d="M0 0 L-52 -193 A200 200 0 0 1 173 -100Z" fill="url(#sweep)"/>
    <path d="M0 0 L173 -100" stroke="#46f2d0" strokeWidth="2"/>
    {[[115,-80],[-101,92],[58,128],[-128,-65],[74,-110]].map(([x,y])=>
      <g key={x} transform={'translate('+x+' '+y+')'} fill="#46f2d0">
        <circle r={13} opacity=".13"/><circle r={4}/>
      </g>)}
  </svg>
}

function Login({enter}:{enter:(s:Session)=>void}){
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const f=new FormData(e.currentTarget)
    const name=String(f.get('name')).trim()
    setBusy(true)
    setError('')
    try{
      const auth='Basic '+btoa(String.fromCharCode(...new TextEncoder().encode(name+':'+f.get('password'))))
      enter({name,auth,data:await request<Dashboard>(auth,'dashboard')})
    }catch(err){setError(message(err));setBusy(false)}
  }
  return <main className="login">
    <section><Brand/><h1>Analyst sign in</h1>
      <p>Access your security operations workspace.</p>
      <form onSubmit={submit}>
        <label>Username<div className="field"><UserRound/><input name="name" required autoComplete="username" defaultValue="analyst"/></div></label>
        <label>Password<div className="field"><KeyRound/><input type="password" name="password" placeholder="Enter your password" required autoComplete="current-password"/></div></label>
        {error && <div role="alert">{error}</div>}
        <button className="primary" disabled={busy}>{busy?'Connecting…':'Sign in'} <ArrowRight/></button>
      </form>
    </section><div className="art"><Radar/><small>NETWORK THREAT DETECTION</small></div>
  </main>
}

function Overview({data}:{data:Dashboard}){
  const {alerts,incidents,events}=data
  const {bins,start,end}=buckets(alerts)
  const max=Math.max(1,...bins)
  return <section className="overview">
    <div><span><Layers/>Flows ingested</span><strong>{events.toLocaleString()}</strong></div>
    <div><span><Siren/>Alerts</span><strong>{alerts.length}</strong>
      <div className="levels">{['High','Medium','Low'].map(s=>
        <small key={s} className={s}>{alerts.filter(a=>severity(a.risk)===s).length} {s}</small>)}</div>
    </div>
    <div><span><FolderOpen/>Active incidents</span><strong>{incidents.filter(i=>i.status!=='closed').length}</strong></div>
    <div><span><Activity/>Alert timeline</span>
      <div className="chart">{bins.map((n,i)=><i key={i} style={{height:Math.max(4,100*n/max)+'%'}} title={n+' alerts'}/>)}</div>
      <small>{alerts.length ? date(start)+' – '+date(end) : 'Waiting for alerts'}</small>
    </div>
  </section>
}

function Investigation({incident:i,alert:a,api,refresh,close}:{
  incident:Incident,alert:Alert,api:RequestApi,refresh:()=>Promise<void>,close:()=>void
}){
  const dialog=useRef<HTMLDialogElement>(null)
  const [status,setStatus]=useState(i.status)
  const [notice,setNotice]=useState('')
  const [busy,setBusy]=useState(false)
  const [report,setReport]=useState<{summary:string,references:string[]}>()
  const path='incidents/'+i.id
  useEffect(()=>{dialog.current?.showModal()},[])
  async function save(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    setNotice('')
    setBusy(true)
    try{
      await api(path,{method:'PATCH',headers:{'Content-Type':'application/json'},
        body:JSON.stringify(Object.fromEntries(new FormData(e.currentTarget)))})
      setReport(undefined)
      await refresh()
      setNotice('Changes saved')
    }catch(err){setNotice(message(err))}
    finally{setBusy(false)}
  }
  async function summarize(){
    setBusy(true)
    setNotice('')
    try{setReport(await api(path+'/report'))}
    catch(err){setNotice(message(err))}
    finally{setBusy(false)}
  }
  return <dialog ref={dialog} onClose={close} aria-label="Incident investigation">
    <div className="row"><small>INCIDENT #{i.id}</small><button onClick={close} aria-label="Close"><X/></button></div>
    <h2>{i.title}</h2>
    <section>
      <div className="row"><b>Event {a.event_id}</b><span className={severity(a.risk)}>Risk {a.risk}/100</span></div>
      <p className="mono">{a.src_ip} → {a.dst_ip}:{a.dst_port} · {a.protocol}</p>
      <p>{a.label} · {(100*a.confidence).toFixed(1)}% confidence · {a.anomaly.toFixed(3)} anomaly</p>
      <p>{a.explanation}</p>
      <small>Model {a.model_version} · Features {a.feature_version}</small>
    </section>
    <button disabled={busy} onClick={summarize}><Sparkles/>Summarize evidence</button>
    {report && <section><b>Investigation summary</b><p>{report.summary}</p>
      {report.references.map((r,k)=><p key={k} className="mono">{r}</p>)}</section>}
    <form onSubmit={save}>
      <div className="pair"><label>Status<select name="status" value={status} onChange={e=>setStatus(e.target.value)}>
        {statuses.map(s=><option key={s}>{s}</option>)}</select></label>
        <label>Assignee<input maxLength={80} name="assignee" defaultValue={i.assignee??''} placeholder="Unassigned"/></label></div>
      <label>Disposition<input maxLength={500} required={status==='closed'} name="disposition" defaultValue={i.disposition??''} placeholder="Record your findings"/></label>
      <button className="primary" disabled={busy}>Save changes</button>
      {notice && <div role="status">{notice}</div>}
    </form>
    <h3>Audit history</h3>{i.history.map((line,k)=><p className="audit" key={k}>{line}</p>)}
  </dialog>
}

function Console({session,exit}:{session:Session,exit:()=>void}){
  const [data,setData]=useState(session.data)
  const [query,setQuery]=useState('')
  const [status,setStatus]=useState('')
  const [selected,select]=useState<number>()
  const [notice,setNotice]=useState('')
  const [offline,setOffline]=useState('')
  const [busy,setBusy]=useState(false)
  const file=useRef<HTMLInputElement>(null)
  const sequence=useRef(0)
  const api:RequestApi=useCallback((path,init)=>request(session.auth,path,init),[session.auth])
  const refresh=useCallback(async()=>{
    const id=++sequence.current
    try{
      const d=await api<Dashboard>('dashboard')
      if(id===sequence.current){setData(d);setOffline('')}
    }catch(err){if(id===sequence.current)setOffline(message(err))}
  },[api])
  useEffect(()=>{
    let cancelled=false
    let timer=window.setTimeout(poll,4000)
    async function poll(){
      await refresh()
      if(!cancelled) timer=window.setTimeout(poll,4000)
    }
    return ()=>{cancelled=true;clearTimeout(timer)}
  },[refresh])

  async function ingest(csv?:File){
    setBusy(true)
    setNotice('')
    try{
      const result=await api<{accepted:number,errors:string[]}>(csv?'import':'demo',{
        method:'POST',...(csv?{headers:{'Content-Type':'text/csv'},body:csv}:{})
      })
      setNotice([result.accepted+' flows accepted',result.errors.length+' errors',...result.errors.slice(0,3)].join(' · '))
      await refresh()
    }catch(err){setNotice(message(err))}
    finally{setBusy(false)}
  }
  const incidents=new Map(data.incidents.map(i=>[i.id,i]))
  const rows=data.alerts.filter(a=>matches(a,incidents.get(a.incident_id)!,query,status))
  const alert=data.alerts.find(a=>a.id===selected)
  return <>
    <header><div className="row wrap"><Brand/>
      <div className="actions"><small className={offline?'High':'Low'}><Radio/>{offline?'Offline':'Live'}</small>
        <span>{session.name}</span><button onClick={exit} aria-label="Sign out" title="Sign out"><LogOut/></button>
      </div>
    </div></header>
    <main className="wrap">
      <div className="row heading"><h1>Security overview</h1>
        <div className="actions"><button disabled={busy} onClick={()=>ingest()}><Play/>Replay demo</button>
          <button className="primary" disabled={busy} onClick={()=>file.current?.click()}><Upload/>Import CSV</button>
          <input hidden type="file" accept=".csv,text/csv" ref={file} onChange={e=>{
            const csv=e.target.files?.[0];if(csv)ingest(csv);e.target.value=''
          }}/>
        </div>
      </div>
      {offline && <p role="alert">Updates paused. {offline}</p>}
      {notice && <div role="status" className="row">{notice}<button aria-label="Dismiss" onClick={()=>setNotice('')}><X/></button></div>}
      {data.alerts.length===500 && <p>Showing the latest 500 alerts and their incidents. Flow count covers all events.</p>}<Overview data={data}/>
      <section className="queue">
        <div className="row toolbar"><h2>Alert queue <small>{rows.length}</small></h2>
          <div className="actions"><div className="field"><Search/><input type="search" aria-label="Search alerts" placeholder="Search IP, incident, assignee…" value={query} onChange={e=>setQuery(e.target.value)}/></div>
            <select aria-label="Filter by status" value={status} onChange={e=>setStatus(e.target.value)}>
              <option value="">All statuses</option>{statuses.map(s=><option key={s}>{s}</option>)}
            </select></div>
        </div>
        <div className="table"><table>
          <thead><tr>{['Risk','Detection','Source IP','Destination','Time (local)','Incident','Status',''].map(h=><th key={h}>{h}</th>)}</tr></thead>
          <tbody>{rows.map(a=>{
            const i=incidents.get(a.incident_id)!
            return <tr key={a.id} onClick={()=>select(a.id)}>
              <td><b className={severity(a.risk)}>{a.risk} {severity(a.risk)}</b></td>
              <td><button className="link">{a.label}</button></td>
              <td className="mono">{a.src_ip}</td><td className="mono">{a.dst_ip}:{a.dst_port}</td>
              <td>{date(a.timestamp)}</td><td>#{i.id} · {i.assignee||'Unassigned'}</td>
              <td><span className={'pill '+i.status}>{i.status}</span></td><td><ChevronRight/></td>
            </tr>
          })}</tbody>
        </table></div>
        {!rows.length && <div className="empty"><ShieldCheck size={42}/><h3>{data.alerts.length?'No matching alerts':'No alerts yet'}</h3>
          <p>{data.alerts.length?'Try another search or status.':'Replay the demo or import a CSV to analyze network flows.'}</p></div>}
      </section>
    </main>
    {alert && <Investigation key={alert.id} alert={alert} incident={incidents.get(alert.incident_id)!}
      api={api} refresh={refresh} close={()=>select(undefined)}/>}
  </>
}

function App(){
  const [session,setSession]=useState<Session>()
  return session ? <Console session={session} exit={()=>setSession(undefined)}/> : <Login enter={setSession}/>
}

createRoot(document.getElementById('root')!).render(<App/>)
