export interface Alert {
  id:number
  event_id:string
  timestamp:string
  src_ip:string
  dst_ip:string
  dst_port:number
  protocol:string
  label:string
  confidence:number
  anomaly:number
  risk:number
  model_version:string
  feature_version:string
  explanation:string
  incident_id:number
}

export interface Incident {
  id:number
  title:string
  status:string
  assignee:string | null
  disposition:string | null
  history:string[]
}

export interface Dashboard {
  events:number
  alerts:Alert[]
  incidents:Incident[]
}

export function severity(risk:number) {
  return risk >= 80 ? 'High' : risk >= 60 ? 'Medium' : 'Low'
}

export function matches(alert:Alert, incident:Incident, query:string, status:string) {
  if(status && incident.status !== status) return false
  const text = [alert.id,alert.event_id,alert.label,alert.src_ip,alert.dst_ip,alert.dst_port,alert.protocol,
    severity(alert.risk),incident.id,incident.title,incident.assignee,incident.disposition,incident.status].join(" ")
  return text.toLowerCase().includes(query.trim().toLowerCase())
}

// Equal intervals across the full range of reported alert times.
export function buckets(alerts:Pick<Alert,'timestamp'>[], count=24) {
  const times=alerts.map(a=>Date.parse(a.timestamp)).filter(Number.isFinite)
  const bins=Array<number>(count).fill(0)
  const start=times.reduce((a,b)=>Math.min(a,b),Infinity)
  const end=times.reduce((a,b)=>Math.max(a,b),-Infinity)
  times.forEach(t=>bins[start===end ? count-1 : Math.min(count-1,Math.floor(count*(t-start)/(end-start)))]++)
  return {bins,start,end}
}
