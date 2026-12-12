"use client";

import { FormEvent, ReactNode, useCallback, useEffect, useState } from "react";
import { Activity, ArrowRight, BookOpen, ChevronLeft, ChevronRight, CircleCheck, Database, FileText, Fingerprint, GitBranch, KeyRound, Plus, Radar, Search, Send, Server, Shield, Sparkles, Upload, X } from "lucide-react";
import { Alert, clock, date, DEMO, Doc, EventRow, Incident, IncidentDetail, Indicator, readable, request, SEVERITY, Session } from "./api";
import { IncidentsTable, Severity, Status } from "./dashboard";

export type Requester = <T>(path: string, method?: string, body?: unknown) => Promise<T>;
type Rule = { id: string; name: string; event_type: string; threshold: number; window: number; severity: string; enabled: boolean; version: number };
type Asset = { id: string; hostname: string; kind: string; events: number; last_seen: number | null };
type Key = { id: string; name: string; created: number };
type Audit = { id: number; actor: string; target: string; action: string; timestamp: number };
type Model = { name: string; version: string; algorithm: string; training_windows: number; evaluation_windows: {timestamp:number; count:number; score:number}[]; mean: number; standard_deviation: number; threshold: number; signals: number; status: string };
type Modal = { title: string; content: ReactNode };
const PAGE_SIZE = 50;

export function Dialog({title,close,children,wide=false}: {title:string;close:()=>void;children:ReactNode;wide?:boolean}) {
  const [element,setElement] = useState<HTMLDialogElement | null>(null);
  useEffect(() => {
    if (element && !element.open) element.showModal();
    return () => { if (element?.open) element.close(); };
  },[element]);
  return <dialog ref={setElement} className={"dialog"+(wide?" wide":"")} onCancel={event => { event.preventDefault(); close(); }}>
    <header><h2>{title}</h2><button className="icon-button" aria-label="Close dialog" onClick={close}><X size={20}/></button></header>
    <div className="dialog-body">{children}</div>
  </dialog>;
}

export function Auth({demo,registration,onSession,initialError}: {demo:boolean;registration:boolean;onSession:(session:Session)=>void;initialError:string}) {
  const [register,setRegister] = useState(false);
  return <main className="auth-screen"><section className="card auth-card">
    <span className="brand-mark"><Shield size={27}/><Activity size={13}/></span>
    <h1>{register ? "Create your workspace" : "Sign in to Sentinel AI"}</h1>
    <p>Security operations and incident investigation.</p>
    {initialError && <p className="error-banner">{initialError}</p>}
    <Form label={register?"Create workspace":"Sign in"} submit={async values => {
      onSession(await request<Session>(register?"/auth/register":"/auth/login","","POST",values));
    }}>
      {register && <Field name="organization" label="Organization" required minLength={2}/>}
      <Field name="email" label="Email" type="email" required/>
      <Field name="password" label="Password" type="password" required minLength={12}/>
    </Form>
    {registration && <button className="button full" onClick={() => setRegister(!register)}>{register?"Use an existing account":"Create a private workspace"}</button>}
    {demo && <button className="button full" onClick={() => onSession(DEMO)}><Sparkles size={16}/> Open demo workspace</button>}
  </section></main>;
}

function Form({children,submit,label}: {children:ReactNode;submit:(data:Record<string,string>)=>Promise<void>;label:string}) {
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  async function run(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.currentTarget)) as Record<string,string>;
    setBusy(true); setError("");
    try { await submit(data); }
    catch (cause) { setError((cause as Error).message); }
    finally { setBusy(false); }
  }
  return <form className="form" onSubmit={run}>
    {children}{error && <div className="error-banner" role="alert">{error}</div>}
    <button className="button primary" disabled={busy}>{busy?"Working…":label}</button>
  </form>;
}

function Field({label,...props}: {label:string} & React.InputHTMLAttributes<HTMLInputElement>) {
  return <label>{label}<input {...props}/></label>;
}

function Select({label,name,values,defaultValue}: {label:string;name:string;values:string[];defaultValue?:string}) {
  return <label>{label}<select name={name} defaultValue={defaultValue}>{values.map(value=><option key={value}>{value}</option>)}</select></label>;
}

function Empty({children}: {children:ReactNode}) {
  return <div className="empty"><Database size={22}/>{children}</div>;
}

function Table({headers,children}: {headers:string[];children:ReactNode}) {
  return <div className="table-scroll"><table><thead><tr>{headers.map(header=><th key={header}>{header}</th>)}</tr></thead><tbody>{children}</tbody></table></div>;
}

export function IncidentView({incident,api,role,close,refresh}: {incident:IncidentDetail;api:Requester;role:string;close:()=>void;refresh:()=>Promise<void>}) {
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState("");
  const [evidence,setEvidence] = useState<Record<string,unknown> | null>(null);
  const report = incident.investigations[0]?.report;
  const terminal = ["Resolved","Closed"].includes(incident.status);
  const manager = ["admin","manager"].includes(role);
  const next: Record<string,string[]> = {Open:["Investigating","Resolved"],Investigating:["Open","Resolved"],Resolved:["Open","Closed"],Closed:["Open"]};
  async function perform(path:string,method="POST",body?:unknown) {
    setBusy(true); setError("");
    try { await api(path,method,body); await refresh(); }
    catch (cause) { setError((cause as Error).message); }
    finally { setBusy(false); }
  }
  return <Dialog title={incident.title} close={close} wide>
    <div className="detail-meta"><Severity value={incident.severity}/><Status value={incident.status}/><span className="mono">{incident.hostname}</span><span>Risk {incident.score}/100</span></div>
    {error && <div className="error-banner" role="alert">{error}</div>}
    {role !== "viewer" && <div className="detail-block">
      <div className="section-line"><h3>Case management</h3>{!terminal && <button className="button primary small" disabled={busy}
        onClick={() => perform("/incidents/"+incident.id+"/investigate")}><Sparkles size={16}/>{report?"Run again":"Run investigation"}</button>}</div>
      <Form key={incident.status+incident.assignee} label="Save incident" submit={data=>perform("/incidents/"+incident.id,"PATCH",data)}>
        <Select label="Status" name="status" values={[incident.status,...(next[incident.status] || [])]}/>
        <Field label="Assignee" name="assignee" defaultValue={incident.assignee} maxLength={150}/>
      </Form>
    </div>}
    <div className="detail-block"><h3>Alert timeline</h3><div className="timeline">
      {incident.alerts.map(alert=><div key={alert.id}><i/><span><b>{alert.title}</b><small>{date(alert.timestamp)} · {JSON.parse(alert.evidence).length} linked events</small></span><Severity value={alert.severity}/></div>)}
    </div></div>
    {report && <>
      <div className="detail-block"><h3><GitBranch size={17}/> Investigation</h3><p>{report.summary}</p><p>{report.uncertainty}</p>
        <div className="trace">{report.trace.map(step=><span key={step}><CircleCheck size={13}/>{step}</span>)}</div>
        <h4>Verified evidence</h4>{report.evidence.map(event=><button className="evidence-row" key={event.id} onClick={async () => {
          try { setEvidence(await api("/events/"+event.id)); } catch (cause) { setError((cause as Error).message); }
        }}><FileText size={15}/>{readable(event.event_type)}<small>{event.source} · {clock(event.timestamp)}</small><ChevronRight size={14}/></button>)}
        {report.guidance.map(doc=><details key={doc.id+String(doc.chunk)}><summary>{doc.title}</summary><p>{doc.body}</p></details>)}
        {!!report.indicator_matches?.length && <><h4>Watchlist matches</h4>{report.indicator_matches.map(hit=>
          <p key={hit.id}><span className="mono">{hit.ip}</span> · {hit.label} · {hit.source}</p>)}</>}
      </div>
      <div className="detail-block"><h3>Response review</h3>{incident.actions.map(action=>{
        const expired=action.status==="Pending" && action.expires*1000<=Date.now();
        return <div className="action-row" key={action.id}>
          <div><b>{action.kind}</b><p>{action.target} · {action.result || (expired ? "Expired" : action.status)}</p></div>
          {manager && action.status==="Pending" && !expired && <div className="actions">
            <button className="button small" disabled={busy} onClick={()=>perform("/actions/"+action.id+"/reject")}>Reject</button>
            <button className="button primary small" disabled={busy} onClick={()=>perform("/actions/"+action.id+"/approve")}>Approve simulation</button>
          </div>}
        </div>;
      })}</div>
    </>}
    {evidence && <Dialog title="Event evidence" close={()=>setEvidence(null)}><pre>{JSON.stringify(evidence,null,2)}</pre></Dialog>}
  </Dialog>;
}

const descriptions: Record<string,string> = {
  "Live Events":"Inspect normalized telemetry from your connected sources.",
  "Alerts":"Review detections generated by your workspace rules.",
  "Incidents":"Triage correlated detections and review response proposals.",
  "Assets":"Track endpoints and infrastructure sending telemetry.",
  "Threat Intel":"Manage the source-address watchlist and browse defensive references.",
  "AI Copilot":"Search your workspace knowledge and inspect cited passages.",
  "ML Models":"Inspect the statistical event-volume baseline and recent anomaly scores.",
  "Detection Rules":"Manage the conditions that generate detection alerts.",
  "Knowledge Base":"Index defensive playbooks and organization policies.",
  "Audit Log":"Review access and changes recorded for this workspace.",
  "Settings":"Manage your workspace and collector credentials.",
};

export function Module({page,api,session,org,open,eventQuery,signOut}: {
  page:string;api:Requester;session:Session;org:string;open:(id:string)=>void;eventQuery:string;signOut:()=>void;
}) {
  const [errors,setErrors] = useState("");
  const [notice,setNotice] = useState("");
  const [modal,setModal] = useState<Modal|null>(null);
  const [loading,setLoading] = useState(true);
  const [offset,setOffset] = useState(0);
  const [term,setTerm] = useState(eventQuery);
  const [severity,setSeverity] = useState("");
  const [events,setEvents] = useState<EventRow[]>([]);
  const [alerts,setAlerts] = useState<Alert[]>([]);
  const [incidents,setIncidents] = useState<Incident[]>([]);
  const [assets,setAssets] = useState<Asset[]>([]);
  const [docs,setDocs] = useState<Doc[]>([]);
  const [indicators,setIndicators] = useState<Indicator[]>([]);
  const [rules,setRules] = useState<Rule[]>([]);
  const [audit,setAudit] = useState<Audit[]>([]);
  const [keys,setKeys] = useState<Key[]>([]);
  const [model,setModel] = useState<Model|null>(null);
  const [messages,setMessages] = useState<{question:string;answer:string;citations:Doc[]}[]>([]);
  const [question,setQuestion] = useState("");
  const [sending,setSending] = useState(false);
  const [secret,setSecret] = useState("");
  const [reload,setReload] = useState(0);
  const manager = ["admin","manager"].includes(session.user.role);
  const canWrite = session.user.role !== "viewer";
  const close = useCallback(()=>setModal(null),[]);
  const saved = (message:string) => { close(); setNotice(message); setReload(value=>value+1); };

  useEffect(() => {
    let cancelled = false;
    const pagination = `limit=${PAGE_SIZE}&offset=${offset}` + (severity?"&severity="+severity:"");
    async function load() {
      try {
        switch(page) {
          case "Live Events": {
            const result = await api<EventRow[]>("/events/search?"+pagination+"&q="+encodeURIComponent(term));
            if (!cancelled) setEvents(result); break;
          }
          case "Alerts": { const result=await api<Alert[]>("/alerts?"+pagination); if(!cancelled)setAlerts(result); break; }
          case "Incidents": { const result=await api<Incident[]>("/incidents?"+pagination+"&q="+encodeURIComponent(term)); if(!cancelled)setIncidents(result); break; }
          case "Assets": { const result=await api<Asset[]>("/assets"); if(!cancelled)setAssets(result); break; }
          case "Threat Intel": {
            const [knowledge,watchlist] = await Promise.all([api<Doc[]>("/knowledge/documents"),api<Indicator[]>("/indicators")]);
            if(!cancelled) { setDocs(knowledge); setIndicators(watchlist); }
            break;
          }
          case "Knowledge Base": { const result=await api<Doc[]>("/knowledge/documents"); if(!cancelled)setDocs(result); break; }
          case "Detection Rules": { const result=await api<Rule[]>("/rules"); if(!cancelled)setRules(result); break; }
          case "ML Models": { const result=await api<Model>("/models"); if(!cancelled)setModel(result); break; }
          case "Audit Log": { const result=await api<Audit[]>("/audit"); if(!cancelled)setAudit(result); break; }
          case "Settings": if(manager) { const result=await api<Key[]>("/api-keys"); if(!cancelled)setKeys(result); } break;
        }
        if (!cancelled) setErrors("");
      } catch (cause) { if (!cancelled) setErrors((cause as Error).message); }
      finally { if (!cancelled) setLoading(false); }
    }
    setLoading(true);
    const initial = setTimeout(load,page==="Live Events"?220:0);
    const live = ["Live Events","Alerts","Incidents"].includes(page) ? setInterval(load,6000) : undefined;
    let streamUpdate: ReturnType<typeof setTimeout> | undefined;
    const onAlert = () => {
      clearTimeout(streamUpdate);
      streamUpdate = setTimeout(load,200);
    };
    if (live) window.addEventListener("sentinel-alert",onAlert);
    return () => {
      cancelled=true; clearTimeout(initial); clearInterval(live); clearTimeout(streamUpdate);
      window.removeEventListener("sentinel-alert",onAlert);
    };
  },[api,page,term,severity,offset,reload,manager]);

  function importDialog() {
    setModal({title:"Import telemetry",content:<Form label="Import events" submit={async data=>{
      const result=await api<{duplicate:boolean}[]>("/events/import","POST",data);
      const count=result.filter(item=>!item.duplicate).length;
      saved(`Imported ${count} event(s). ${result.length-count} duplicate(s) skipped.`);
    }}>
      <Select label="Format" name="format" values={["json","csv","linux_auth"]}/>
      <label>Upload a file<input type="file" accept=".json,.csv,.log,.txt,text/plain" onChange={async event=>{
        const file=event.target.files?.[0];
        const field=event.target.form?.elements.namedItem("content") as HTMLTextAreaElement|null;
        if (file && field) {
          if (file.size>1_000_000) { field.setCustomValidity("Select a file smaller than 1 MB."); field.reportValidity(); return; }
          field.setCustomValidity("");
          field.value=await file.text();
        }
      }}/></label>
      <label>Telemetry<textarea name="content" required rows={9} maxLength={1000000} onInput={event=>event.currentTarget.setCustomValidity("")}
        placeholder={'{"source":"linux_auth","event_type":"login_failure","asset":{"hostname":"lab-host"}}'}/></label>
      <p className="muted">Up to 500 events. CSV requires source, event_type, and hostname columns.</p>
    </Form>});
  }

  function ruleDialog(rule?:Rule) {
    setModal({title:rule?"Edit detection rule":"Create detection rule",content:<Form label="Save rule" submit={async data=>{
      await api("/rules"+(rule?"/"+rule.id:""),rule?"PUT":"POST",
        {...data,threshold:Number(data.threshold),window:Number(data.window),enabled:data.enabled==="Enabled"});
      saved("Detection rule saved.");
    }}>
      <Field name="name" label="Rule name" required defaultValue={rule?.name} maxLength={100}/>
      <Field name="event_type" label="Event type" required defaultValue={rule?.event_type} placeholder="login_failure"/>
      <Field name="threshold" label="Threshold" type="number" min={1} max={1000} required defaultValue={rule?.threshold??5}/>
      <Field name="window" label="Window in seconds" type="number" min={1} max={86400} required defaultValue={rule?.window??600}/>
      <Select name="severity" label="Severity" values={SEVERITY} defaultValue={rule?.severity??"high"}/>
      <Select name="enabled" label="State" values={["Enabled","Disabled"]} defaultValue={rule?.enabled===false?"Disabled":"Enabled"}/>
    </Form>});
  }

  async function ask(event:FormEvent) {
    event.preventDefault();
    if (!question.trim()) return;
    setSending(true); setErrors("");
    try {
      const answer=await api<{answer:string;citations:Doc[]}>("/copilot/chat","POST",{message:question});
      setMessages(items=>[...items,{question,...answer}]); setQuestion("");
    } catch(cause) { setErrors((cause as Error).message); }
    finally {setSending(false);}
  }

  const pagination = (length:number) => <div className="pagination">
    <span>{length?offset+1:offset}–{offset+length}</span>
    <button className="icon-button" aria-label="Previous page" disabled={!offset} onClick={()=>setOffset(Math.max(0,offset-PAGE_SIZE))}><ChevronLeft size={18}/></button>
    <button className="icon-button" aria-label="Next page" disabled={length<PAGE_SIZE} onClick={()=>setOffset(offset+PAGE_SIZE)}><ChevronRight size={18}/></button>
  </div>;
  const severityControl=<label className="select-button"><select aria-label="Filter severity" value={severity} onChange={event=>{setSeverity(event.target.value);setOffset(0);}}>
    <option value="">All severities</option>{SEVERITY.map(level=><option key={level}>{level}</option>)}</select></label>;

  return <>
    <div className="module-head"><div><h1>{page}</h1><p>{descriptions[page]}</p></div>
      {page==="Live Events" && canWrite && <button className="button primary" onClick={importDialog}><Upload size={16}/> Import telemetry</button>}
      {page==="Detection Rules" && manager && <button className="button primary" onClick={()=>ruleDialog()}><Plus size={17}/> Create rule</button>}
      {page==="Threat Intel" && manager && <button className="button primary" onClick={()=>setModal({title:"Watchlist an address",content:<Form label="Add address" submit={async data=>{
        await api("/indicators","POST",data); saved("Address added to the watchlist.");
      }}><Field name="ip" label="IP address" required maxLength={45}/><Field name="label" label="Label" required maxLength={100}/>
        <Field name="source" label="Intelligence source" required maxLength={100}/></Form>})}><Plus size={17}/> Add address</button>}
      {page==="Assets" && canWrite && <button className="button primary" onClick={()=>setModal({title:"Register asset",content:<Form label="Register asset" submit={async data=>{await api("/assets","POST",data);saved("Asset registered.");}}>
        <Field name="hostname" label="Hostname" required/><Field name="kind" label="Asset type" defaultValue="Endpoint" required/>
      </Form>})}><Plus size={17}/> Register asset</button>}
      {page==="Knowledge Base" && manager && <button className="button primary" onClick={()=>setModal({title:"Index knowledge",content:<Form label="Index document" submit={async data=>{await api("/knowledge/documents","POST",data);saved("Document indexed.");}}>
        <Field name="title" label="Title" required maxLength={180}/><label>Document text<textarea name="body" rows={8} required maxLength={20000}/></label>
      </Form>})}><Plus size={17}/> Add document</button>}
    </div>
    {errors && <div className="error-banner" role="alert">{errors}</div>}
    {notice && <div className="notice" role="status"><CircleCheck size={17}/>{notice}<button className="icon-button" aria-label="Dismiss notice" onClick={()=>setNotice("")}><X size={15}/></button></div>}
    {loading && page!=="AI Copilot" && <div className="loading compact">Loading {page.toLowerCase()}…</div>}
    {page==="Live Events" && <section className="card">
      <div className="filter-bar"><label className="search-field"><Search size={16}/><input aria-label="Search telemetry" maxLength={150} placeholder="Search events, users, assets or addresses" value={term} onChange={event=>{setTerm(event.target.value);setOffset(0);}}/></label>{severityControl}</div>
      {events.length ? <Table headers={["Timestamp","Event","Source","Asset","Severity","Details"]}>{events.map(event=><tr key={event.id}>
        <td className="mono muted">{date(event.timestamp)}</td><td className="capitalize">{readable(event.event_type)}</td><td className="mono muted">{event.source}</td>
        <td className="mono">{event.hostname}</td><td><Severity value={event.severity}/></td>
        <td><button className="button small" onClick={async()=>{try{const item=await api("/events/"+event.id);setModal({title:"Event evidence",content:<pre>{JSON.stringify(item,null,2)}</pre>});}catch(cause){setErrors((cause as Error).message);}}}>Inspect</button></td>
      </tr>)}</Table> : !loading && <Empty>No matching events.</Empty>}{pagination(events.length)}</section>}
    {page==="Alerts" && <section className="card"><div className="filter-bar">{severityControl}</div>
      {alerts.length ? <Table headers={["Alert","Severity","Asset","Last seen","Incident"]}>{alerts.map(alert=><tr key={alert.id}>
        <td>{alert.title}</td><td><Severity value={alert.severity}/></td><td className="mono">{alert.hostname}</td><td className="mono muted">{date(alert.timestamp)}</td>
        <td><button className="button small" onClick={()=>open(alert.incident_id)}>Open incident <ArrowRight size={14}/></button></td>
      </tr>)}</Table> : !loading && <Empty>No matching alerts.</Empty>}{pagination(alerts.length)}</section>}
    {page==="Incidents" && <section className="card"><div className="filter-bar"><label className="search-field"><Search size={16}/><input aria-label="Filter incidents" maxLength={150} placeholder="Filter by incident, asset or status" value={term} onChange={event=>{setTerm(event.target.value);setOffset(0);}}/></label>{severityControl}</div>
      <IncidentsTable items={incidents} open={open}/>{pagination(incidents.length)}</section>}
    {page==="Assets" && <section className="card">{assets.length ? <Table headers={["Hostname","Type","Events","Last seen"]}>{assets.map(asset=><tr key={asset.id}>
      <td><span className="inline-label"><Server size={16}/>{asset.hostname}</span></td><td>{asset.kind}</td><td>{asset.events}</td><td className="muted">{asset.last_seen?date(asset.last_seen):"Awaiting telemetry"}</td>
    </tr>)}</Table> : !loading && <Empty>No registered assets.</Empty>}</section>}
    {page==="Threat Intel" && <section className="card watchlist"><header className="panel-head"><div><h2>Source-address watchlist</h2><p>New events matching these addresses generate detections.</p></div></header>
      {indicators.length ? <Table headers={["Address","Label","Source","Added",...(manager?["Manage"]:[])]}>{indicators.map(indicator=><tr key={indicator.id}>
        <td className="mono">{indicator.ip}</td><td>{indicator.label}</td><td>{indicator.source}</td><td>{date(indicator.created)}</td>
        {manager && <td><button className="button small" onClick={()=>setModal({title:"Remove watchlist address",content:<Form label="Remove address" submit={async()=>{
          await api("/indicators/"+indicator.id,"DELETE"); saved("Address removed from the watchlist.");
        }}><p>Remove {indicator.ip} from future matching.</p></Form>})}>Remove</button></td>}
      </tr>)}</Table> : !loading && <Empty>No watched addresses.</Empty>}</section>}
    {(page==="Threat Intel"||page==="Knowledge Base") && <div className="document-grid">{docs.map(doc=><article className="card document" key={doc.id}>
      <span className="stat-icon mint">{page==="Threat Intel"?<Radar size={19}/>:<BookOpen size={19}/>}</span><h2>{doc.title}</h2><p>{doc.body}</p>
      <button className="button small" onClick={()=>setModal({title:doc.title,content:<p className="document-body">{doc.body}</p>})}>Read reference <ArrowRight size={14}/></button>
    </article>)}</div>}
    {page==="Detection Rules" && <section className="card">{rules.length ? <Table headers={["Rule","Event type","Threshold","Severity","State","Version",...(manager?["Edit"]:[])]}>{rules.map(rule=><tr key={rule.id}>
      <td>{rule.name}</td><td className="mono muted">{rule.event_type}</td><td>{rule.threshold} in {rule.window}s</td><td><Severity value={rule.severity}/></td>
      <td><Status value={rule.enabled?"Enabled":"Disabled"}/></td><td>v{rule.version}</td>{manager&&<td>{rule.event_type==="@watchlist"
        ? <span className="muted">Threat Intel</span> : <button className="button small" onClick={()=>ruleDialog(rule)}>Edit</button>}</td>}
    </tr>)}</Table> : !loading && <Empty>No detection rules.</Empty>}</section>}
    {page==="ML Models" && model && <><section className="card model-panel"><div className="section-line"><div><h2>{model.name}</h2><p>{model.algorithm} · v{model.version}</p></div><Status value={model.status}/></div>
      <div className="model-metrics">{[["Training windows",model.training_windows],["Baseline mean",model.mean],["Score threshold",model.threshold],["Recent signals",model.signals]].map(([label,value])=><div key={label}><span>{label}</span><strong>{value}</strong></div>)}</div></section>
      <section className="card incident-section"><header className="panel-head"><div><h2>Recent evaluation windows</h2><p>Ten-minute event counts and deviation scores</p></div></header>
        <Table headers={["Window","Events","Anomaly score","Signal"]}>{[...model.evaluation_windows].reverse().map(item=><tr key={item.timestamp}><td className="mono">{date(item.timestamp)}</td><td>{item.count}</td><td>{item.score}</td><td><Status value={item.score>=model.threshold?"Flagged":"Normal"}/></td></tr>)}</Table></section></>}
    {page==="AI Copilot" && <section className="card copilot">
      {!messages.length && <div className="copilot-intro"><span className="stat-icon mint"><Sparkles size={23}/></span><h2>Ask about your playbooks</h2><p>Answers cite passages from the workspace knowledge base.</p>
        <div className="actions">{["Authentication triage","Privilege change review","Evidence handling"].map(prompt=><button className="button small" key={prompt} onClick={()=>setQuestion(prompt)}>{prompt}</button>)}</div></div>}
      {messages.map((item,index)=><div className="message" key={index}><h3>{item.question}</h3><p>{item.answer}</p>
        <div className="actions">{item.citations.map((doc,docIndex)=><button key={docIndex} className="button small" onClick={()=>setModal({title:doc.title,content:<p className="document-body">{doc.body}</p>})}>[{docIndex+1}] {doc.title}</button>)}</div></div>)}
      <form className="chat-form" onSubmit={ask}><input aria-label="Ask Copilot" value={question} maxLength={1000} required placeholder="Ask about authentication, privileges, or evidence…" onChange={event=>setQuestion(event.target.value)}/>
        <button className="button primary" disabled={sending}><Send size={16}/>{sending?"Searching…":"Send"}</button></form>
    </section>}
    {page==="Audit Log" && <section className="card">{audit.length ? <Table headers={["Action","Actor","Target","Timestamp"]}>{audit.map(entry=><tr key={entry.id}>
      <td><span className="inline-label"><Fingerprint size={15}/>{entry.action}</span></td><td className="mono muted">{entry.actor}</td><td className="mono">{entry.target}</td><td>{date(entry.timestamp)}</td>
    </tr>)}</Table> : !loading && <Empty>No audit records.</Empty>}</section>}
    {page==="Settings" && <>
      <section className="card model-panel"><div className="section-line"><div><h2>{org}</h2><p>{session.user.email} · {session.user.role}</p></div><button className="button" onClick={signOut}>Sign out</button></div></section>
      {manager && <section className="card incident-section"><header className="panel-head"><div><h2>Collector keys</h2><p>Credentials for authenticated telemetry ingestion</p></div><button className="button primary small" onClick={()=>setModal({title:"Create collector key",content:<Form label="Create key" submit={async data=>{const created=await api<{key:string}>("/api-keys","POST",data);setSecret(created.key);saved("Collector key created.");}}>
        <Field name="name" label="Collector name" required maxLength={100}/></Form>})}><KeyRound size={16}/> Create key</button></header>
      {keys.length ? <Table headers={["Collector","Created","Manage"]}>{keys.map(key=><tr key={key.id}><td>{key.name}</td><td>{date(key.created)}</td><td><button className="button small" onClick={()=>setModal({title:"Revoke collector key",content:<Form label="Revoke key" submit={async()=>{await api("/api-keys/"+key.id,"DELETE");saved("Collector key revoked.");}}><p>Revoke ingestion access for {key.name}.</p></Form>})}>Revoke</button></td></tr>)}</Table>:<Empty>No collector keys.</Empty>}</section>}
      {session.user.role==="admin" && session.user.tenant!=="demo" && <section className="card model-panel"><h2>Workspace members</h2><p>Provision an analyst, manager, or viewer account.</p>
        <button className="button" onClick={()=>setModal({title:"Add workspace member",content:<Form label="Add member" submit={async data=>{await api("/members","POST",data);saved("Workspace member added.");}}>
          <Field name="email" label="Email" type="email" required/><Field name="password" label="Initial password" type="password" minLength={12} required/><Select name="role" label="Role" values={["analyst","viewer","manager"]}/>
        </Form>})}><Plus size={16}/> Add member</button></section>}
    </>}
    {modal && <Dialog title={modal.title} close={close}>{modal.content}</Dialog>}
    {secret && <Dialog title="Collector key" close={()=>setSecret("")}><p>Save this key and send it in the X-API-Key header.</p><pre>{secret}</pre><button className="button" onClick={async()=>{try{await navigator.clipboard.writeText(secret);setNotice("Collector key copied.");}catch{setNotice("Select and copy the collector key.");}}}>Copy key</button></Dialog>}
  </>;
}
