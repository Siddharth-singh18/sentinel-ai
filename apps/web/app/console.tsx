"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Activity, Bell, BookOpen, ChevronDown, ChevronRight, ChevronsUpDown, CircleHelp, Command, Crosshair, Fingerprint, LayoutDashboard, LogOut, Menu, Radar, Search, Server, Settings, Shield, ShieldAlert, Sparkles, X, BrainCircuit, SlidersHorizontal } from "lucide-react";
import { Alert, DEMO, IncidentDetail, Overview, request, Session } from "./api";
import { Dashboard } from "./dashboard";
import { Auth, Dialog, IncidentView, Module, Requester } from "./modules";

const groups = [
  { title: "MONITOR", items: [
    { name: "Overview", icon: LayoutDashboard }, { name: "Live Events", icon: Activity },
    { name: "Alerts", icon: Bell }, { name: "Incidents", icon: Crosshair }, { name: "Assets", icon: Server },
  ] },
  { title: "INTELLIGENCE", items: [
    { name: "Threat Intel", icon: Radar }, { name: "AI Copilot", icon: Sparkles }, { name: "ML Models", icon: BrainCircuit },
  ] },
  { title: "MANAGEMENT", items: [
    { name: "Detection Rules", icon: SlidersHorizontal }, { name: "Knowledge Base", icon: BookOpen },
    { name: "Audit Log", icon: Fingerprint }, { name: "Settings", icon: Settings },
  ] },
];
const streamEnabled = process.env.NEXT_PUBLIC_SENTINEL_ALERT_STREAM !== "0";
const pages = groups.flatMap(group => group.items);

export function Brand() {
  return <div className="brand"><span className="brand-mark"><Shield size={25} strokeWidth={1.7} /><Activity size={13} /></span>
    <span><b>Sentinel<span>AI</span></b><small>SECURITY INTELLIGENCE</small></span></div>;
}

export default function Console() {
  const [session,setSession] = useState<Session | null>(null);
  const [boot,setBoot] = useState(false);
  const [demo,setDemo] = useState(false);
  const [registration,setRegistration] = useState(false);
  const [page,setPage] = useState("Overview");
  const [hours,setHours] = useState("24");
  const [overview,setOverview] = useState<Overview | null>(null);
  const [org,setOrg] = useState("");
  const [error,setError] = useState("");
  const [live,setLive] = useState(false);
  const [menu,setMenu] = useState(false);
  const [profile,setProfile] = useState(false);
  const [search,setSearch] = useState(false);
  const [query,setQuery] = useState("");
  const [eventQuery,setEventQuery] = useState("");
  const [incident,setIncident] = useState<IncidentDetail | null>(null);
  const [help,setHelp] = useState(false);
  const active = useRef<Session | null>(null);
  const refreshing = useRef<Promise<Session> | null>(null);

  const save = useCallback((value: Session | null) => {
    active.current = value;
    setSession(value);
    if (value) sessionStorage.setItem("sentinel-session",JSON.stringify(value));
    else sessionStorage.removeItem("sentinel-session");
  },[]);

  const api: Requester = useCallback(async <T,>(path: string, method = "GET", body?: unknown) => {
    const current = active.current;
    if (!current) throw new Error("Sign in to continue.");
    try { return await request<T>(path,current.access_token,method,body); }
    catch (cause) {
      if ((cause as {status?:number}).status !== 401 || !current.refresh_token) throw cause;
      if (active.current && active.current.access_token !== current.access_token) {
        return request<T>(path,active.current.access_token,method,body);
      }
      refreshing.current ??= request<Session>("/auth/refresh","","POST",{refresh_token:current.refresh_token});
      try {
        const renewed = await refreshing.current;
        if (active.current?.refresh_token !== current.refresh_token && active.current?.refresh_token !== renewed.refresh_token) {
          throw new Error("Session changed.");
        }
        save(renewed);
        return await request<T>(path,renewed.access_token,method,body);
      } catch (retryError) {
        if ((retryError as {status?:number}).status === 401 && active.current?.refresh_token === current.refresh_token) save(null);
        throw retryError;
      } finally { refreshing.current = null; }
    }
  },[save]);

  useEffect(() => {
    let activeEffect = true;
    request<{demo:boolean;registration:boolean}>("/auth/config").then(config => {
      if (!activeEffect) return;
      setDemo(config.demo);
      setRegistration(config.registration);
      let stored: Session | null = null;
      try { stored = JSON.parse(sessionStorage.getItem("sentinel-session") || "null"); } catch {}
      if (stored && (stored.access_token !== DEMO.access_token || config.demo)) save(stored);
      else if (config.demo && !sessionStorage.getItem("sentinel-signed-out")) save(DEMO);
    }).catch(cause => { if (activeEffect) setError(cause.message); }).finally(() => { if (activeEffect) setBoot(true); });
    return () => { activeEffect = false; };
  },[save]);

  const tenant = session?.user.tenant;
  const token = session?.access_token;
  useEffect(() => {
    if (!tenant) return;
    let cancelled = false;
    api<{name:string}[]>("/organizations").then(result => { if (!cancelled) setOrg(result[0]?.name || "Workspace"); }).catch(() => {});
    return () => { cancelled = true; };
  },[tenant,api]);

  useEffect(() => {
    if (!tenant) return;
    let cancelled = false;
    const load = () => api<Overview>("/analytics/overview?hours="+hours).then(result => {
      if (!cancelled) { setOverview(result); setError(""); }
    }).catch(cause => { if (!cancelled) setError(cause.message); });
    void load();
    const timer = setInterval(load,6000);
    return () => { cancelled = true; clearInterval(timer); };
  },[tenant,api,hours,page]);

  useEffect(() => {
    if (!token || !streamEnabled) return;
    const controller = new AbortController();
    let retry: ReturnType<typeof setTimeout> | undefined;
    let cursor = "";
    async function connect() {
      try {
        const headers = new Headers({ Authorization: "Bearer " + token });
        if (cursor) headers.set("Last-Event-ID",cursor);
        const response = await fetch("/api/v1/stream/alerts", { headers, signal: controller.signal });
        if (response.status === 401) await api("/organizations");
        if (!response.ok || !response.body) throw new Error("Stream unavailable");
        setLive(true);
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (!controller.signal.aborted) {
          const message = await reader.read();
          if (message.done) break;
          buffer += decoder.decode(message.value,{stream:true});
          const frames = buffer.split("\n\n");
          buffer = frames.pop() || "";
          for (const frame of frames) {
            const lines = frame.split("\n");
            const id = lines.find(line=>line.startsWith("id: "));
            const payload = lines.find(line=>line.startsWith("data: "));
            if (id) cursor = id.slice(4);
            if (payload) {
              const alert = JSON.parse(payload.slice(6)) as Alert;
              window.dispatchEvent(new CustomEvent("sentinel-alert",{detail:alert}));
            }
          }
        }
      } catch {
        // Reconnect when the local API or session becomes available.
      } finally {
        if (!controller.signal.aborted) { setLive(false); retry = setTimeout(connect,5000); }
      }
    }
    void connect();
    return () => { controller.abort(); clearTimeout(retry); };
  },[token,api]);

  useEffect(() => {
    const keyboard = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k" && tenant) { event.preventDefault(); setSearch(true); }
    };
    window.addEventListener("keydown",keyboard);
    return () => window.removeEventListener("keydown",keyboard);
  },[tenant]);

  function go(value: string) { setPage(value); setMenu(false); setSearch(false); setIncident(null); }
  async function openIncident(id: string) {
    try { setIncident(await api<IncidentDetail>("/incidents/"+id)); }
    catch (cause) { setError((cause as Error).message); }
  }
  async function signOut() {
    const refresh = active.current?.refresh_token;
    sessionStorage.setItem("sentinel-signed-out","1");
    save(null);
    setProfile(false); setOverview(null); setIncident(null); setOrg(""); setPage("Overview"); setLive(false);
    if (refresh) await request("/auth/logout","","POST",{refresh_token:refresh}).catch(() => {});
  }
  function signIn(value: Session) { setOverview(null); setOrg(""); setLive(false); setError(""); save(value); go("Overview"); }

  if (!boot) return <div className="boot"><Brand /><span>Connecting to local workspace…</span></div>;
  if (!session) return <Auth demo={demo} registration={registration} initialError={error} onSession={signIn} />;
  const workspace = org || (tenant === "demo" ? "Sentinel Labs" : "Workspace");
  const isDemo = tenant === "demo";
  const name = isDemo ? "SOC Analyst" : session.user.email.split("@")[0];
  return <div className="shell">
    {menu && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMenu(false)} />}
    <aside className={"sidebar" + (menu ? " visible" : "")}>
      <Brand />
      <button className="workspace-switch" aria-expanded={profile} onClick={() => setProfile(!profile)}>
        <span className="workspace-icon"><Command size={17} /></span><span><b>{workspace}</b><small>{isDemo ? "Demo workspace" : "Private workspace"}</small></span><ChevronsUpDown size={14} />
      </button>
      {profile && <div className="profile-menu"><button onClick={() => { setProfile(false); go("Settings"); }}><Settings size={15} /> Workspace settings</button><button onClick={signOut}><LogOut size={15} /> Sign out</button></div>}
      <nav aria-label="Main navigation">{groups.map(group => <div className="nav-group" key={group.title}>
        <div className="nav-label">{group.title}</div>
        {group.items.filter(item => item.name !== "Audit Log" || ["admin","manager"].includes(session.user.role)).map(item =>
          <button key={item.name} className={"nav-item"+(page===item.name ? " active" : "")} aria-current={page === item.name ? "page" : undefined}
            onClick={() => { if (item.name === "Live Events") setEventQuery(""); go(item.name); }}>
            <item.icon size={17} /><span>{item.name}</span>{item.name === "Alerts" && !!overview?.alerts && <small>{overview.alerts}</small>}
          </button>)}
      </div>)}</nav>
      <div className="sidebar-bottom">
        <button className="nav-item help-button" onClick={() => setHelp(true)}><CircleHelp size={17} /> <span>Help &amp; resources</span></button>
        <button className="user-button" onClick={() => setProfile(!profile)}><span className="avatar">{isDemo ? "SA" : name.slice(0,2).toUpperCase()}</span>
          <span><b>{name}</b><small>{isDemo ? "Demo administrator" : session.user.role}</small></span><ChevronDown size={14} /></button>
      </div>
    </aside>
    <div className="workspace">
      <header className="topbar">
        <div className="breadcrumbs"><button className="icon-button mobile-toggle" aria-label="Open navigation" onClick={() => setMenu(!menu)}><Menu size={20} /></button>
          <button onClick={() => go("Overview")}>Workspace</button><ChevronRight size={13} /><b>{page}</b></div>
        <div className="top-actions">
          <button className="global-search" onClick={() => { setQuery(""); setSearch(true); }}><Search size={16} /><span>Search workspace</span><kbd>Ctrl K</kbd></button>
          <button className="icon-button notification" aria-label="Detection alerts" onClick={() => go("Alerts")}><Bell size={18} />{!!overview?.alerts && <i />}</button>
          <span className="top-divider" /><button className="top-avatar" aria-label="Workspace settings" onClick={() => go("Settings")}><Shield size={17} /></button>
        </div>
      </header>
      <main className="content">
        {error && <div className="error-banner" role="alert">{error}<button className="icon-button" aria-label="Dismiss error" onClick={() => setError("")}><X size={15} /></button></div>}
        {page === "Overview" ? overview ? <Dashboard data={overview} hours={hours} setHours={setHours} navigate={go} open={openIncident} live={live} polling={!streamEnabled} />
          : <div className="loading"><Activity size={20}/> Loading operations overview…</div>
          : <Module key={page+tenant} page={page} api={api} session={session} org={workspace} open={openIncident} eventQuery={eventQuery} signOut={signOut} />}
      </main>
    </div>
    {incident && <IncidentView incident={incident} api={api} role={session.user.role} close={() => setIncident(null)} refresh={() => openIncident(incident.id)} />}
    {search && <Dialog title="Search workspace" close={() => setSearch(false)}>
      <form className="search-form" onSubmit={event => { event.preventDefault(); setEventQuery(query.trim()); go("Live Events"); }}>
        <Search size={18} /><input autoFocus aria-label="Search workspace" placeholder="Find a page or search telemetry…" value={query} onChange={event => setQuery(event.target.value)} />
        <button className="button small">Search events</button>
      </form>
      <div className="search-results">{pages.filter(item => item.name.toLowerCase().includes(query.toLowerCase()) && (item.name !== "Audit Log" || ["admin","manager"].includes(session.user.role))).map(item =>
        <button key={item.name} className="nav-item" onClick={() => { if (item.name === "Live Events") setEventQuery(""); go(item.name); }}><item.icon size={17} />{item.name}<ChevronRight size={14} /></button>
      )}</div>
    </Dialog>}
    {help && <Dialog title="Help & resources" close={() => setHelp(false)}>
      <div className="detail-block"><h3>Try the incident workflow</h3><p>Open a recent incident, run an investigation, and review the linked evidence. An administrator or manager can approve or reject the preservation simulation.</p></div>
      <div className="detail-block"><h3>Connect telemetry</h3><p>Use Live Events to import JSON, CSV, or supported Linux authentication logs. Create an ingestion-only key in Settings to connect a collector.</p></div>
      <button className="button primary" onClick={() => { setHelp(false); go("Incidents"); }}><ShieldAlert size={16} /> Open incidents</button>
    </Dialog>}
  </div>;
}
