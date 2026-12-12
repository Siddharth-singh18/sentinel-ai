"use client";

import { Activity, ArrowDownRight, ArrowRight, ArrowUpRight, BellRing, ChevronDown, Clock3, Crosshair, Database, Radar, Server, ShieldAlert, TriangleAlert } from "lucide-react";
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { clock, number, Overview, Incident } from "./api";

const levels = [
  { severity: "critical", color: "#ff6378" }, { severity: "high", color: "#ff9f61" },
  { severity: "medium", color: "#f2cb65" }, { severity: "low", color: "#6ce9cb" },
  { severity: "info", color: "#7392b1" },
];

export function Severity({ value }: { value: string }) {
  return <span className={"severity " + value}><i />{value}</span>;
}

export function Status({ value }: { value: string }) {
  return <span className={"status " + value.toLowerCase()}><i />{value}</span>;
}

export function IncidentsTable({ items, open }: { items: Incident[]; open: (id: string) => void }) {
  if (!items.length) return <div className="empty"><ShieldAlert size={24} />No incidents found.</div>;
  return <div className="table-scroll"><table><thead><tr>
    <th>Incident</th><th>Severity</th><th>Asset</th><th>Status</th><th>Last seen</th><th aria-label="Open incident" />
  </tr></thead><tbody>{items.map(item => <tr key={item.id}>
    <td><button className="table-title" onClick={() => open(item.id)}><span className={"incident-icon " + item.severity}><TriangleAlert size={15} /></span><span>{item.title}<small>INC-{item.id.slice(0, 6).toUpperCase()}</small></span></button></td>
    <td><Severity value={item.severity} /></td><td className="mono muted">{item.hostname}</td>
    <td><Status value={item.status} /></td><td className="mono muted">{clock(item.updated)}</td>
    <td><button className="icon-button row-arrow" aria-label={"Open " + item.title} onClick={() => open(item.id)}><ArrowUpRight size={15} /></button></td>
  </tr>)}</tbody></table></div>;
}

export function Dashboard({ data, hours, setHours, navigate, open, live, polling }: {
  data: Overview; hours: string; setHours: (value: string) => void; navigate: (value: string) => void;
  open: (id: string) => void; live: boolean; polling: boolean;
}) {
  const change = data.previous_events ? Math.round((data.events / data.previous_events - 1) * 100) : null;
  const critical = data.severity.find(item => item.severity === "critical")?.total ?? 0;
  const cards = [
    { label: "Events processed", value: data.events, icon: Activity, color: "mint", page: "Live Events",
      footer: change === null ? "Within selected window" : <><span className={change < 0 ? "orange-text" : "mint-text"}>{change < 0 ? <ArrowDownRight size={13} /> : <ArrowUpRight size={13} />}{Math.abs(change)}%</span> vs previous window</> },
    { label: "Detection alerts", value: data.alerts, icon: BellRing, color: "orange", page: "Alerts",
      footer: <><span className="orange-text">{critical} critical</span> in selected window</> },
    { label: "Open incidents", value: data.incidents, icon: Crosshair, color: "pink", page: "Incidents", footer: "Across monitored assets" },
    { label: "Monitored assets", value: data.assets, icon: Server, color: "blue", page: "Assets", footer: <><span className="blue-text">{data.sources} active</span> telemetry sources</> },
  ];
  const breakdown = levels.map(item => ({ ...item, value: data.severity.find(entry => entry.severity === item.severity)?.total ?? 0 }));
  const timeLabel = (value: number) => hours === "168" ? new Date(value * 1000).toLocaleDateString([], { weekday: "short" }) : clock(value);
  return <>
    <section className="hero">
      <div className="hero-copy">
        <div className="eyebrow"><Radar size={15} /> SECURITY OPERATIONS</div>
        <h1>Operations overview</h1>
        <p>Monitor telemetry, prioritize threats, and investigate incidents.</p>
      </div>
      <div className="hero-actions">
        <span className={"live-indicator" + (live || polling ? "" : " offline")}><i />{live ? "Live monitoring" : polling ? "Periodic updates" : "Connecting"}</span>
        <label className="select-button"><Clock3 size={15} /><select aria-label="Time range" value={hours} onChange={event => setHours(event.target.value)}>
          <option value="1">Last hour</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option>
        </select><ChevronDown size={13} /></label>
      </div>
    </section>
    <div className="stat-grid">{cards.map(card => <button key={card.label} className="stat card" onClick={() => navigate(card.page)}>
      <span className="stat-top"><span className={"stat-icon " + card.color}><card.icon size={18} /></span><ArrowUpRight className="stat-link" size={16} /></span>
      <span className="stat-label">{card.label}</span><strong>{number(card.value)}</strong>
      <span className="stat-footer">{card.footer}</span>
    </button>)}</div>
    <div className="chart-grid">
      <section className="card chart-card">
        <header className="panel-head"><div><h2>Telemetry activity</h2><p>Event volume and detections over time</p></div><span className="mini-icon"><Activity size={16} /></span></header>
        <div className="trend-legend"><span><i /> Events</span><span><i /> Alerts</span></div>
        <div className="trend-chart" aria-label="Event volume and alerts by time">
          <ResponsiveContainer width="100%" height="100%" minWidth={0}>
            <AreaChart data={data.series} margin={{ top: 9, left: -24, right: 8, bottom: 2 }}>
              <defs><linearGradient id="volume" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#54e2bd" stopOpacity={0.30}/><stop offset="100%" stopColor="#54e2bd" stopOpacity={0.015}/></linearGradient></defs>
              <CartesianGrid vertical={false} stroke="#253443" strokeDasharray="4 5" />
              <XAxis dataKey="time" tickFormatter={timeLabel} axisLine={false} tickLine={false} tickMargin={9} minTickGap={32} tick={{ fill: "#8195aa", fontSize: 11 }} />
              <YAxis allowDecimals={false} axisLine={false} tickLine={false} tickMargin={8} tick={{ fill: "#8195aa", fontSize: 11 }} />
              <Tooltip labelFormatter={value => typeof value === "number" ? timeLabel(value) : value} contentStyle={{ background: "#132131", border: "1px solid #2d4654", borderRadius: 10 }} />
              <Area type="monotone" name="Events" dataKey="events" stroke="#66e8c9" strokeWidth={2.25} fill="url(#volume)" isAnimationActive={false} />
              <Area type="monotone" name="Alerts" dataKey="alerts" stroke="#f4a66f" strokeWidth={1.7} fill="transparent" isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </section>
      <section className="card chart-card">
        <header className="panel-head"><div><h2>Alert severity</h2><p>Distribution by priority</p></div><span className="mini-icon"><ShieldAlert size={16} /></span></header>
        <div className="donut" aria-label={`${data.alerts} total alerts`}>
          <ResponsiveContainer width="100%" height="100%" minWidth={0}><PieChart>
            <Pie data={data.alerts ? breakdown.filter(item => item.value > 0) : [{ value: 1, color: "#243344" }]}
              dataKey="value" nameKey="severity" cx="50%" cy="50%" startAngle={90} endAngle={-270}
              innerRadius={51} outerRadius={67} paddingAngle={data.alerts ? 4 : 0} stroke="none" cornerRadius={4} isAnimationActive={false}>
              {(data.alerts ? breakdown.filter(item => item.value > 0) : [{ color: "#243344" }]).map(item => <Cell key={item.color} fill={item.color} />)}
            </Pie>
          </PieChart></ResponsiveContainer>
          <div className="donut-label"><strong>{number(data.alerts)}</strong><span>Total alerts</span></div>
        </div>
        <div className="severity-legend">{breakdown.filter(item => item.severity !== "info" || item.value).map(item => <div key={item.severity}><span><i style={{ background: item.color }} />{item.severity}</span><b>{item.value}</b></div>)}</div>
      </section>
    </div>
    <section className="card incident-section">
      <header className="panel-head"><div><h2>Recent incidents</h2><p>Latest correlated detections that need review</p></div>
        <button className="button small" onClick={() => navigate("Incidents")}>View all incidents <ArrowRight size={15} /></button>
      </header>
      <IncidentsTable items={data.recent} open={open} />
    </section>
    <footer className="dash-footer"><Database size={13} /> Telemetry and incident data are scoped to this workspace.</footer>
  </>;
}
