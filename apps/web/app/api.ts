export type User = { email: string; role: string; tenant: string };
export type Session = { access_token: string; refresh_token: string; user: User };
export const DEMO: Session = {
  access_token: "local-demo", refresh_token: "",
  user: { email: "analyst@sentinel.local", role: "admin", tenant: "demo" },
};

export type Incident = {
  id: string; title: string; severity: string; hostname: string; status: string;
  score: number; created: number; updated: number; assignee: string;
};
export type Alert = {
  id: string; incident_id: string; severity: string; title: string; hostname: string;
  timestamp: number; evidence: string;
};
export type EventRow = {
  id: string; timestamp: number; source: string; event_type: string; severity: string;
  username: string; ip: string; hostname: string;
};
export type Doc = { id: string; title: string; body: string; chunk?: number };
export type Indicator = { id: string; ip: string; label: string; source: string; created: number };
export type Action = { id: string; kind: string; target: string; status: string; result?: string; expires: number };
export type Report = {
  summary: string; uncertainty: string; evidence: Pick<EventRow, "id" | "source" | "event_type" | "timestamp">[];
  guidance: Doc[]; trace: string[];
  indicator_matches?: Omit<Indicator, "created">[];
};
export type IncidentDetail = Incident & {
  alerts: Alert[]; investigations: { id: string; report: Report }[]; actions: Action[];
};
export type Overview = {
  events: number; previous_events: number; alerts: number; incidents: number; assets: number; sources: number;
  severity: { severity: string; total: number }[];
  recent: Incident[]; series: { time: number; events: number; alerts: number }[];
};

export async function request<T>(path: string, token = "", method = "GET", body?: unknown): Promise<T> {
  const headers = new Headers();
  if (token) headers.set("Authorization", "Bearer " + token);
  if (body !== undefined) headers.set("Content-Type", "application/json");
  const response = await fetch("/api/v1" + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: "no-store",
  });
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = data.detail;
    const message = typeof detail === "string" ? detail : Array.isArray(detail)
      ? detail.map((item: { msg: string }) => item.msg).join(". ") : "The API is unavailable. Check the local service.";
    throw Object.assign(new Error(message), { status: response.status });
  }
  return data as T;
}

export const number = (value: number) => Intl.NumberFormat("en").format(value);
export const clock = (value: number) => new Date(value * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
export const date = (value: number) => new Date(value * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
export const readable = (value: string) => value.replaceAll("_", " ");
export const SEVERITY = ["critical", "high", "medium", "low", "info"];
