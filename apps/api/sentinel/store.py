import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

SEVERITIES = {"info": 0, "low": 20, "medium": 45, "high": 70, "critical": 95}
DEMO = "demo"
DEFAULT_RULES = [
    ("Repeated authentication failures", "login_failure", 5, 600, "high"),
    ("Unexpected privilege escalation", "privilege_change", 1, 600, "critical"),
    ("Unusual outbound connection", "unusual_connection", 1, 600, "high"),
    ("Sensitive file access", "sensitive_access", 1, 600, "medium"),
    ("Unexpected administrative activity", "admin_activity", 1, 600, "medium"),
]
PLAYBOOKS = [
    ("Authentication triage", "For repeated login failures, verify the account owner and correlate authentication events with successful logins. Preserve the identity provider logs before proposing account changes."),
    ("Privilege change review", "Verify privilege changes against the change ticket and account owner. Preserve the audit record and confirm the effective permissions with the asset owner."),
    ("Network egress investigation", "Validate unexpected outbound traffic against the asset baseline and approved destinations. Preserve relevant flow logs and request analyst review."),
    ("Evidence handling", "Preserve original timestamps, event identifiers, and source metadata. Record how evidence was collected and document any gaps before closing the incident."),
]


def now():
    return datetime.now(UTC).timestamp()


def uid():
    return uuid4().hex


@contextmanager
def database(write=False):
    if os.getenv("SENTINEL_REQUIRE_POSTGRES") == "1" and not os.getenv("SENTINEL_DATABASE_URL"):
        raise RuntimeError("SENTINEL_DATABASE_URL is required for this deployment")
    if dsn := os.getenv("SENTINEL_DATABASE_URL"):
        with postgres_database(dsn,write) as connection:
            yield connection
        return
    path = Path(os.getenv("SENTINEL_DB", "data/sentinel.db"))
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    try:
        fd = os.open(path,os.O_CREAT | os.O_EXCL | os.O_WRONLY,0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    try:
        if write:
            connection.execute("BEGIN IMMEDIATE")
        yield connection
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


class Postgres:
    def __init__(self, connection):
        self.connection = connection

    def execute(self, sql, params=()):
        return self.connection.execute(sql.replace("?", "%s"), params)

    def executemany(self, sql, params):
        with self.connection.cursor() as cursor:
            cursor.executemany(sql.replace("?", "%s"), params)

    def lock_writes(self):
        # Preserve case and ingestion transaction ordering across processes.
        self.execute("SELECT pg_advisory_xact_lock(197332601)")


@contextmanager
def postgres_database(dsn, write):
    from psycopg import connect
    from psycopg.rows import dict_row

    with connect(dsn, row_factory=dict_row, connect_timeout=10, prepare_threshold=None) as connection:
        db = Postgres(connection)
        if write:
            db.lock_writes()
        yield db


def bucket(db, timestamp, divisor):
    quotient = f"{timestamp}/{divisor}"
    return f"CAST(FLOOR({quotient}) AS BIGINT)" if isinstance(db, Postgres) else f"CAST({quotient} AS INTEGER)"


def rows(db, sql, params=()):
    return [dict(row) for row in db.execute(sql, params)]


SCHEMA = """
    CREATE TABLE IF NOT EXISTS organizations(id TEXT PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, tenant TEXT NOT NULL REFERENCES organizations(id), email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id), refresh TEXT UNIQUE, expires REAL, refresh_expires REAL);
    CREATE TABLE IF NOT EXISTS api_keys(id TEXT PRIMARY KEY, tenant TEXT REFERENCES organizations(id), name TEXT, digest TEXT UNIQUE, created REAL);
    CREATE TABLE IF NOT EXISTS assets(id TEXT, tenant TEXT REFERENCES organizations(id), hostname TEXT, kind TEXT, created REAL, PRIMARY KEY(tenant,id), UNIQUE(tenant,hostname));
    CREATE TABLE IF NOT EXISTS events(id TEXT, tenant TEXT REFERENCES organizations(id), timestamp REAL, received REAL, source TEXT, event_type TEXT, severity TEXT, username TEXT, ip TEXT, hostname TEXT, payload TEXT, PRIMARY KEY(tenant,id));
    CREATE INDEX IF NOT EXISTS events_recent ON events(tenant,timestamp DESC);
    CREATE INDEX IF NOT EXISTS events_rule ON events(tenant,event_type,hostname,username,ip,timestamp);
    CREATE TABLE IF NOT EXISTS rules(id TEXT PRIMARY KEY, tenant TEXT REFERENCES organizations(id), name TEXT, event_type TEXT, threshold INTEGER, "window" INTEGER, severity TEXT, enabled INTEGER DEFAULT 1, version INTEGER DEFAULT 1);
    CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, tenant TEXT REFERENCES organizations(id), title TEXT, hostname TEXT, severity TEXT, score INTEGER, status TEXT, created REAL, updated REAL, assignee TEXT DEFAULT '');
    CREATE INDEX IF NOT EXISTS incidents_recent ON incidents(tenant,updated DESC);
    CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, tenant TEXT REFERENCES organizations(id), rule_id TEXT REFERENCES rules(id), incident_id TEXT REFERENCES incidents(id), title TEXT, severity TEXT, hostname TEXT, entity TEXT, timestamp REAL, evidence TEXT);
    CREATE INDEX IF NOT EXISTS alerts_entity ON alerts(tenant,rule_id,entity,timestamp);
    CREATE INDEX IF NOT EXISTS alerts_recent ON alerts(tenant,timestamp DESC);
    CREATE TABLE IF NOT EXISTS investigations(id TEXT PRIMARY KEY, tenant TEXT REFERENCES organizations(id), incident_id TEXT REFERENCES incidents(id), created REAL, report TEXT);
    CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, tenant TEXT REFERENCES organizations(id), incident_id TEXT REFERENCES incidents(id), target TEXT, kind TEXT, status TEXT, expires REAL, decided_by TEXT, result TEXT);
    CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, tenant TEXT REFERENCES organizations(id), title TEXT, body TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS indicators(
        id TEXT PRIMARY KEY, tenant TEXT NOT NULL REFERENCES organizations(id),
        ip TEXT NOT NULL, label TEXT NOT NULL, source TEXT NOT NULL, created REAL NOT NULL,
        UNIQUE(tenant,ip)
    );
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT REFERENCES organizations(id), actor TEXT, action TEXT, target TEXT, timestamp REAL);
    CREATE INDEX IF NOT EXISTS audit_recent ON audit(tenant,id DESC);
    CREATE TABLE IF NOT EXISTS rate_limits(bucket TEXT PRIMARY KEY, count INTEGER NOT NULL, expires REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS rate_limit_expiry ON rate_limits(expires);
    CREATE TABLE IF NOT EXISTS ingestion_jobs(
        id TEXT PRIMARY KEY, tenant TEXT NOT NULL REFERENCES organizations(id), actor TEXT NOT NULL,
        request_key TEXT NOT NULL, fingerprint TEXT NOT NULL, payload TEXT,
        status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, available REAL NOT NULL,
        created REAL NOT NULL, result TEXT, UNIQUE(tenant,request_key)
    );
    CREATE INDEX IF NOT EXISTS ingestion_pending ON ingestion_jobs(status,available);
"""


def setup(db):
    if isinstance(db,Postgres):
        db.lock_writes()
        schema = SCHEMA.replace(" REAL"," DOUBLE PRECISION").replace(
            "INTEGER PRIMARY KEY AUTOINCREMENT","BIGSERIAL PRIMARY KEY")
        for statement in schema.split(";"):
            if statement.strip():
                db.execute(statement)
        db.execute("ALTER TABLE alerts ADD COLUMN IF NOT EXISTS event_cursor BIGSERIAL")
        db.execute("CREATE INDEX IF NOT EXISTS alerts_stream ON alerts(tenant,event_cursor)")
        db.execute("""CREATE OR REPLACE FUNCTION sentinel_audit_append_only() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Audit entries are append-only'; END; $$""")
        db.execute("DROP TRIGGER IF EXISTS audit_append_only ON audit")
        db.execute("""CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit
            FOR EACH ROW EXECUTE FUNCTION sentinel_audit_append_only()""")
    else:
        db.executescript("PRAGMA journal_mode=WAL;" + SCHEMA + """
    CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT, 'Audit entries are append-only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT, 'Audit entries are append-only'); END;
        """)
        db.execute("BEGIN IMMEDIATE")

    if os.getenv("SENTINEL_DEMO", "0") == "1" and not db.execute("SELECT 1 FROM organizations WHERE id=?", (DEMO,)).fetchone():
        seed(db)


def consume_quota(bucket, maximum, seconds):
    current = now()
    expires = (int(current // seconds) + 1) * seconds
    with database(True) as db:
        db.execute("DELETE FROM rate_limits WHERE expires <= ?", (current,))
        count = db.execute("""INSERT INTO rate_limits VALUES (?,1,?)
            ON CONFLICT(bucket) DO UPDATE SET count=rate_limits.count+1 RETURNING count AS value""",
            (bucket,expires)).fetchone()["value"]
    return max(0, int(expires-current)+1) if count > maximum else 0


def bootstrap(db, tenant, name):
    db.execute("INSERT INTO organizations VALUES (?,?)", (tenant, name))
    db.executemany('INSERT INTO rules(id,tenant,name,event_type,threshold,"window",severity) VALUES (?,?,?,?,?,?,?)',
                   [(uid(), tenant, *rule) for rule in DEFAULT_RULES])
    db.executemany("INSERT INTO documents VALUES (?,?,?,?,?)",
                   [(uid(), tenant, title, body, now()) for title, body in PLAYBOOKS])
    indicator_rule(db,tenant)


def indicator_rule(db, tenant):
    rule_id = "indicator:"+tenant
    db.execute("""INSERT INTO rules(id,tenant,name,event_type,threshold,"window",severity)
        VALUES (?,?,'Watchlisted source address','@watchlist',1,600,'high') ON CONFLICT(id) DO NOTHING""", (rule_id,tenant))
    return rule_id


def audit(db, tenant, actor, action, target):
    db.execute("INSERT INTO audit(tenant,actor,action,target,timestamp) VALUES (?,?,?,?,?)",
               (tenant, actor, action, target, now()))


def ingest(db, tenant, event):
    timestamp = event["timestamp"]
    hostname = event["asset"]["hostname"].strip().lower()
    username = event["actor"]["username"]
    ip = event["actor"]["source_ip"]
    event_id = event["event_id"] or uid()
    inserted = db.execute(
        "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant,id) DO NOTHING",
        (event_id, tenant, timestamp, now(), event["source"], event["event_type"], event["severity"],
         username, ip, hostname, json.dumps({**event, "event_id": event_id})),
    ).rowcount
    if not inserted:
        return {"id": event_id, "duplicate": True, "alerts": []}
    db.execute("INSERT INTO assets VALUES (?,?,?,?,?) ON CONFLICT(tenant,hostname) DO NOTHING",
               (uid(), tenant, hostname, event["asset"].get("kind","Endpoint"), now()))
    alerts = []
    entity = json.dumps([hostname, username, ip])
    rules = rows(db, "SELECT * FROM rules WHERE tenant=? AND enabled=1 AND event_type=? AND id<>?",
                 (tenant,event["event_type"],"indicator:"+tenant))
    for rule in rules:
        # Evaluate windows ending at any already recorded event affected by this arrival.
        candidates = rows(db, """SELECT id,timestamp FROM events
            WHERE tenant=? AND event_type=? AND hostname=? AND username=? AND ip=?
            AND timestamp BETWEEN ? AND ? ORDER BY timestamp,id""",
            (tenant, event["event_type"], hostname, username, ip, timestamp-rule["window"], timestamp+rule["window"]))
        start = 0
        for index, candidate in enumerate(candidates):
            end = candidate["timestamp"]
            if end < timestamp:
                continue
            while candidates[start]["timestamp"] < end - rule["window"]:
                start += 1
            if index-start+1 < rule["threshold"]:
                continue
            if db.execute("""SELECT 1 FROM alerts WHERE tenant=? AND rule_id=? AND entity=?
                AND timestamp BETWEEN ? AND ?""",
                (tenant, rule["id"], entity, end-rule["window"], end+rule["window"])).fetchone():
                continue
            evidence = [item["id"] for item in candidates[start:index+1]][-100:]
            alerts.append(correlate(db, tenant, rule, hostname, entity, end, evidence))
            break
    if ip and db.execute("SELECT 1 FROM indicators WHERE tenant=? AND ip=?",(tenant,ip)).fetchone():
        rule = db.execute("SELECT * FROM rules WHERE tenant=? AND id=? AND enabled=1",
                          (tenant,"indicator:"+tenant)).fetchone()
        if rule and not db.execute("""SELECT 1 FROM alerts WHERE tenant=? AND rule_id=? AND entity=?
            AND timestamp BETWEEN ? AND ?""",
            (tenant,rule["id"],entity,timestamp-rule["window"],timestamp+rule["window"])).fetchone():
            alerts.append(correlate(db,tenant,rule,hostname,entity,timestamp,[event_id]))
    return {"id": event_id, "duplicate": False, "alerts": alerts}


def correlate(db, tenant, rule, hostname, entity, timestamp, evidence):
    related = db.execute("""SELECT * FROM incidents WHERE tenant=? AND hostname=?
        AND status IN ('Open','Investigating') AND updated BETWEEN ? AND ? ORDER BY updated DESC LIMIT 1""",
        (tenant, hostname, timestamp-1800, timestamp+1800)).fetchone()
    severity = rule["severity"]
    score = SEVERITIES[severity]
    incident_id = uid()
    if related:
        incident_id = related["id"]
        severity = max((severity, related["severity"]), key=SEVERITIES.get)
        score = min(100, max(score, related["score"]) + 5)
        db.execute("UPDATE incidents SET severity=?,score=?,updated=CASE WHEN updated>? THEN updated ELSE ? END WHERE id=? AND tenant=?",
                   (severity, score, timestamp, timestamp, incident_id, tenant))
    else:
        db.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (incident_id, tenant, rule["name"], hostname, severity, score, "Open", timestamp, timestamp, ""))
    alert_id = uid()
    db.execute("INSERT INTO alerts(id,tenant,rule_id,incident_id,title,severity,hostname,entity,timestamp,evidence) VALUES (?,?,?,?,?,?,?,?,?,?)",
               (alert_id, tenant, rule["id"], incident_id, rule["name"], rule["severity"], hostname,
                entity, timestamp, json.dumps(evidence)))
    return alert_id


def seed(db):
    import random
    rng = random.Random(728)
    bootstrap(db, DEMO, "Sentinel Labs")
    base = now()
    db.execute("INSERT INTO indicators VALUES (?,?,?,?,?,?)",
               (uid(),DEMO,"203.0.113.42","Lab watchlist indicator","Synthetic demo",base))
    assets = ["auth-gateway-01", "prod-db-02", "edge-proxy-03", "finance-ws-07", "cloud-iam-01", "web-prod-04"]
    sources = ["linux_auth", "cloud_audit", "network", "windows", "application"]
    for index, hostname in enumerate(assets):
        db.execute("INSERT INTO assets VALUES (?,?,?,?,?)",
                   (uid(), DEMO, hostname, ["Gateway", "Database", "Proxy", "Workstation", "Cloud", "Server"][index], base - 86400))
    # Hourly variation makes the synthetic workload useful for exercising the dashboard.
    levels = [17, 34, 25, 43, 31, 48, 67, 54, 89, 72, 48, 36, 66, 58, 42, 77, 57, 44, 90, 63, 39, 54, 69, 48]
    for hour, size in enumerate(levels):
        start = int(base // 3600) * 3600 - (23-hour)*3600
        duration = min(3600, base-start)
        events = []
        for index in range(size):
            timestamp = start + (index + 0.5) * duration / size
            events.append((uid(), DEMO, timestamp, timestamp, rng.choice(sources),
                           rng.choice(["login_success", "network_flow", "file_read", "service_heartbeat"]),
                           rng.choices(["info","low","medium"], [80,17,3])[0],
                           rng.choice(["svc-monitor", "analyst", "svc-build", "sysadmin"]),
                           "192.0.2." + str(rng.randint(1, 40)), rng.choice(assets), "{}"))
        db.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?)", events)
    examples = [(6, 0, 0), (14, 1, 1), (28, 2, 2), (43, 3, 3), (57, 4, 4), (82, 0, 5), (112, 2, 3), (166, 1, 2)]
    for minutes, rule_index, asset_index in reversed(examples):
        rule = DEFAULT_RULES[rule_index]
        for attempt in range(rule[2]):
            ingest(db, DEMO, {"event_id": "", "timestamp": base-minutes*60+attempt,
                  "source": sources[asset_index % len(sources)], "event_type": rule[1], "severity": rule[4],
                  "actor": {"username": "svc-admin", "source_ip": f"198.51.100.{20+asset_index}"},
                  "asset": {"hostname": assets[asset_index]}, "metadata": {"synthetic": True}})
    audit(db, DEMO, "system", "demo.seeded", "Synthetic telemetry")
