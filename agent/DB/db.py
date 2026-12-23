"""The SOC database (SQLite): the ONLY file with SQL in it. Redis stays the message bus.

Several programs use the same file at once (commander container, executor and approvals
on WSL), so it runs in WAL mode with a busy timeout, and every write is one short
"BEGIN IMMEDIATE" transaction. All queries use ? parameters, never strings built from data.
The SSH sensors open it READ-ONLY (DB_READONLY=1, a read-only mount) for "failed_before".

CLI:
    python DB/db.py stats                 row counts per table
    python DB/db.py ip 10.10.20.10        what we know about one IP (the commander's ip_history)
"""
import datetime
import ipaddress
import json
import os
import sqlite3
import sys
from contextlib import contextmanager

from untrusted import clean

DB_PATH = os.environ.get("DB_PATH") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "data", "soc.db")
SCHEMA_VERSION = 3
READ_ONLY = os.environ.get("DB_READONLY", "0") == "1"   # sensors: read, never write or migrate
MAX_HISTORY_CHARS = 3000

# approvals: waiting -> approved -> executing -> executed | execution_failed
#            waiting -> denied | expired;  approved -> expired (not carried out in time)
# The format() only puts in a constant table name (used by the migration), never data.
APPROVALS_TABLE = """CREATE TABLE IF NOT EXISTS {name} (
        id INTEGER PRIMARY KEY, decision_id INTEGER REFERENCES decisions(id),
        action TEXT NOT NULL, target TEXT NOT NULL, minutes INTEGER NOT NULL,
        category TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('waiting','approved','executing','executed',
                                               'execution_failed','denied','expired')),
        created_at TEXT NOT NULL, decided_at TEXT, done_at TEXT, note TEXT, decision_json TEXT,
        spot_check INTEGER NOT NULL DEFAULT 0, port INTEGER)"""
APPROVAL_COLUMNS_V1 = ("id, decision_id, action, target, minutes, category, status, created_at, "
                       "decided_at, note, decision_json")
NEW_FINDING_COLUMNS = (("in_iface", "TEXT"), ("spoofed", "INTEGER"), ("currently_blocked", "INTEGER"),
                       ("failed_logins", "INTEGER"), ("made_without_ai", "INTEGER"))
# Version 3: block_port needs a port next to the target (NULL for every other action)
PORT_TABLES = ("decisions", "approvals", "auto_actions")

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS schema_version (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY, stream_id TEXT UNIQUE, source TEXT NOT NULL, sensor TEXT,
        severity TEXT NOT NULL, title TEXT NOT NULL, src_ip TEXT, dst_ip TEXT,
        dst_port INTEGER, host TEXT, count INTEGER, evidence TEXT, attack_type TEXT,
        confidence REAL, first_seen TEXT, last_seen TEXT, received_at TEXT NOT NULL,
        in_iface TEXT, spoofed INTEGER, currently_blocked INTEGER, failed_logins INTEGER,
        made_without_ai INTEGER)""",
    "CREATE INDEX IF NOT EXISTS findings_src ON findings (src_ip, received_at)",
    "CREATE INDEX IF NOT EXISTS findings_dst ON findings (dst_ip)",
    """CREATE TABLE IF NOT EXISTS decisions (
        id INTEGER PRIMARY KEY, incident TEXT, risk TEXT, confidence REAL, reasoning TEXT,
        action TEXT, target_ip TEXT, duration_minutes INTEGER, needs_human INTEGER,
        model TEXT, created_at TEXT NOT NULL, port INTEGER)""",
    "CREATE INDEX IF NOT EXISTS decisions_target ON decisions (target_ip, created_at)",
    """CREATE TABLE IF NOT EXISTS decision_findings (
        decision_id INTEGER NOT NULL REFERENCES decisions(id),
        finding_id INTEGER NOT NULL REFERENCES findings(id),
        PRIMARY KEY (decision_id, finding_id))""",
    APPROVALS_TABLE.format(name="approvals"),
    "CREATE INDEX IF NOT EXISTS approvals_status ON approvals (status)",
    # Each decision id is handled by the executor once (replay protection)
    """CREATE TABLE IF NOT EXISTS handled_decisions (
        decision_id INTEGER PRIMARY KEY REFERENCES decisions(id), message_id TEXT,
        handled_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS auto_actions (
        id INTEGER PRIMARY KEY, decision_id INTEGER REFERENCES decisions(id),
        action TEXT NOT NULL, target TEXT NOT NULL, minutes INTEGER NOT NULL,
        category TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('active','expired','undone')),
        created_at TEXT NOT NULL, expires_at TEXT NOT NULL, decision_json TEXT, port INTEGER)""",
    "CREATE INDEX IF NOT EXISTS auto_target ON auto_actions (target, status)",
    """CREATE TABLE IF NOT EXISTS actions (
        id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, event TEXT NOT NULL,
        action TEXT, target TEXT, approval_id INTEGER, details_json TEXT)""",
    "CREATE INDEX IF NOT EXISTS actions_target ON actions (target)",
    """CREATE TABLE IF NOT EXISTS outcomes (
        id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, category TEXT NOT NULL,
        verdict TEXT NOT NULL CHECK (verdict IN ('approved','denied','undone')),
        via TEXT, confidence REAL, risk TEXT, target TEXT, incident TEXT, note TEXT,
        approval_id INTEGER)""",
    "CREATE INDEX IF NOT EXISTS outcomes_category ON outcomes (category, id)",
    """CREATE TABLE IF NOT EXISTS lessons (
        id INTEGER PRIMARY KEY, lesson TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'human',
        created_at TEXT NOT NULL)""",
    # One row per IP we know anything about
    """CREATE VIEW IF NOT EXISTS ip_profiles AS
        WITH ips(ip) AS (
            SELECT src_ip FROM findings WHERE src_ip IS NOT NULL
            UNION SELECT dst_ip FROM findings WHERE dst_ip IS NOT NULL
            UNION SELECT target_ip FROM decisions WHERE target_ip IS NOT NULL
            UNION SELECT target FROM actions WHERE target IS NOT NULL)
        SELECT ip,
            (SELECT MIN(received_at) FROM findings WHERE src_ip = ip OR dst_ip = ip) AS first_seen,
            (SELECT MAX(received_at) FROM findings WHERE src_ip = ip OR dst_ip = ip) AS last_seen,
            (SELECT COUNT(*) FROM findings WHERE src_ip = ip OR dst_ip = ip) AS n_findings,
            (SELECT COUNT(*) FROM decisions WHERE target_ip = ip) AS n_decisions,
            (SELECT COUNT(*) FROM actions WHERE target = ip AND event = 'executed') AS n_blocks,
            (SELECT event || ' ' || COALESCE(action, '') FROM actions
                WHERE target = ip ORDER BY id DESC LIMIT 1) AS last_action,
            (SELECT verdict FROM outcomes WHERE target = ip ORDER BY id DESC LIMIT 1) AS last_verdict
        FROM ips""",
]

# Constant queries for "stats" (table names are fixed here, never taken from input)
COUNT_QUERIES = {name: f"SELECT COUNT(*) FROM {name}" for name in (
    "findings", "decisions", "decision_findings", "approvals", "auto_actions",
    "actions", "outcomes", "lessons", "handled_decisions", "ip_profiles")}

_conn = None


# ---------------------------------------------------------------- connection

def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def iso_ago(seconds):
    return (datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _fix_owner(path):
    """When root (the WSL executor) creates the files, give them to the folder's owner,
    so the non-root commander container can still write (else: 'readonly database')."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    st = os.stat(os.path.dirname(path))
    for f in (path, path + "-wal", path + "-shm"):
        try:
            if os.stat(f).st_uid != st.st_uid:
                os.chown(f, st.st_uid, st.st_gid)
        except OSError:
            pass


def use(path):
    """Switch to another database file (tests use a temporary one)."""
    global DB_PATH, _conn
    if _conn is not None:
        _conn.close()
    DB_PATH, _conn = path, None


def conn():
    """The process's connection; creates the file and the schema on first use."""
    global _conn
    if _conn is None and READ_ONLY:
        # Read-only: no schema changes, no journal_mode change (the writers set WAL)
        c = sqlite3.connect(f"file:{os.path.abspath(DB_PATH)}?mode=ro", uri=True, timeout=5)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout = 5000")
        _conn = c
        return _conn
    if _conn is None:
        os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
        c = sqlite3.connect(DB_PATH, timeout=5, isolation_level=None)   # we manage transactions
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout = 5000")
        c.execute("PRAGMA journal_mode = WAL")
        c.execute("PRAGMA synchronous = NORMAL")
        c.execute("PRAGMA foreign_keys = ON")
        _conn = c
        with write() as w:
            for statement in SCHEMA:
                w.execute(statement)
            _migrate(w)
        _fix_owner(os.path.abspath(DB_PATH))
    return _conn


def _migrate(w):
    """Bring an older database up to SCHEMA_VERSION (runs inside the schema transaction)."""
    have = {row[0] for row in w.execute("SELECT version FROM schema_version")}
    if 2 not in have:
        # findings: new code facts
        cols = {row[1] for row in w.execute("PRAGMA table_info(findings)")}
        for name, kind in NEW_FINDING_COLUMNS:
            if name not in cols:
                w.execute(f"ALTER TABLE findings ADD COLUMN {name} {kind}")   # constants only
        # approvals: new statuses need a new CHECK, which SQLite can only get by rebuilding
        sql = w.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='approvals'").fetchone()[0]
        if "execution_failed" not in sql:
            w.execute(APPROVALS_TABLE.format(name="approvals_v2"))
            w.execute(f"INSERT INTO approvals_v2 ({APPROVAL_COLUMNS_V1}) "
                      f"SELECT {APPROVAL_COLUMNS_V1} FROM approvals")
            w.execute("DROP TABLE approvals")
            w.execute("ALTER TABLE approvals_v2 RENAME TO approvals")
            w.execute("CREATE INDEX IF NOT EXISTS approvals_status ON approvals (status)")
        # Decisions made before version 2 count as handled: they can never be replayed
        w.execute("""INSERT OR IGNORE INTO handled_decisions (decision_id, message_id, handled_at)
                     SELECT id, 'before schema 2', ? FROM decisions""", (now_iso(),))
    if 3 not in have:
        for table in PORT_TABLES:                                         # constants only
            cols = {row[1] for row in w.execute(f"PRAGMA table_info({table})")}
            if "port" not in cols:
                w.execute(f"ALTER TABLE {table} ADD COLUMN port INTEGER")
    for version in range(1, SCHEMA_VERSION + 1):
        w.execute("INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
                  (version, now_iso()))


@contextmanager
def write():
    """One short write transaction. IMMEDIATE takes the write lock at the start, so two
    writers wait for each other (busy_timeout) instead of failing halfway."""
    c = _conn if _conn is not None else conn()
    c.execute("BEGIN IMMEDIATE")
    try:
        yield c
    except BaseException:
        c.execute("ROLLBACK")
        raise
    c.execute("COMMIT")


def _rows(query, params=()):
    return [dict(r) for r in conn().execute(query, params).fetchall()]


def _one(query, params=()):
    row = conn().execute(query, params).fetchone()
    return dict(row) if row else None


def _ip(value):
    """A validated IP as text (raises ValueError)."""
    return str(ipaddress.ip_address(str(value).strip()))


def _flag(value):
    """True/False/None -> 1/0/None for SQLite."""
    return None if value is None else int(bool(value))


def _json(value, limit=8000):
    return json.dumps(value, default=str)[:limit]


# ---------------------------------------------------------------- findings and decisions

def add_finding(f, stream_id=None, received_at=None):
    """Store one (already validated) finding; returns its id. The same Redis id is stored once."""
    with write() as w:
        w.execute(
            """INSERT OR IGNORE INTO findings (stream_id, source, sensor, severity, title, src_ip,
                   dst_ip, dst_port, host, count, evidence, attack_type, confidence,
                   first_seen, last_seen, received_at, in_iface, spoofed, currently_blocked,
                   failed_logins, made_without_ai)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (stream_id, f.get("source"), f.get("sensor"), f.get("severity"), f.get("title"),
             f.get("src_ip"), f.get("dst_ip"), f.get("dst_port"), f.get("host"), f.get("count"),
             f.get("evidence"), f.get("attack_type"), f.get("confidence"),
             f.get("first_seen"), f.get("last_seen"), received_at or now_iso(),
             f.get("in_iface"), _flag(f.get("spoofed")), _flag(f.get("currently_blocked")),
             f.get("failed_logins"), _flag(f.get("made_without_ai"))))
        if stream_id is not None:
            return w.execute("SELECT id FROM findings WHERE stream_id = ?", (stream_id,)).fetchone()[0]
        return w.execute("SELECT last_insert_rowid()").fetchone()[0]


def add_decision(d, model=None, finding_ids=(), created_at=None):
    """Store one commander decision and link it to the findings it was based on."""
    with write() as w:
        cur = w.execute(
            """INSERT INTO decisions (incident, risk, confidence, reasoning, action, target_ip,
                   duration_minutes, needs_human, model, created_at, port)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (d.get("incident"), d.get("risk"), d.get("confidence"), d.get("reasoning"),
             d.get("action"), d.get("target_ip"), d.get("duration_minutes"),
             None if d.get("needs_human") is None else int(bool(d.get("needs_human"))),
             model, created_at or now_iso(), d.get("port")))
        decision_id = cur.lastrowid
        for fid in finding_ids:
            w.execute("INSERT OR IGNORE INTO decision_findings (decision_id, finding_id) VALUES (?, ?)",
                      (decision_id, fid))
        return decision_id


def recent_decisions(n=10):
    """The newest n decisions, oldest first, each with the number of linked findings."""
    rows = _rows("""SELECT d.*, (SELECT COUNT(*) FROM decision_findings df
                                 WHERE df.decision_id = d.id) AS n_findings
                    FROM decisions d ORDER BY d.id DESC LIMIT ?""", (int(n),))
    return list(reversed(rows))


def decision_exists(decision_id):
    try:
        return _one("SELECT id FROM decisions WHERE id = ?", (int(decision_id),)) is not None
    except (TypeError, ValueError):
        return False


def get_decision(decision_id):
    """One stored decision as a dict, or None. The executor trusts THIS, not the Redis message."""
    return _one("SELECT * FROM decisions WHERE id = ?", (int(decision_id),))


def claim_decision(decision_id, message_id=None):
    """True only the FIRST time an id is claimed: every decision is handled once."""
    with write() as w:
        return w.execute("""INSERT OR IGNORE INTO handled_decisions (decision_id, message_id, handled_at)
                            VALUES (?, ?, ?)""",
                         (int(decision_id), None if message_id is None else str(message_id)[:40],
                          now_iso())).rowcount == 1


def target_in_findings(decision_id, ip, as_victim=False, host=None):
    """Is `ip` in a NON-spoofed finding linked to this decision?

    as_victim=False (block_ip): the ip must be a finding's src_ip.
    as_victim=True (isolate_host): src_ip, dst_ip, or the finding's host name.
    A spoofed finding (an inside address faked from outside) never counts.
    """
    victim = 1 if as_victim else 0
    row = _one("""SELECT f.id FROM decision_findings df JOIN findings f ON f.id = df.finding_id
                  WHERE df.decision_id = ? AND COALESCE(f.spoofed, 0) = 0
                    AND (f.src_ip = ? OR (? = 1 AND (f.dst_ip = ? OR (? IS NOT NULL AND f.host = ?))))
                  LIMIT 1""", (int(decision_id), ip, victim, ip, host, host))
    return row is not None


def has_real_finding(decision_id):
    """At least one NON-spoofed finding is linked to this decision (grounds quarantine_network,
    which has no target IP)."""
    return _one("""SELECT f.id FROM decision_findings df JOIN findings f ON f.id = df.finding_id
                   WHERE df.decision_id = ? AND COALESCE(f.spoofed, 0) = 0 LIMIT 1""",
                (int(decision_id),)) is not None


def ssh_failed_since(ip, since_iso):
    """Failed SSH logins from `ip` on ANY lab client since `since_iso` (from ssh findings)."""
    row = _one("""SELECT COALESCE(SUM(failed_logins), 0) AS n FROM findings
                  WHERE source = 'ssh' AND src_ip = ? AND received_at >= ?""", (_ip(ip), since_iso))
    return int(row["n"]) if row else 0


# ---------------------------------------------------------------- approvals (was a Redis hash)

def create_approval(decision_id, action, target, minutes, category, decision, spot_check=False,
                    port=None):
    with write() as w:
        cur = w.execute(
            """INSERT INTO approvals (decision_id, action, target, minutes, category, status,
                   created_at, decision_json, spot_check, port)
               VALUES (?, ?, ?, ?, ?, 'waiting', ?, ?, ?, ?)""",
            (decision_id, action, target, int(minutes), category, now_iso(), _json(decision),
             int(bool(spot_check)), port))
        return cur.lastrowid


def _approval(row):
    if row is None:
        return None
    row["decision"] = json.loads(row.pop("decision_json") or "{}")
    return row


def get_approval(approval_id):
    try:
        return _approval(_one("SELECT * FROM approvals WHERE id = ?", (int(approval_id),)))
    except (TypeError, ValueError):
        return None


def approvals_with_status(*statuses):
    """Approvals in the given statuses, oldest first."""
    rows = []
    for status in statuses:
        rows += _rows("SELECT * FROM approvals WHERE status = ? ORDER BY id", (status,))
    return [_approval(r) for r in sorted(rows, key=lambda r: r["id"])]


def open_approval_for(action, target, port=None):
    """A waiting, approved or executing request for the same action, target and port."""
    return _approval(_one("""SELECT * FROM approvals WHERE action = ? AND target = ? AND port IS ?
                             AND status IN ('waiting', 'approved', 'executing') ORDER BY id LIMIT 1""",
                          (action, target, port)))


# Which time column a status change sets: the human's answer, or the executor's work
_TIME_COLUMN = {"decided_at": "UPDATE approvals SET status = ?, decided_at = ?, note = COALESCE(?, note) "
                              "WHERE id = ? AND status = ?",
                "done_at": "UPDATE approvals SET status = ?, done_at = ?, note = COALESCE(?, note) "
                           "WHERE id = ? AND status = ?"}


def change_approval(approval_id, old_status, new_status, note=None, time_column="decided_at"):
    """Move one approval from old_status to new_status. True only if THIS call changed it,
    so an answer (or an execution) can never be applied twice."""
    with write() as w:
        cur = w.execute(_TIME_COLUMN[time_column],
                        (new_status, now_iso(), note, int(approval_id), old_status))
        return cur.rowcount == 1


# ---------------------------------------------------------------- auto actions (was a Redis hash)

def add_auto_action(decision_id, action, target, minutes, category, decision, port=None):
    expires = (datetime.datetime.now(datetime.timezone.utc)
               + datetime.timedelta(minutes=int(minutes))).isoformat(timespec="seconds")
    with write() as w:
        return w.execute(
            """INSERT INTO auto_actions (decision_id, action, target, minutes, category, status,
                   created_at, expires_at, decision_json, port)
               VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)""",
            (decision_id, action, target, int(minutes), category, now_iso(), expires,
             _json(decision), port)).lastrowid


def active_auto_action(target, port=None):
    """The active automatic action on this target (and port: None = an IP block)."""
    row = _one("""SELECT * FROM auto_actions WHERE target = ? AND port IS ? AND status = 'active'
                  ORDER BY id DESC LIMIT 1""", (target, port))
    if row:
        row["decision"] = json.loads(row.pop("decision_json") or "{}")
    return row


def count_auto_actions_since(since_iso):
    """Automatic actions since `since_iso` (any status): the hourly limit survives restarts."""
    return _one("SELECT COUNT(*) AS n FROM auto_actions WHERE created_at >= ?", (since_iso,))["n"]


def count_trusted_in_category(category):
    """How many trusted decisions this category had: automatic actions plus spot checks."""
    return _one("""SELECT (SELECT COUNT(*) FROM auto_actions WHERE category = ?)
                        + (SELECT COUNT(*) FROM approvals WHERE category = ? AND spot_check = 1) AS n""",
                (category, category))["n"]


def expire_auto_actions():
    """Blocks whose time is over: nothing left to undo. Returns how many."""
    with write() as w:
        return w.execute("UPDATE auto_actions SET status = 'expired' WHERE status = 'active' AND expires_at <= ?",
                         (now_iso(),)).rowcount


def undo_auto_action(auto_id):
    """Mark an automatic action as undone by the human. True only once."""
    with write() as w:
        return w.execute("UPDATE auto_actions SET status = 'undone' WHERE id = ? AND status = 'active'",
                         (int(auto_id),)).rowcount == 1


# ---------------------------------------------------------------- audit log, outcomes, lessons

def add_action(event, details, created_at=None):
    """One audit-log line. `target`, `action` and an approval id get their own columns."""
    approval_id = details.get("id")
    approval_id = int(approval_id) if str(approval_id).isdigit() else None
    target = details.get("target")
    with write() as w:
        return w.execute(
            """INSERT INTO actions (created_at, event, action, target, approval_id, details_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (created_at or now_iso(), str(event), details.get("action"),
             None if target is None else str(target), approval_id, _json(details))).lastrowid


def add_outcome(record, created_at=None, approval_id=None):
    with write() as w:
        return w.execute(
            """INSERT INTO outcomes (created_at, category, verdict, via, confidence, risk, target,
                   incident, note, approval_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (created_at or now_iso(), record["category"], record["verdict"], record.get("via"),
             record.get("confidence"), record.get("risk"), record.get("target"),
             record.get("incident"), record.get("note"), approval_id)).lastrowid


def load_outcomes():
    """All outcomes, oldest first, with the same keys trust.py used from outcomes.jsonl."""
    rows = _rows("SELECT * FROM outcomes ORDER BY id")
    for r in rows:
        r["time"] = r["created_at"]
    return rows


def add_lesson(lesson, source="human", created_at=None):
    with write() as w:
        return w.execute("INSERT INTO lessons (lesson, source, created_at) VALUES (?, ?, ?)",
                         (lesson, source, created_at or now_iso())).lastrowid


def recent_lessons(n=20):
    rows = _rows("SELECT lesson FROM lessons ORDER BY id DESC LIMIT ?", (int(n),))
    return [r["lesson"] for r in reversed(rows)]


# ---------------------------------------------------------------- what we know about an IP

def ip_profile(ip):
    return _one("SELECT * FROM ip_profiles WHERE ip = ?", (_ip(ip),))


def _escaped_len(data):
    """Characters of `data` as JSON after < and > are escaped (\\u003c, \\u003e: 6 characters
    each), the same text the commander's tool_content sends to the model."""
    text = json.dumps(data, default=str)
    return len(text) + 5 * (text.count("<") + text.count(">"))


def ip_history(ip, days=7):
    """Short summary for the commander's ip_history tool: at most MAX_HISTORY_CHARS as JSON."""
    ip = _ip(ip)
    days = max(1, min(int(days), 90))
    since = iso_ago(days * 86400)
    by_source = _rows("""SELECT source, COUNT(*) AS n, MAX(received_at) AS last
                         FROM findings WHERE (src_ip = ? OR dst_ip = ?) AND received_at >= ?
                         GROUP BY source ORDER BY n DESC""", (ip, ip, since))
    findings = _rows("""SELECT received_at AS time, source, severity, title FROM findings
                        WHERE (src_ip = ? OR dst_ip = ?) AND received_at >= ?
                        ORDER BY id DESC LIMIT 5""", (ip, ip, since))
    decisions = _rows("""SELECT created_at AS time, action, risk, needs_human, incident FROM decisions
                         WHERE target_ip = ? AND created_at >= ? ORDER BY id DESC LIMIT 5""", (ip, since))
    actions = _rows("""SELECT created_at AS time, event, action FROM actions
                       WHERE target = ? AND created_at >= ? ORDER BY id DESC LIMIT 5""", (ip, since))
    verdicts = _rows("""SELECT created_at AS time, verdict, category, note FROM outcomes
                        WHERE target = ? AND created_at >= ? ORDER BY id DESC LIMIT 5""", (ip, since))
    for row in findings + decisions + verdicts:
        for key in ("title", "incident", "note"):
            if key in row:
                row[key] = clean(row[key], 120)
    result = {"ip": ip, "days": days, "profile": ip_profile(ip), "findings_by_source": by_source,
              "recent_findings": findings, "decisions": decisions, "actions": actions,
              "verdicts": verdicts}
    # Shrink the lists until the summary fits
    while _escaped_len(result) > MAX_HISTORY_CHARS:
        longest = max(("recent_findings", "decisions", "actions", "verdicts", "findings_by_source"),
                      key=lambda k: _escaped_len(result[k]))
        if not result[longest]:
            break
        result[longest] = result[longest][:-1]
    return result


def ip_summary_line(ip):
    """One line for the commander's prompt, or None if the IP is unknown."""
    p = ip_profile(ip)
    if not p:
        return None
    return (f"{p['ip']}: first seen {p['first_seen'] or '-'}, last seen {p['last_seen'] or '-'}, "
            f"{p['n_findings']} findings, {p['n_decisions']} decisions, {p['n_blocks']} executed actions, "
            f"last action '{clean(p['last_action'] or '-', 60)}', last verdict {p['last_verdict'] or '-'}")


def stats():
    c = conn()
    return {name: c.execute(query).fetchone()[0] for name, query in COUNT_QUERIES.items()}


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["stats"]:
        print(f"{DB_PATH}")
        for name, n in stats().items():
            print(f"  {name:18} {n}")
    elif len(args) == 2 and args[0] == "ip":
        try:
            print(json.dumps(ip_history(args[1]), indent=1, default=str))
        except ValueError as err:
            sys.exit(f"Not an IP address: {err}")
    else:
        print(__doc__)
