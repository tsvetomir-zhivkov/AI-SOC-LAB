"""Read-only queries for the web page that db.py does not have.

Every query has ? parameters and a LIMIT, and runs on its OWN read-only connection
(mode=ro), opened and closed per call. The file is db.DB_PATH (tests switch it with db.use()).
"""
import json
import os
import sqlite3
from contextlib import closing

import db

LIMIT = 50


def _connect():
    path = os.path.abspath(db.DB_PATH)
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout = 5000")
    return c


def _rows(query, params=()):
    with closing(_connect()) as c:
        return [dict(r) for r in c.execute(query, params).fetchall()]


def ping():
    """True if the database can be read."""
    return _rows("SELECT 1 AS ok")[0]["ok"] == 1


def waiting_count():
    return _rows("SELECT COUNT(*) AS n FROM approvals WHERE status = 'waiting'")[0]["n"]


def answered_approvals(limit=LIMIT):
    """The newest answered requests (every status except waiting), newest first."""
    rows = _rows("""SELECT id, decision_id, action, target, port, minutes, status, created_at,
                           decided_at, done_at, note
                    FROM approvals WHERE status != 'waiting' ORDER BY id DESC LIMIT ?""", (int(limit),))
    return rows


def sensors():
    """The sensor names that wrote findings (for the filter)."""
    return [r["sensor"] for r in _rows("""SELECT DISTINCT sensor FROM findings
                                          WHERE sensor IS NOT NULL ORDER BY sensor LIMIT 100""")]


def findings(sensor=None, limit=LIMIT):
    """The newest findings, newest first; only one sensor's if `sensor` is given."""
    if sensor:
        return _rows("""SELECT id, received_at, sensor, severity, title, src_ip, dst_ip, dst_port,
                               host, count, evidence
                        FROM findings WHERE sensor = ? ORDER BY id DESC LIMIT ?""", (sensor, int(limit)))
    return _rows("""SELECT id, received_at, sensor, severity, title, src_ip, dst_ip, dst_port,
                           host, count, evidence
                    FROM findings ORDER BY id DESC LIMIT ?""", (int(limit),))


def decisions(limit=LIMIT):
    """The newest decisions, newest first, each with its linked findings ("findings")."""
    rows = _rows("""SELECT id, created_at, incident, risk, action, target_ip, port, duration_minutes,
                           confidence, needs_human, reasoning
                    FROM decisions ORDER BY id DESC LIMIT ?""", (int(limit),))
    for r in rows:
        r["findings"] = []
    if not rows:
        return rows
    ids = [int(r["id"]) for r in rows]
    marks = ", ".join("?" for _ in ids)               # only "?" marks; the ids are parameters
    linked = _rows(f"""SELECT df.decision_id, f.id, f.sensor, f.severity, f.title, f.src_ip
                       FROM decision_findings df JOIN findings f ON f.id = df.finding_id
                       WHERE df.decision_id IN ({marks}) ORDER BY f.id DESC LIMIT 1000""", ids)
    by_id = {r["id"]: r for r in rows}
    for f in linked:
        by_id[f.pop("decision_id")]["findings"].append(f)
    return rows


def actions(limit=LIMIT):
    """The newest rows of the audit log (table actions), newest first."""
    rows = _rows("""SELECT id, created_at, event, action, target, approval_id, details_json
                    FROM actions ORDER BY id DESC LIMIT ?""", (int(limit),))
    for r in rows:
        r["details"] = _short_details(r.pop("details_json"))
    return rows


def auto_actions(limit=LIMIT):
    """The newest automatic actions with their status in the database, newest first."""
    return _rows("""SELECT id, decision_id, created_at, expires_at, action, target, port, minutes,
                           category, status
                    FROM auto_actions ORDER BY id DESC LIMIT ?""", (int(limit),))


def _short_details(text, limit=300):
    """The audit details as one short line of text (shown escaped, never as HTML)."""
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return str(text)[:limit]
    if not isinstance(data, dict):
        return str(data)[:limit]
    skip = {"action", "target"}                      # already in their own columns
    line = ", ".join(f"{k}={v}" for k, v in data.items() if k not in skip)
    return line[:limit]
