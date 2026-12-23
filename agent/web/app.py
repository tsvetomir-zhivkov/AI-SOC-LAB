"""The SOC lab web page: what the agents did, and Approve / Deny for waiting requests.

Run:  python web/app.py        (in its container: http://127.0.0.1:8080)

- Everything shown comes from the SQLite database (db.DB_PATH). No logs, no Redis, no router.
- Approve and Deny call administrator/approvals.py's answer(), the same code as the terminal:
  trust, "answered only once" and the expiry work exactly as there. The executor still does
  the SSH; this page has no SSH key and no API key.
- All database text may be written by an attacker: Jinja autoescape stays on, no |safe.
- Only the Host names 127.0.0.1:8080 and localhost:8080; a POST only with the same Origin.
"""
import contextlib
import datetime
import io
import os
import sys
import threading

from flask import Flask, abort, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.serving import WSGIRequestHandler

import approvals                     # administrator/approvals.py: the terminal's approve / deny
import db
import queries
from executor import APPROVAL_TIMEOUT

ALLOWED_HOSTS = {"127.0.0.1:8080", "localhost:8080"}
ALLOWED_ORIGINS = {"http://127.0.0.1:8080", "http://localhost:8080"}
SEVERITIES = ("low", "medium", "high", "critical")
PAGES = ("approvals", "sensors", "commander", "executor")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")

_answer_lock = threading.Lock()      # answer() prints its result; one answer at a time


def create_app():
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.urandom(32),               # only for the one-time message after a button
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_HTTPONLY=True,
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    app.jinja_env.autoescape = True              # also for any template name (never turned off)

    @app.before_request
    def check_host_and_origin():
        if request.host not in ALLOWED_HOSTS:
            abort(400, "Unknown host name.")
        if request.method == "POST" and request.headers.get("Origin") not in ALLOWED_ORIGINS:
            abort(403, "This request did not come from this page.")

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"     # else browsers send "Origin: null" on POST
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(Exception)
    def short_error(err):
        if isinstance(err, HTTPException):
            return render_template("error.html", message=err.description, code=err.code), err.code
        app.logger.exception("error on %s", request.path)      # the traceback goes to the log only
        return render_template("error.html", message="Something went wrong. See the container log.",
                               code=500), 500

    @app.context_processor
    def menu():
        try:
            waiting = queries.waiting_count()
        except Exception:
            waiting = "?"
        return {"waiting_count": waiting, "severity_class": severity_class}

    @app.get("/")
    def approvals_page():
        return page("approvals")

    @app.get("/sensors")
    def sensors_page():
        return page("sensors")

    @app.get("/commander")
    def commander_page():
        return page("commander")

    @app.get("/executor")
    def executor_page():
        return page("executor")

    @app.get("/part/<name>")
    def part(name):
        """Only the changing part of a page, for the 5-second refresh."""
        if name not in PAGES:
            abort(404, "No such page.")
        response = app.make_response(render_template(f"_{name}.html", **data_for(name)))
        response.headers["X-Waiting"] = str(queries.waiting_count())
        return response

    @app.post("/approve/<int:approval_id>")
    def approve(approval_id):
        return answer(approval_id, "approved")

    @app.post("/deny/<int:approval_id>")
    def deny(approval_id):
        return answer(approval_id, "denied")

    @app.get("/health")
    def health():
        queries.ping()
        return "ok", 200, {"Content-Type": "text/plain"}

    return app


def page(name):
    return render_template(f"{name}.html", page=name, message=session.pop("message", None),
                           **data_for(name))


def data_for(name):
    """The rows one page shows (newest first)."""
    if name == "approvals":
        waiting = list(reversed(db.approvals_with_status("waiting")))
        for p in waiting:
            p["seconds_left"] = seconds_left(p["created_at"])
        return {"waiting": waiting, "answered": queries.answered_approvals()}
    if name == "sensors":
        sensor = request.args.get("sensor") or None
        return {"findings": queries.findings(sensor), "sensors": queries.sensors(), "sensor": sensor}
    if name == "commander":
        return {"decisions": queries.decisions()}
    return {"actions": queries.actions(), "auto_actions": queries.auto_actions()}


def seconds_left(created_at):
    """Seconds until the executor expires a waiting request (it never goes below 0)."""
    created = datetime.datetime.fromisoformat(created_at)
    end = created + datetime.timedelta(seconds=APPROVAL_TIMEOUT)
    return max(0, int((end - datetime.datetime.now(datetime.timezone.utc)).total_seconds()))


def severity_class(value):
    """A fixed CSS class for a severity or risk; anything else is "unknown"."""
    return f"sev-{value}" if value in SEVERITIES else "sev-unknown"


def answer(approval_id, verdict):
    """approvals.answer() decides everything; its printed result becomes the page's message."""
    out = io.StringIO()
    with _answer_lock, contextlib.redirect_stdout(out):
        approvals.answer(str(approval_id), verdict, "")
    text = out.getvalue()
    sys.stdout.write(text)                                   # the same lines in the container log
    session["message"] = text.strip() or f"#{approval_id}: no answer from approvals.py."
    return redirect(url_for("approvals_page"), code=303)


app = create_app()

class Handler(WSGIRequestHandler):
    timeout = 2          # one request at a time: drop a connection that sends nothing in 2 s


if __name__ == "__main__":
    # debug off; one request at a time (a page for one person on this computer)
    app.run(host="0.0.0.0", port=8080, debug=False, threaded=False, request_handler=Handler)
