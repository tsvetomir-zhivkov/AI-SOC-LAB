"""Rules for suspicious HTTP requests (no LLM). Used by http_sensor.py.

Every rule returns a short reason name. Only requests with at least one reason are
looked at further; everything else is ignored, so the LLM sees very little.
"""
import re
from urllib.parse import unquote_plus

LONG_URL = 500
SCANNER_AGENTS = ("nikto", "sqlmap", "gobuster", "dirbuster", "dirb", "wfuzz", "ffuf",
                  "nmap", "masscan", "nuclei", "zgrab", "hydra", "wpscan", "acunetix")

TRAVERSAL = re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini")
SQL = re.compile(r"union(\s|/\*.*?\*/)+(all\s+)?select|select\s.+\sfrom\s|'\s*or\s+'?\d|"
                 r"\bor\s+1\s*=\s*1|information_schema|sleep\s*\(|benchmark\s*\(|"
                 r";\s*drop\s+table|xp_cmdshell|'\s*--", re.I)
XSS = re.compile(r"<script|javascript:|onerror\s*=|onload\s*=|<iframe|<svg", re.I)


def decode(url):
    """URL-decode twice (attackers double-encode to hide '../'), lower case."""
    text = str(url or "")
    for _ in range(2):
        text = unquote_plus(text)
    return text.lower()


def flag(event):
    """Reasons why one Suricata http event looks suspicious (empty list = fine)."""
    http = event.get("http") or {}
    if not isinstance(http, dict):
        return []
    url = str(http.get("url") or "")
    decoded = decode(url)
    agent = str(http.get("http_user_agent") or "").lower()
    reasons = []
    if TRAVERSAL.search(decoded):
        reasons.append("path_traversal")
    if SQL.search(decoded):
        reasons.append("sql_injection")
    if XSS.search(decoded):
        reasons.append("xss")
    if len(url) > LONG_URL:
        reasons.append("long_url")
    if any(name in agent for name in SCANNER_AGENTS):
        reasons.append("scanner_user_agent")
    return reasons


def severity(reasons):
    """Severity for a rule-only finding (used when the LLM is not available)."""
    if {"sql_injection", "path_traversal", "xss"} & set(reasons):
        return "high"
    return "medium"
