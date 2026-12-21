"""Publish findings in the common format (schemas.Finding) to the "findings" stream.

Used by every sensor. It never imports the LLM client, so rule-only sensors stay LLM-free.
"""
import datetime

from pydantic import ValidationError

from redis_bus import publish
from schemas import Finding

STREAM = "findings"


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def make_emitter(sensor):
    """Return emit(**fields) for one sensor. It validates, prints and publishes a finding."""
    def emit(**fields):
        try:
            finding = Finding(sensor=sensor, time=now_iso(), **fields)
        except ValidationError as err:            # fail safe: a bad finding is logged, not sent
            print(f"[{sensor}] finding rejected: {str(err)[:300]}", flush=True)
            return None
        print(f"  [{finding.severity.upper()}] {finding.title}\n"
              f"     evidence: {finding.evidence}", flush=True)
        try:
            publish(STREAM, finding.model_dump())
        except Exception as err:                  # Redis down: log it, keep running
            print(f"[{sensor}] publish failed: {str(err)[:200]}", flush=True)
            return None
        return finding
    return emit
