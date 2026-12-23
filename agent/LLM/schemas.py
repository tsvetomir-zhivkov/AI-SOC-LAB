"""Data formats shared by all agents (validated with Pydantic)."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from untrusted import clean, safe_ip

Severity = Literal["low", "medium", "high", "critical"]
AttackType = Literal["port_scan", "host_sweep", "brute_force", "web_attack", "recon",
                     "dns_abuse", "data_transfer", "malware", "benign", "unknown"]
SuggestedAction = Literal["ignore", "monitor", "block_source_ip", "ask_human"]
Source = Literal["suricata_alert", "suricata_http", "suricata_flow", "suricata_dns",
                 "ssh"]

class Finding(BaseModel):
    """ONE finding format for every sensor, the "findings" stream and the commander.

    The LLM fills only the first block (see ai_sensor.AI_FIELDS); the sensor's code sets
    the second block afterwards with model_copy(update=...), always overwriting.
    Text is cleaned (control characters removed) but NEVER cut: a title or evidence over
    max_length rejects the finding (ai_sensor then asks the AI once to shorten it). The AI is
    told a smaller limit (80 / 250) than the real one (150 / 500). An invalid IP rejects it too.
    """
    model_config = ConfigDict(extra="forbid")

    # filled by the AI
    title: str = Field(max_length=150, description="at most 80 characters")
    attack_type: AttackType
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    src_ip: str | None = None
    dst_ip: str | None = None
    evidence: str = Field(max_length=500,
                          description="one short sentence with the key numbers, at most 250 characters")
    suggested_action: SuggestedAction
    # filled by the sensor's code, never by the AI
    source: Source | None = None
    sensor: str | None = Field(default=None, max_length=40)
    time: str | None = Field(default=None, max_length=40)
    count: int | None = Field(default=None, ge=0)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    host: str | None = Field(default=None, pattern=r"^[a-z0-9-]{1,32}$")     # ssh: client1/client2
    first_seen: str | None = Field(default=None, max_length=43)
    last_seen: str | None = Field(default=None, max_length=43)
    in_iface: str | None = Field(default=None, pattern=r"^[a-z0-9.,-]{1,40}$")  # router card(s) Suricata saw it on
    spoofed: bool | None = None            # an inside source address seen on the outside card = faked
    currently_blocked: bool | None = None  # the source is in the router's block list right now
    failed_logins: int | None = Field(default=None, ge=0)                     # ssh: failed logins
    made_without_ai: bool | None = None    # True = written by simple code rules (LLM limit or error)

    @field_validator("title", mode="before")
    @classmethod
    def _clip_title(cls, v):
        return clean(v, len(str(v)))         # never cuts: max_length=150 rejects a longer text

    @field_validator("evidence", mode="before")
    @classmethod
    def _clip_evidence(cls, v):
        return clean(v, len(str(v)))         # never cuts: max_length=500 rejects a longer text

    @field_validator("first_seen", "last_seen", mode="before")
    @classmethod
    def _clip_time(cls, v):
        return None if v is None else clean(v, 40)

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def _valid_ip(cls, v):
        if v is None:
            return None
        ip = safe_ip(v)
        if ip is None:
            raise ValueError("not a valid IP address")
        return ip


class FindingList(BaseModel):
    """The AI's whole answer for one batch."""
    findings: list[Finding]


def _hide_min_max(schema):
    """Claude is told the real range (the executor's) in the description, not ge/le."""
    schema.pop("minimum", None)
    schema.pop("maximum", None)


class Decision(BaseModel):
    """The commander's answer. Text is cleaned like a Finding's; target_ip must be a real IP.
    The executor validates decisions loaded from the database with this model again."""
    incident: str = Field(max_length=200, description="at most 120 characters")
    risk: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    reasoning: str = Field(max_length=1500, description="2-3 short sentences")
    action: Literal["none", "monitor", "block_ip", "block_port", "isolate_host", "quarantine_network"]
    target_ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)   # only for block_port
    duration_minutes: int = Field(default=60, ge=0, le=1440, json_schema_extra=_hide_min_max,
                                  description="how long a block lasts: 5 to 240 minutes")
    needs_human: bool

    @field_validator("incident", mode="before")
    @classmethod
    def _clean_incident(cls, v):
        # removes terminal escape characters; never cuts: max_length=200 rejects a longer text
        return clean(v, len(str(v)))

    @field_validator("reasoning", mode="before")
    @classmethod
    def _clean_reasoning(cls, v):
        return clean(v, len(str(v)))         # never cuts: max_length=1500 rejects a longer text

    @field_validator("target_ip", mode="before")
    @classmethod
    def _valid_target(cls, v):
        if v is None or v == "":
            return None
        ip = safe_ip(v)
        if ip is None:
            raise ValueError("target_ip is not a valid IP address")
        return ip

    @model_validator(mode="after")
    def _block_port_needs_ip_and_port(self):
        if self.action == "block_port" and (self.target_ip is None or self.port is None):
            raise ValueError("block_port needs target_ip and port")
        return self
