"""Data formats shared by all agents (validated with Pydantic)."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from untrusted import clean, safe_ip

Severity = Literal["low", "medium", "high", "critical"]
AttackType = Literal["port_scan", "host_sweep", "brute_force", "web_attack", "recon",
                     "dns_abuse", "data_transfer", "block_failure", "malware", "benign", "unknown"]
SuggestedAction = Literal["ignore", "monitor", "block_source_ip", "ask_human"]
Source = Literal["suricata_alert", "suricata_http", "suricata_flow", "suricata_dns",
                 "ssh", "firewall"]


class TriageFinding(BaseModel):
    """What an LLM sensor returns for one activity (this was the old Finding model)."""
    title: str = Field(max_length=150)
    attack_type: AttackType
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    source_ips: list[str]
    target_ips: list[str]
    evidence: str = Field(max_length=600)
    suggested_action: SuggestedAction


class TriageResult(BaseModel):
    """The LLM's answer: a few findings for one batch."""
    findings: list[TriageFinding]


class Finding(BaseModel):
    """The common format every sensor publishes to the "findings" Redis stream.

    Text fields are cleaned and clipped instead of rejected: a long attacker-made URL
    should still produce a finding, just a shortened one.
    """
    model_config = ConfigDict(extra="forbid")

    source: Source
    sensor: str = Field(max_length=40)                 # which program sent it
    time: str = Field(max_length=40)                   # when the finding was made
    severity: Severity
    title: str = Field(max_length=153)
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    count: int = Field(default=1, ge=0)
    first_seen: str | None = Field(default=None, max_length=43)
    last_seen: str | None = Field(default=None, max_length=43)
    evidence: str = Field(max_length=503)              # 500 + "..."
    host: str | None = Field(default=None, pattern=r"^[a-z0-9-]{1,32}$")   # ssh: client1/client2
    attack_type: AttackType = "unknown"
    confidence: float = Field(default=0.8, ge=0, le=1)
    suggested_action: SuggestedAction = "monitor"

    @field_validator("title", mode="before")
    @classmethod
    def _clip_title(cls, v):
        return clean(v, 150)

    @field_validator("evidence", mode="before")
    @classmethod
    def _clip_evidence(cls, v):
        return clean(v, 500)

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


class Decision(BaseModel):
    incident: str = Field(max_length=200)
    risk: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    reasoning: str = Field(max_length=1500)
    action: Literal["none", "monitor", "block_ip", "isolate_host"]
    target_ip: str | None = None
    duration_minutes: int = Field(default=60, ge=0, le=1440)
    needs_human: bool
