from typing import Literal
from pydantic import BaseModel, Field

class Finding(BaseModel):
    title: str = Field(max_length=150)
    attack_type: Literal["port_scan", "brute_force","web_attack","recon","malware","benign","unknown"]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    source_ips: list[str]
    target_ips: list[str]
    evidence: str = Field(max_length=600)
    suggested_action: Literal["ignore", "monitor", "block_source_ip", "ask_human"]

# Sorted findings
class TriageResult(BaseModel):
    findings: list[Finding]

class Decision(BaseModel):
    incident: str = Field(max_length=200)
    risk: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    reasoning: str = Field(max_length=1500)
    action: Literal["none", "monitor", "block_ip", "isolate_host"]
    target_ip: str | None = None
    duration_minutes: int = Field(default=60, ge=0, le=1440)
    needs_human: bool