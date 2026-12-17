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


class TriageResult(BaseModel):
    findings: list[Finding]