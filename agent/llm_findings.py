"""Turn an LLM triage answer into common-format findings (no LLM calls here).

The LLM's IPs are UNTRUSTED: we keep only IPs that really appear in the input groups,
and take counts and times from the groups, never from the model.
"""
from untrusted import safe_ip


def from_triage(tf, groups):
    """Fields for emit() from one TriageFinding and the groups the LLM saw.

    Each group has: src_ip, dest_ip, count, dest_ports, first_seen, last_seen.
    """
    known_src = [g["src_ip"] for g in groups if g.get("src_ip")]
    known_dst = [g["dest_ip"] for g in groups if g.get("dest_ip")]
    src = next((ip for ip in map(safe_ip, tf.source_ips) if ip in known_src), None)
    dst = next((ip for ip in map(safe_ip, tf.target_ips) if ip in known_dst), None)
    if src is None and len(set(known_src)) == 1:
        src = known_src[0]                    # only one source in the data: it's that one

    matched = [g for g in groups
               if (src is None or g.get("src_ip") == src) and (dst is None or g.get("dest_ip") == dst)]
    matched = matched or groups
    ports = {p for g in matched for p in g.get("dest_ports", [])}
    firsts = [g["first_seen"] for g in matched if g.get("first_seen")]
    lasts = [g["last_seen"] for g in matched if g.get("last_seen")]
    return dict(
        severity=tf.severity, title=tf.title, src_ip=src, dst_ip=dst,
        dst_port=next(iter(ports)) if len(ports) == 1 else None,
        count=sum(int(g.get("count", 0)) for g in matched),
        first_seen=min(firsts) if firsts else None, last_seen=max(lasts) if lasts else None,
        evidence=tf.evidence, attack_type=tf.attack_type, confidence=tf.confidence,
        suggested_action=tf.suggested_action,
    )
