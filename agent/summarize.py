
def clip(value, limit=120):
    text = str(value) if value is not None else ""
    return text if len(text) <= limit else text[:limit] + "..."


def summarize(alerts, max_groups=20):
    groups = {}
    for a in alerts:
        alert = a.get("alert", {})
        key = (a.get("src_ip"), a.get("dest_ip"),alert.get("signature_id"))
        g = groups.get(key)
        if g is None:
            g = {
                "src_ip": a.get("src_ip"),
                "dest_ip": a.get("dest_ip"),
                "signature": clip(alert.get("signature")),
                "signature_id": alert.get("signature_id"),
                "severity": alert.get("severity"),
                "proto": a.get("proto"),
                "count": 0,
                "dest_ports": set(),
                "fist_seen": a.get("timestamp"),
                "last_seen": a.get("timestamp"),
            }
            groups[key] = g
        g["count"] += 1
        if a.get("dest_port") is not None:
            g["dest_ports"].add(a["dest_port"])
        g["last_seen"] = a.get("timestamp")
    
    result = sorted(groups.values(), key=lambda g: (
        g["severity"] or 9, -g["count"]))
    for g in result:
        ports = sorted(g["dest_ports"])
        g["distinct_dest_ports"] = len(ports)
        g["dest_ports"] = ports[:15]
    return result[:max_groups]
