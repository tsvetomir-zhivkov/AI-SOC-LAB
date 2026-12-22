from eve_reader import IFACE_NAME, is_spoofed
from untrusted import clean


def clip(value, limit=200):
    """Untrusted text, without control characters and at most `limit` characters."""
    return clean(value, limit)


def summarize(alerts, max_groups=20):
    groups = {}
    for a in alerts:
        alert = a.get("alert") if isinstance(a.get("alert"), dict) else {}
        spoofed = is_spoofed(a)
        # Faked and real traffic never share a group (spoofed is a code fact)
        key = (a.get("src_ip"), a.get("dest_ip"), alert.get("signature_id"), spoofed)
        g = groups.get(key)
        if g is None:
            g = {
                "src_ip": a.get("src_ip"),                      # Source IP
                "dest_ip": a.get("dest_ip"),                    # Destination IP
                "signature": clip(alert.get("signature")),      # Alert description
                "signature_id": alert.get("signature_id"),      # Alert ID
                "severity": alert.get("severity"),              # Severity
                "proto": a.get("proto"),                        # Used protocol
                "count": 0,                                     # How many times the alert has occurred
                "dest_ports": set(),                            # Set of attacked ports
                "distinct_dest_ports": 0,                       # How many ports were affected
                "first_seen": a.get("timestamp"),               # When is the alert first seen
                "last_seen": a.get("timestamp"),                # When is the alert last seen
                "in_iface": set(),                              # Router card(s) Suricata saw it on
                "spoofed": spoofed,                             # Inside source seen outside = faked
            }
            groups[key] = g
        g["count"] += 1
        if a.get("dest_port") is not None:
            g["dest_ports"].add(a["dest_port"])
        g["last_seen"] = a.get("timestamp")
        if isinstance(a.get("in_iface"), str) and IFACE_NAME.match(a["in_iface"]):
            g["in_iface"].add(a["in_iface"])

    # Sort alerts by severity and count
    result = sorted(groups.values(), key=lambda g: (
        g["severity"] if isinstance(g["severity"], int) else 9, -g["count"]))
    for g in result:
        ports = sorted(g["dest_ports"])
        g["distinct_dest_ports"] = len(ports)
        g["dest_ports"] = ports[:15]
        g["in_iface"] = sorted(g["in_iface"])
    return result[:max_groups]
