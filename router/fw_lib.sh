#!/bin/bash
# Shared by fw_action (the executor's forced SSH command) and start.sh:
#   - strict checks for every value (IPs, ports, minutes, networks)
#   - save_state / restore_state: the current blocks in a separate JSON file (never firewall.nft)
#
# The networks come from the router's own interfaces (pinned in docker-compose.yml):
#   eth2 = outside (attacker-net), eth0 = inside (lab-net)

STATE_FILE="${FW_STATE_FILE:-/var/lib/router-blocks/blocks.json}"
FW_IN_IF="eth0"
FW_OUT_IF="eth2"
MIN_MINUTES=5
MAX_MINUTES=240

# An IPv4 address, four numbers 0-255, no leading zeros
IP_RE='^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$'

ip2int() {
    [[ "$1" =~ $IP_RE ]] || return 1
    local IFS=.
    # shellcheck disable=SC2086
    set -- $1
    echo $(( ($1 << 24) | ($2 << 16) | ($3 << 8) | $4 ))
}

int2ip() {
    echo "$(( ($1 >> 24) & 255 )).$(( ($1 >> 16) & 255 )).$(( ($1 >> 8) & 255 )).$(( $1 & 255 ))"
}

# load_net PREFIX IFACE: sets <PREFIX>_ADDR, _NET, _MASK, _BCAST, _CIDR from the interface's address
load_net() {
    local prefix="$1" iface="$2" cidr addr len n mask
    cidr=$(ip -4 -o addr show dev "$iface" 2>/dev/null | awk '{print $4; exit}')
    [[ "$cidr" =~ ^([0-9.]+)/([0-9]{1,2})$ ]] || return 1
    addr="${BASH_REMATCH[1]}"; len="${BASH_REMATCH[2]}"
    (( len >= 8 && len <= 30 )) || return 1
    n=$(ip2int "$addr") || return 1
    mask=$(( (0xFFFFFFFF << (32 - len)) & 0xFFFFFFFF ))
    printf -v "${prefix}_ADDR" '%s' "$n"
    printf -v "${prefix}_NET" '%s' "$(( n & mask ))"
    printf -v "${prefix}_MASK" '%s' "$mask"
    printf -v "${prefix}_BCAST" '%s' "$(( (n & mask) | (~mask & 0xFFFFFFFF) ))"
    printf -v "${prefix}_CIDR" '%s' "$(int2ip $(( n & mask )))/$len"
}

load_nets() {
    load_net IN "$FW_IN_IF" && load_net OUT "$FW_OUT_IF"
}

# host_in PREFIX IP: a host address of that network, not the network/broadcast address,
# not Docker's gateway (.1) and not the router's own address
host_in() {
    local prefix="$1" n net mask bcast addr
    n=$(ip2int "$2") || return 1
    net="${prefix}_NET"; mask="${prefix}_MASK"; bcast="${prefix}_BCAST"; addr="${prefix}_ADDR"
    (( (n & ${!mask}) == ${!net} )) || return 1
    (( n != ${!net} && n != ${!bcast} && n != ${!net} + 1 && n != ${!addr} ))
}

outside_ip() { host_in OUT "$1"; }       # block_ip, block_port: only the attacker network
inside_host() { host_in IN "$1"; }       # isolate_host: a host of the private network
inside_net() { [[ "$1" == "$IN_CIDR" ]]; }   # quarantine: exactly the private network

valid_minutes() {
    [[ "$1" =~ ^[1-9][0-9]{0,2}$ ]] && (( $1 >= MIN_MINUTES && $1 <= MAX_MINUTES ))
}

valid_port() {
    [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 ))
}

# save_state: blocked IPs, blocked ports and the quarantine, with the remaining seconds.
# Written to a temp file and renamed, so a reader never sees half a file.
save_state() {
    local tmp="$STATE_FILE.tmp"
    mkdir -p "$(dirname "$STATE_FILE")" || return 1
    if { nft -j list set inet lab blocked && nft -j list set inet lab blocked_ports \
            && nft -j list set inet lab quarantine; } 2>/dev/null \
        | jq -s --argjson now "$(date +%s)" '
            def elems(name): [.[] | .nftables[]? | .set? // empty | select(.name == name)
                              | (.elem // [])[] | if type == "object" and has("elem") then .elem else {val: .} end];
            {version: 1, saved_at: $now,
             blocked: [elems("blocked")[] | {ip: .val, remaining: (.expires // null)}],
             ports: [elems("blocked_ports")[] | {ip: .val.concat[0], port: .val.concat[1],
                                                 remaining: (.expires // null)}],
             quarantine: [elems("quarantine")[] | .val
                          | if type == "object" then "\(.prefix.addr)/\(.prefix.len)" else "\(.)/32" end]}' \
            > "$tmp"; then
        mv -f "$tmp" "$STATE_FILE"
    else
        rm -f "$tmp"
        return 1
    fi
}

# restore_state: put the saved blocks back (after firewall.nft is loaded).
# The whole file is checked first and loaded as ONE nft batch: all or nothing.
restore_state() {
    local warn="WARNING: saved blocks NOT restored, starting with firewall.nft only"
    if [[ ! -f "$STATE_FILE" ]]; then
        echo "No saved blocks ($STATE_FILE): starting with firewall.nft only."
        return 0
    fi
    load_nets || { echo "$warn (cannot read the interface networks)" >&2; return 0; }
    local lines
    if ! lines=$(jq -r --argjson now "$(date +%s)" '
            if (.version == 1 and (.saved_at | type) == "number" and (.blocked | type) == "array"
                and (.ports | type) == "array" and (.quarantine | type) == "array")
            then . else error("unknown format") end
            | .saved_at as $t
            | def left: if .remaining == null then "permanent"
                        elif (.remaining | type) == "number" then (.remaining - ($now - $t) | floor | tostring)
                        else error("bad remaining time") end;
              (.blocked[] | ["ip", (.ip | tostring), "-", left]),
              (.ports[] | ["port", (.ip | tostring), (.port | tostring), left]),
              (.quarantine[] | ["quarantine", tostring, "-", "permanent"])
            | @tsv' "$STATE_FILE" 2>&1); then
        echo "$warn (the file is broken: ${lines:0:200})" >&2
        return 0
    fi
    local batch="" kind ip port left time n=0
    while IFS=$'\t' read -r kind ip port left; do
        [[ -n "$kind" ]] || continue
        if [[ "$left" == "permanent" ]]; then
            time=""
        elif [[ "$left" =~ ^-?[0-9]+$ ]]; then
            (( left > 0 )) || continue                     # expired while the router was down
            time=" timeout ${left}s"
        else
            echo "$warn (bad time '$left')" >&2; return 0
        fi
        case "$kind" in
            ip)
                outside_ip "$ip" || inside_host "$ip" || { echo "$warn (bad blocked IP '$ip')" >&2; return 0; }
                batch+="add element inet lab blocked { $ip$time }"$'\n' ;;
            port)
                outside_ip "$ip" && valid_port "$port" || { echo "$warn (bad port block '$ip' '$port')" >&2; return 0; }
                batch+="add element inet lab blocked_ports { $ip . $port$time }"$'\n' ;;
            quarantine)
                inside_net "$ip" || { echo "$warn (bad quarantine network '$ip')" >&2; return 0; }
                batch+="add element inet lab quarantine { $ip }"$'\n' ;;
        esac
        n=$((n + 1))
    done <<< "$lines"
    if [[ -z "$batch" ]]; then
        echo "Saved blocks: none active."
        return 0
    fi
    local out
    if out=$(nft -f - <<< "$batch" 2>&1); then
        echo "Saved blocks restored: $n."
    else
        echo "$warn (nft refused them: ${out:0:200})" >&2
    fi
    return 0
}
