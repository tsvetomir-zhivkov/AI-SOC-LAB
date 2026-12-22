#!/bin/bash
# Exports the router's nft state as JSON every few seconds, for the agents to READ.
# Each file is written to a temp file first and then renamed, so a reader never
# sees a half-written file (rename is atomic on the same filesystem).
#
# Usage: export_state.sh [output_dir] [interval_seconds]

OUT_DIR="${1:-/var/lib/router-state}"
INTERVAL="${2:-10}"
mkdir -p "$OUT_DIR"

# write_json NAME COMMAND...: run COMMAND, keep its output only if it is valid JSON
write_json() {
    local name="$1"; shift
    local tmp="$OUT_DIR/.$name.tmp"
    if "$@" > "$tmp" 2>/dev/null && jq -e . "$tmp" > /dev/null 2>&1; then
        mv -f "$tmp" "$OUT_DIR/$name"
    else
        # Fail safe: keep the last good file, just log the problem
        rm -f "$tmp"
        echo "export_state: could not export $name" >&2
    fi
}

while true; do
    write_json blocked.json  nft -j list set inet lab blocked
    write_json blocked_ports.json nft -j list set inet lab blocked_ports
    write_json counters.json nft -j list counters table inet lab
    sleep "$INTERVAL"
done
