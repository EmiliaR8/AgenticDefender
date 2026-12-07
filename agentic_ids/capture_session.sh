#!/bin/bash
# capture_session.sh - capture one data-collection session at the CORE bridges.
#
# Run on the CORE VM while a benign agent (one Kali VM) and an attacker agent
# (another Kali VM) both act against the scenario web node at the same time.
# Produces one pcap per session that extract_features.py labels by source IP.
#
# Usage:
#   sudo ./capture_session.sh <session-id> <seconds> [bridge ...]
# Examples:
#   sudo ./capture_session.sh s1 900                 # auto: all b.* and p.* bridges
#   sudo ./capture_session.sh s1 900 b.7.1           # just one bridge
#
# Pick the duration long enough to hold several of the agents' actions
# (>= 15 min suggested). Start this BEFORE you start the two agents.
set -euo pipefail

SID="${1:?usage: capture_session.sh <session-id> <seconds> [bridge ...]}"
SECS="${2:?usage: capture_session.sh <session-id> <seconds> [bridge ...]}"
shift 2 || true

OUTDIR="${FLOW_COLLECT_DIR:-/var/lib/agentic-ids/captures}"
mkdir -p "$OUTDIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$OUTDIR/session_${SID}_${TS}.pcap"

# Bridges: explicit args, else every scenario bridge (switch LANs b.* and ptp p.*)
if [ "$#" -gt 0 ]; then
    BRIDGES=("$@")
else
    mapfile -t BRIDGES < <(ls /sys/class/net | grep -E '^[bp]\.[0-9]+\.[0-9a-f]+$')
fi
if [ "${#BRIDGES[@]}" -eq 0 ]; then
    echo "No scenario bridges found. Is a scenario running? (ip -br link | grep '^[bp]\\.')" >&2
    exit 1
fi

IFACE_ARGS=()
for b in "${BRIDGES[@]}"; do IFACE_ARGS+=(-i "$b"); done

echo "Session $SID: capturing ${#BRIDGES[@]} bridge(s) for ${SECS}s -> $OUT"
echo "  bridges: ${BRIDGES[*]}"
echo "  >>> start the benign and attacker agents now <<<"

# -s 128: headers only (no payload captured to disk). -a duration: stop after SECS.
sudo tshark "${IFACE_ARGS[@]}" -s 128 -w "$OUT" -a duration:"$SECS" -q

echo "Done. Wrote $OUT"
echo "Next (on a box with the python tools):"
echo "  python extract_features.py --pcap $OUT --session $SID \\"
echo "      --attacker-ip <KALI_ATTACKER_IP> --benign-ip <KALI_BENIGN_IP> \\"
echo "      --window 60 --append --out feats.csv"
