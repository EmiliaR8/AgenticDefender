# Data collection protocol (agentic IDS)

A living document — we update it as we run sessions. Goal: generate **honest**
training data on ScenarioForge that the per-flow NetML baseline could not,
captured at the CORE bridges exactly how the live IDS will see traffic.

## Why (what the baseline got wrong)
The baseline scored ~1.0 but that was **leakage**: one session per class, so the
model recognised *which capture file* a flow came from (capture-day/timing,
TLS/OS fingerprint via early packet sizes, duplicate flows, per-class ports),
not attack behaviour. See `baseline_handoff` summary. We fix that here.

## Design decisions (settled)
1. **Vantage:** capture at the CORE bridges (`b.*` switch LANs, `p.*` router
   links), not at a node. Matches where the live IDS runs.
2. **Unit:** per **(source host, time window)**, not per flow. Behavioural
   features only; IP / port identity / absolute time / early-packet sizes are
   excluded from the model (`agentic_ids/extract_features.py`).
3. **Target:** the existing honey-site node (static HTML + scripts) on the VM.
   Both agents hit the **same** service, so "benign browsing vs. web attack"
   is tested honestly.
4. **Two agents, two Kali VMs, two source IPs**, run **at the same time**:
   - benign agent on Kali-A  → `BENIGN_IP`
   - attacker agent (Excalibur / PenTestSwarm) on Kali-B → `ATTACKER_IP`
   One instance of each (the attacker runs on a Docker node and can't be
   doubled). Labels come from the **source IP**, so overlapping in time is fine
   and removes the time-tell.
5. **Sessions:** run the benign+attacker pair **>= 2 times** = sessions
   `s1, s2, ...`. Each run is one pcap holding both classes. Multiple sessions
   let us hold a whole session out (`train.py --split group`) — the only honest
   split. Vary something each session (benign task set, attacker tool order,
   start offset) so sessions aren't identical copies.
6. **Capture tool:** `tshark` to one pcap per session for now
   (`capture_session.sh`); move to flowmon/nfdump later.
7. **Labelling:** by source IP at feature-extraction time
   (`--attacker-ip` / `--benign-ip`); other hosts (server replies, routing)
   are dropped as background.

## Run book
On the **CORE VM** (scenario running, flowmon not required):
```bash
# 1. start capture (pick a bridge, or omit for all scenario bridges)
sudo agentic_ids/capture_session.sh s1 900           # 15 min, all bridges
#    -> /var/lib/agentic-ids/captures/session_s1_<ts>.pcap
```
Immediately after it prints "start the agents now":
```bash
# 2. on Kali-A: start the benign agent against the honey site
# 3. on Kali-B: start the attacker agent against the same node/subnet
```
Let both run for the capture window. Repeat for `s2`, `s3`, varying the mix.

Then, on any box with the python tools (this repo):
```bash
# one call per session pcap, appending to a single feature table
python agentic_ids/extract_features.py --pcap session_s1_*.pcap --session s1 \
    --attacker-ip <ATTACKER_IP> --benign-ip <BENIGN_IP> --window 60 --out feats.csv
python agentic_ids/extract_features.py --pcap session_s2_*.pcap --session s2 \
    --attacker-ip <ATTACKER_IP> --benign-ip <BENIGN_IP> --window 60 --append --out feats.csv

# honest split: hold out a whole session per class
python agentic_ids/train.py --feats feats.csv --split group
```
A healthy result: metrics **below** 1.0, and the single-feature-AUC audit shows
no one feature at AUC 1.0. That means the model learned behaviour, not artefacts.

## Parameters to fill in
- `ATTACKER_IP` = (Kali-B / attacker agent) — TBD
- `BENIGN_IP`   = (Kali-A / benign agent)   — TBD
- honey-site node IP / which bridge it sits on — TBD (auto-capture uses all)
- window size: start 60 s; revisit after first run
- session length: >= 15 min; number of sessions: start with 3 per class

## Status / log
- _TBD_: first collection run.
