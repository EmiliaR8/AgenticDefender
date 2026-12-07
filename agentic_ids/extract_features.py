#!/usr/bin/env python3
"""
extract_features.py - bridge-vantage packet capture -> per-host, per-window
behavioural feature table for the agentic IDS.

Design choices (see agentic_ids/README.md and the baseline handoff):
  * Unit of classification is (source host, time window), NOT a single flow.
    A scan or a beacon is a host-over-time phenomenon; aggregating this way
    gives the agent temporal context and dodges the per-flow leakage
    (duplicate-flow memorisation, TLS/OS fingerprint via early packet sizes)
    that made the per-flow NetML baseline score a misleading 1.0.
  * Features are behavioural counts an attacker cannot drop without giving up
    the attack (fan-out of ports/hosts, RST ratio, connection rate, ...).
    We deliberately do NOT use IP identity, port identity, absolute capture
    time, or early-packet byte sizes as model inputs - those were the leaks.
  * It reads packet HEADERS only (via tshark fields). No payload is parsed,
    which also means it works on the TLS/HTTPS traffic in these captures.

Offline it reads a pcap with tshark. Live on the CORE VM the same feature
rows can be produced from a bridge capture (tshark -i b.<id>.<sess>) or from
Zeek conn.log; keep the feature definitions identical in both paths.

Usage:
    python extract_features.py --pcap c1.pcap --label benign  --session s1 --out feats.csv
    python extract_features.py --pcap atk1.pcap --label attacker --session s1 --append --out feats.csv

Label is per capture here (one agent per capture). For a mixed capture, pass
--attacker-ips and the label is assigned per source host instead.
"""
from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

# tshark fields we pull, in order. Headers only - no payload.
TSHARK_FIELDS = [
    "frame.time_epoch",
    "ip.src", "ip.dst",
    "ip.proto",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset", "tcp.flags.fin",
    "frame.len",
]

# Columns that are metadata / labels, never model inputs.
META_COLS = ["src_ip", "window", "win_start", "label", "class_name", "session", "pcap"]


def run_tshark(pcap: str, cache_dir: Path) -> pd.DataFrame:
    """pcap -> per-packet DataFrame, cached as csv.gz next to the pcap."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache = cache_dir / (Path(pcap).stem + ".packets.csv.gz")
    if cache.exists():
        return pd.read_csv(cache, dtype=str, keep_default_na=False)
    raw = cache_dir / (Path(pcap).stem + ".packets.tsv")
    # occurrence=f -> exactly one value per field (some fields repeat per packet);
    # tab separator avoids clashing with any field value.
    cmd = ["tshark", "-r", pcap, "-T", "fields", "-E", "separator=/t",
           "-E", "occurrence=f", "-Y", "ip"]
    for f in TSHARK_FIELDS:
        cmd += ["-e", f]
    print(f"  tshark reading {Path(pcap).name} ...", file=sys.stderr)
    with open(raw, "w") as fh:
        proc = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"tshark failed: {proc.stderr[:400]}")
    df = pd.read_csv(raw, sep="\t", names=TSHARK_FIELDS, dtype=str,
                     keep_default_na=False, engine="c")
    os.remove(raw)
    df.to_csv(cache, index=False)
    return df


def prepare(df: pd.DataFrame) -> pd.DataFrame:
    """Add typed columns to the raw string packet table (runs on fresh and cached)."""
    df = df.copy()
    df["t"] = pd.to_numeric(df["frame.time_epoch"], errors="coerce")
    df["proto"] = pd.to_numeric(df["ip.proto"], errors="coerce")
    df["len"] = pd.to_numeric(df["frame.len"], errors="coerce").fillna(0)
    # tshark prints booleans as True/False (older builds use 1/0); handle both.
    flagmap = {"True": 1, "1": 1, "False": 0, "0": 0, "": 0}
    for c in ["tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset", "tcp.flags.fin"]:
        df[c] = df[c].map(flagmap).fillna(0).astype(int)
    df["sport"] = pd.to_numeric(df["tcp.srcport"].where(df["tcp.srcport"] != "", df["udp.srcport"]), errors="coerce")
    df["dport"] = pd.to_numeric(df["tcp.dstport"].where(df["tcp.dstport"] != "", df["udp.dstport"]), errors="coerce")
    df = df[(df["ip.src"] != "") & (df["ip.dst"] != "")].dropna(subset=["t"]).reset_index(drop=True)
    return df


def window_features(df: pd.DataFrame, window: float) -> pd.DataFrame:
    """Aggregate packets into (host, window) behavioural rows, direction-aware.

    A host is scored as a potential CLIENT/actor. On the bridge we see both
    directions, so for each host H and window W we combine:
      * what H sent   (src == H): SYNs initiated, packets/bytes out, fan-out
      * what H got back (dst == H): SYN-ACKs, RSTs, packets/bytes in
    The scan signature "many attempts, few succeed, many refusals" needs both
    sides, because the RST on a refused connection has src = the server.
    """
    t0 = df["t"].min()
    df = df.copy()
    df["window"] = ((df["t"] - t0) // window).astype(int)
    df["is_syn"] = ((df["tcp.flags.syn"] == 1) & (df["tcp.flags.ack"] == 0)).astype(int)
    df["is_synack"] = ((df["tcp.flags.syn"] == 1) & (df["tcp.flags.ack"] == 1)).astype(int)
    df["is_rst"] = (df["tcp.flags.reset"] == 1).astype(int)
    df["is_fin"] = (df["tcp.flags.fin"] == 1).astype(int)

    # --- sent side: group by source host ---
    sent_rows = {}
    for (src, win), g in df.groupby(["ip.src", "window"]):
        syns = g[g["is_syn"] == 1]
        gaps = np.diff(np.sort(syns["t"].values)) if len(syns) >= 2 else np.array([])
        sent_rows[(src, int(win))] = {
            "pkts_out": len(g),
            "bytes_out": float(g["len"].sum()),
            "syns_sent": int(g["is_syn"].sum()),
            "fins_sent": int(g["is_fin"].sum()),
            "distinct_dst_hosts": int(syns["ip.dst"].nunique()),
            "distinct_dst_ports": int(syns["dport"].nunique()),
            "syn_gap_mean": float(gaps.mean()) if gaps.size else 0.0,
            "syn_gap_std": float(gaps.std()) if gaps.size else 0.0,
            "syn_gap_cv": float(gaps.std() / gaps.mean()) if gaps.size and gaps.mean() > 0 else 0.0,
        }
    # --- received side: group by destination host ---
    recv_rows = {}
    for (dst, win), g in df.groupby(["ip.dst", "window"]):
        recv_rows[(dst, int(win))] = {
            "pkts_in": len(g),
            "bytes_in": float(g["len"].sum()),
            "synack_recv": int(g["is_synack"].sum()),
            "rst_recv": int(g["is_rst"].sum()),
        }

    rows = []
    for key in set(sent_rows) | set(recv_rows):
        host, win = key
        s = sent_rows.get(key, {})
        r = recv_rows.get(key, {})
        syns = s.get("syns_sent", 0)
        synack = r.get("synack_recv", 0)
        rst_in = r.get("rst_recv", 0)
        dh = s.get("distinct_dst_hosts", 0)
        dp = s.get("distinct_dst_ports", 0)
        pkts_out, pkts_in = s.get("pkts_out", 0), r.get("pkts_in", 0)
        bytes_out, bytes_in = s.get("bytes_out", 0.0), r.get("bytes_in", 0.0)
        rows.append({
            "src_ip": host, "window": win, "win_start": float(t0 + win * window),
            # --- behavioural features (model inputs) ---
            "syns_sent": syns,
            "syn_rate": syns / window,
            "distinct_dst_hosts": dh,
            "distinct_dst_ports": dp,
            "ports_per_host": (dp / dh) if dh else 0.0,
            # connection outcomes (need both directions)
            "synack_recv": synack,
            "rst_recv": rst_in,
            "failed_ratio": max(0.0, (syns - synack)) / syns if syns else 0.0,
            "rst_per_syn": rst_in / syns if syns else 0.0,
            # volume / shape
            "pkts_out": pkts_out, "pkts_in": pkts_in,
            "bytes_out": bytes_out, "bytes_in": bytes_in,
            "byte_ratio_out": bytes_out / (bytes_out + bytes_in) if (bytes_out + bytes_in) else 0.0,
            "fins_sent": s.get("fins_sent", 0),
            # cadence / regularity (beaconing shows low cv)
            "syn_gap_mean": s.get("syn_gap_mean", 0.0),
            "syn_gap_std": s.get("syn_gap_std", 0.0),
            "syn_gap_cv": s.get("syn_gap_cv", 0.0),
        })
    out = pd.DataFrame(rows).sort_values(["src_ip", "window"]).reset_index(drop=True)
    return out


FEATURE_COLS = [
    "syns_sent", "syn_rate", "distinct_dst_hosts", "distinct_dst_ports", "ports_per_host",
    "synack_recv", "rst_recv", "failed_ratio", "rst_per_syn",
    "pkts_out", "pkts_in", "bytes_out", "bytes_in", "byte_ratio_out", "fins_sent",
    "syn_gap_mean", "syn_gap_std", "syn_gap_cv",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--label", choices=["benign", "attacker"],
                    help="class for the WHOLE capture (one agent per capture). "
                         "Use this OR --attacker-ip/--benign-ip, not both.")
    ap.add_argument("--attacker-ip", action="append", default=[],
                    help="source IP(s) of the attacker agent; rows from these are labelled attacker (repeatable)")
    ap.add_argument("--benign-ip", action="append", default=[],
                    help="source IP(s) of the benign agent; rows from these are labelled benign (repeatable)")
    ap.add_argument("--session", required=True, help="session id, e.g. s1 (for group-split)")
    ap.add_argument("--window", type=float, default=60.0, help="window seconds (default 60)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--append", action="store_true", help="append to an existing --out")
    ap.add_argument("--cache-dir", default=None)
    args = ap.parse_args()

    cache = Path(args.cache_dir) if args.cache_dir else Path(args.pcap).resolve().parent / "_pktcache"
    by_ip = bool(args.attacker_ip or args.benign_ip)
    if by_ip and args.label:
        raise SystemExit("Use --label OR --attacker-ip/--benign-ip, not both.")
    if not by_ip and not args.label:
        raise SystemExit("Give --label (whole capture) or --attacker-ip/--benign-ip (mixed capture).")

    pkts = prepare(run_tshark(args.pcap, cache))
    feats = window_features(pkts, args.window)

    if by_ip:
        att, ben = set(args.attacker_ip), set(args.benign_ip)
        lab = feats["src_ip"].map(lambda ip: 1 if ip in att else (0 if ip in ben else -1))
        n_drop = int((lab == -1).sum())
        feats = feats[lab != -1].copy()
        feats["label"] = lab[lab != -1].values
        feats["class_name"] = feats["label"].map({1: "attacker", 0: "benign"})
        print(f"  per-IP labelling: attacker={att} benign={ben}; "
              f"dropped {n_drop} background rows (other hosts)")
    else:
        feats["label"] = 1 if args.label == "attacker" else 0
        feats["class_name"] = args.label
    feats["session"] = args.session
    feats["pcap"] = Path(args.pcap).name

    cols = META_COLS + FEATURE_COLS
    feats = feats[cols]
    out = Path(args.out)
    if args.append and out.exists():
        feats.to_csv(out, mode="a", header=False, index=False)
    else:
        feats.to_csv(out, index=False)
    dist = feats["class_name"].value_counts().to_dict()
    print(f"{args.pcap}: {len(feats)} windows {dist}, window={args.window}s -> {out}")
    # quick glance
    with pd.option_context("display.width", 180, "display.max_columns", 30):
        print(feats[["syns_sent", "failed_ratio", "rst_per_syn", "distinct_dst_ports",
                     "distinct_dst_hosts", "syn_rate", "byte_ratio_out"]]
              .describe().loc[["mean", "max"]].round(3))


if __name__ == "__main__":
    main()
