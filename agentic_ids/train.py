#!/usr/bin/env python3
"""
train.py - train a window-level benign/attacker classifier on the features from
extract_features.py, and report HONEST metrics with leakage checks.

IMPORTANT on splits:
  * --split group  : hold out whole sessions (needs >=2 sessions per class).
                     This is the only honest split; use it once we have the
                     multi-session collection.
  * --split time   : the latest windows of each class become validation. With
                     only ONE session per class this is just a later slice of
                     the same capture and is OPTIMISTIC - it does NOT measure
                     generalisation. train.py says so loudly when that is the case.

Actor labelling:
  --actor-ip X  keeps only rows whose src_ip == X and labels them by capture
  class. Use it so the server/router/multicast rows inside an attacker capture
  are not mislabelled as attacker. Pass it once per actor if several.
"""
from __future__ import annotations

import argparse
import sys

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix,
                             precision_recall_fscore_support, roc_auc_score)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from extract_features import FEATURE_COLS

try:
    from xgboost import XGBClassifier
    HAVE_XGB = True
except Exception:
    HAVE_XGB = False


def metrics(y, pred, prob):
    p, r, f1, _ = precision_recall_fscore_support(y, pred, average="binary", pos_label=1, zero_division=0)
    auc = roc_auc_score(y, prob) if len(np.unique(y)) == 2 else float("nan")
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return dict(acc=accuracy_score(y, pred), precision=p, recall=r, f1=f1, auc=auc,
                tn=tn, fp=fp, fn=fn, tp=tp)


def show(name, m):
    print(f"  {name:<10} acc={m['acc']:.4f} precision={m['precision']:.4f} "
          f"recall={m['recall']:.4f} F1={m['f1']:.4f} AUC={m['auc']:.4f}  "
          f"[TN={m['tn']} FP={m['fp']} FN={m['fn']} TP={m['tp']}]")


def make_split(df, mode, test_size, seed):
    split = np.array(["train"] * len(df), dtype=object)
    for lab in (0, 1):
        idx = np.where(df["label"].values == lab)[0]
        if len(idx) < 2:
            continue
        n_val = max(1, int(round(len(idx) * test_size)))
        if mode == "group":
            # held-out = the newest whole session(s) of this class
            sess_order = (df.iloc[idx].groupby("session")["win_start"].min()
                          .sort_values().index.tolist())
            if len(sess_order) < 2:
                raise SystemExit(
                    f"ERROR: --split group needs >=2 sessions for class {lab}, found {len(sess_order)}. "
                    "Use --split time for a (optimistic) smoke test, or collect another session.")
            hold = sess_order[-1]
            split[idx[df.iloc[idx]["session"].values == hold]] = "val"
        elif mode == "time":
            order = idx[np.argsort(df["win_start"].values[idx])]
            split[order[-n_val:]] = "val"
        else:  # random
            rng = np.random.default_rng(seed)
            split[rng.choice(idx, size=n_val, replace=False)] = "val"
    return split


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feats", required=True)
    ap.add_argument("--actor-ip", action="append", default=[],
                    help="keep only these src_ips as labelled actors (repeatable)")
    ap.add_argument("--split", choices=["group", "time", "random"], default="time")
    ap.add_argument("--test-size", type=float, default=0.3)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    df = pd.read_csv(args.feats, dtype={"src_ip": str})
    if args.actor_ip:
        before = len(df)
        df = df[df["src_ip"].isin(args.actor_ip)].reset_index(drop=True)
        print(f"Actor filter {args.actor_ip}: kept {len(df)}/{before} rows")

    print(f"Rows: {len(df)}  |  class balance: {df['class_name'].value_counts().to_dict()}")
    print(f"Sessions per class: "
          f"{ {c: sorted(g['session'].unique()) for c, g in df.groupby('class_name')} }")

    df["split"] = make_split(df, args.split, args.test_size, args.seed)
    tr, va = df["split"] == "train", df["split"] == "val"
    X_tr, y_tr = df.loc[tr, FEATURE_COLS].values, df.loc[tr, "label"].values
    X_va, y_va = df.loc[va, FEATURE_COLS].values, df.loc[va, "label"].values
    print(f"Split={args.split}  train={tr.sum()} (atk {int(y_tr.sum())}) "
          f"val={va.sum()} (atk {int(y_va.sum())})")

    # honesty warning
    one_session = any(df[df.label == l]["session"].nunique() < 2 for l in (0, 1))
    if args.split != "group" and one_session:
        print("\n  *** OPTIMISTIC: only one session per class. This split is a later slice of the\n"
              "      same capture and does NOT measure generalisation to a new session. ***\n")

    # models
    models = {"logreg": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, class_weight="balanced"))}
    if HAVE_XGB:
        npos, nneg = int(y_tr.sum()), int((y_tr == 0).sum())
        models["xgboost"] = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                                          subsample=0.8, colsample_bytree=0.8,
                                          scale_pos_weight=nneg / max(npos, 1),
                                          eval_metric="logloss", tree_method="hist",
                                          n_jobs=-1, random_state=args.seed)
    print("\nValidation metrics:")
    fitted = {}
    for name, mdl in models.items():
        mdl.fit(X_tr, y_tr)
        fitted[name] = mdl
        if va.sum():
            prob = mdl.predict_proba(X_va)[:, 1]
            show(name, metrics(y_va, (prob >= 0.5).astype(int), prob))

    # leakage-style check: can a SINGLE feature separate the classes?
    if va.sum() and len(np.unique(y_va)) == 2:
        print("\nSingle-feature AUC on validation (>=0.99 means that one feature alone separates):")
        aucs = []
        for c in FEATURE_COLS:
            v = df.loc[va, c].values
            if np.ptp(v) == 0:
                continue
            a = roc_auc_score(y_va, v); a = max(a, 1 - a)
            aucs.append((c, a))
        for c, a in sorted(aucs, key=lambda x: -x[1])[:8]:
            print(f"  {c:<20} AUC={a:.3f}")

    if HAVE_XGB and "xgboost" in fitted:
        imp = sorted(zip(FEATURE_COLS, fitted["xgboost"].feature_importances_), key=lambda x: -x[1])
        print("\nTop XGBoost features (importance):")
        for c, w in imp[:8]:
            print(f"  {c:<20} {w:.3f}")


if __name__ == "__main__":
    main()
