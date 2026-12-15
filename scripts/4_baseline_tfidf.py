"""
Step 4a: classical baseline (TF-IDF + logistic regression). Runs on any laptop, no GPU.

    python 4_baseline_tfidf.py --real real_messages.csv --synthetic synthetic_messages.csv

Same splits, seeds and metrics as 3_train_finetune.py, so the numbers go in the same table.
"""
import argparse
import json

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline, make_union

from common_metrics import breakdown, metrics


def model():
    feats = make_union(
        TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True),
        TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, sublinear_tf=True),
    )
    return make_pipeline(feats, LogisticRegression(max_iter=2000, class_weight="balanced"))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--real", required=True)
    p.add_argument("--synthetic", required=True)
    p.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    p.add_argument("--out", default="results_tfidf.json")
    a = p.parse_args()

    real = pd.read_csv(a.real).dropna(subset=["text", "label"])
    synth = pd.read_csv(a.synthetic).dropna(subset=["text", "label"])
    runs = []
    for seed in a.seeds:
        strat = real["label"].astype(str) + "_" + real["language"].astype(str)
        r_tr, r_te = train_test_split(real, test_size=0.3, random_state=seed, stratify=strat)
        s_tr, s_te = train_test_split(synth, test_size=0.3, random_state=seed, stratify=synth["label"])
        r_te, s_te = r_te.reset_index(drop=True), s_te.reset_index(drop=True)
        for setting, tr in [("trained_on_synthetic", s_tr), ("trained_on_real", r_tr)]:
            m = model().fit(tr["text"], tr["label"].astype(int))
            pr, ps = m.predict(r_te["text"]), m.predict(s_te["text"])
            run = {"seed": seed, "setting": setting,
                   "real_test": metrics(r_te["label"], pr),
                   "synthetic_test": metrics(s_te["label"], ps),
                   "real_by_language": breakdown(r_te, pr, "language"),
                   "real_by_scam_type": breakdown(r_te, pr, "scam_type")}
            run["gap_macro_f1"] = round(run["synthetic_test"]["macro_f1"] - run["real_test"]["macro_f1"], 4)
            runs.append(run)
            print(json.dumps({k: run[k] for k in ["seed", "setting", "real_test", "synthetic_test", "gap_macro_f1"]}))
    json.dump({"model": "tfidf_logreg", "runs": runs}, open(a.out, "w"), indent=2, ensure_ascii=False)
    print(f"Saved to {a.out}")


if __name__ == "__main__":
    main()
