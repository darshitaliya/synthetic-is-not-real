"""
Train and evaluate an Indian scam-message detector for the paper
"Synthetic is not real: a real-world test set for Indian scam message detection".

Run on Google Colab (free GPU) or any machine with a GPU:
    pip install transformers datasets scikit-learn pandas torch
    python train_scam_detector.py --real real_messages.csv --synthetic synthetic_messages.csv

CSV columns expected (both files):
    text       - the anonymised message
    label      - 1 = scam, 0 = genuine
    language   - english / hindi / hinglish / other_codemixed
    scam_type  - kyc / refund / job / loan / parcel / digital_arrest / impersonation / lottery / other / none

What it does:
    1. Splits the REAL data 70/30, stratified by label and language.
    2. Fine-tunes a multilingual encoder on the real training split (and, for comparison,
       on the synthetic data only).
    3. Reports macro F1, scam recall and false-alarm rate on real test and synthetic test,
       plus a per-language and per-scam-type breakdown, over several seeds.
These numbers fill the tables in Section 5 of the paper.
"""
import argparse
import json

import numpy as np
import pandas as pd
import torch
from datasets import Dataset
from sklearn.metrics import f1_score, recall_score
from sklearn.model_selection import train_test_split
from transformers import (AutoModelForSequenceClassification, AutoTokenizer,
                          Trainer, TrainingArguments)


def metrics(y_true, y_pred):
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    genuine = y_true == 0
    false_alarm = float((y_pred[genuine] == 1).mean()) if genuine.any() else float("nan")
    return {
        "macro_f1": round(f1_score(y_true, y_pred, average="macro"), 4),
        "scam_recall": round(recall_score(y_true, y_pred, pos_label=1, zero_division=0), 4),
        "false_alarm_rate": round(false_alarm, 4),
        "n": int(len(y_true)),
    }


def breakdown(df, preds, column):
    out = {}
    for value, idx in df.groupby(column).groups.items():
        out[str(value)] = metrics(df.loc[idx, "label"], preds[df.index.get_indexer(idx)])
    return out


def train_and_predict(model_name, train_df, test_sets, seed, epochs, max_len):
    tok = AutoTokenizer.from_pretrained(model_name)
    model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=2)

    def encode(df):
        ds = Dataset.from_pandas(df[["text", "label"]].reset_index(drop=True))
        return ds.map(lambda b: tok(b["text"], truncation=True, max_length=max_len,
                                    padding="max_length"), batched=True)

    args = TrainingArguments(
        output_dir=f"runs/seed{seed}", num_train_epochs=epochs, learning_rate=2e-5,
        per_device_train_batch_size=16, per_device_eval_batch_size=64,
        weight_decay=0.01, seed=seed, save_strategy="no", logging_steps=50,
        report_to=[], fp16=torch.cuda.is_available(),
    )
    trainer = Trainer(model=model, args=args, train_dataset=encode(train_df))
    trainer.train()

    preds = {}
    for name, df in test_sets.items():
        logits = trainer.predict(encode(df)).predictions
        preds[name] = logits.argmax(-1)
    return preds


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--real", required=True)
    p.add_argument("--synthetic", required=True)
    p.add_argument("--model", default="google/muril-base-cased",
                   help="also try xlm-roberta-base or l3cube-pune/hing-bert")
    p.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--max_len", type=int, default=128)
    p.add_argument("--out", default="results.json")
    a = p.parse_args()

    real = pd.read_csv(a.real).dropna(subset=["text", "label"])
    synth = pd.read_csv(a.synthetic).dropna(subset=["text", "label"])
    real["label"] = real["label"].astype(int)
    synth["label"] = synth["label"].astype(int)

    results = {"model": a.model, "runs": []}
    for seed in a.seeds:
        strat = real["label"].astype(str) + "_" + real["language"].astype(str)
        real_train, real_test = train_test_split(real, test_size=0.3, random_state=seed,
                                                 stratify=strat)
        synth_train, synth_test = train_test_split(synth, test_size=0.3, random_state=seed,
                                                   stratify=synth["label"])
        real_test = real_test.reset_index(drop=True)
        synth_test = synth_test.reset_index(drop=True)
        tests = {"real_test": real_test, "synthetic_test": synth_test}

        for setting, train_df in [("trained_on_synthetic", synth_train),
                                  ("trained_on_real", real_train)]:
            preds = train_and_predict(a.model, train_df, tests, seed, a.epochs, a.max_len)
            run = {
                "seed": seed, "setting": setting,
                "real_test": metrics(real_test["label"], preds["real_test"]),
                "synthetic_test": metrics(synth_test["label"], preds["synthetic_test"]),
                "real_by_language": breakdown(real_test, preds["real_test"], "language"),
                "real_by_scam_type": breakdown(real_test, preds["real_test"], "scam_type"),
            }
            run["gap_macro_f1"] = round(run["synthetic_test"]["macro_f1"]
                                        - run["real_test"]["macro_f1"], 4)
            results["runs"].append(run)
            print(json.dumps({k: run[k] for k in
                              ["seed", "setting", "real_test", "synthetic_test", "gap_macro_f1"]}))

    with open(a.out, "w") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"Saved all results to {a.out}")


if __name__ == "__main__":
    main()
