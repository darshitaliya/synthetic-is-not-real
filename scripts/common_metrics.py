"""Shared metrics so every script reports numbers the same way."""
import numpy as np
from sklearn.metrics import f1_score, recall_score


def metrics(y_true, y_pred):
    y_true, y_pred = np.asarray(y_true).astype(int), np.asarray(y_pred).astype(int)
    genuine = y_true == 0
    false_alarm = float((y_pred[genuine] == 1).mean()) if genuine.any() else float("nan")
    return {
        "macro_f1": round(f1_score(y_true, y_pred, average="macro"), 4),
        "scam_recall": round(recall_score(y_true, y_pred, pos_label=1, zero_division=0), 4),
        "false_alarm_rate": round(false_alarm, 4),
        "n": int(len(y_true)),
    }


def breakdown(df, preds, column):
    preds = np.asarray(preds)
    out = {}
    for value, idx in df.groupby(column).groups.items():
        pos = df.index.get_indexer(idx)
        out[str(value)] = metrics(df.loc[idx, "label"], preds[pos])
    return out
