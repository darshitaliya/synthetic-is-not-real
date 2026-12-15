"""
Step 2: check how well your two annotators agree, and build the final labelled file.

    python 2_label_agreement.py --a annotator_a.csv --b annotator_b.csv --out real_messages.csv

Both files need: id, text, label (1 scam / 0 genuine), scam_type, language.
Prints Cohen's kappa for label and scam_type (report these in Section 3).
Rows where the two disagree go to disagreements.csv for a third person to decide;
put their decision in a column `final_label` (and `final_scam_type`) and run again
with --resolved disagreements.csv.
"""
import argparse

import pandas as pd
from sklearn.metrics import cohen_kappa_score


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--a", required=True)
    p.add_argument("--b", required=True)
    p.add_argument("--resolved", default=None)
    p.add_argument("--out", default="real_messages.csv")
    x = p.parse_args()

    a = pd.read_csv(x.a).set_index("id")
    b = pd.read_csv(x.b).set_index("id")
    common = a.index.intersection(b.index)
    a, b = a.loc[common], b.loc[common]

    print(f"Messages labelled by both: {len(common)}")
    print(f"Cohen's kappa (scam vs genuine): {cohen_kappa_score(a['label'], b['label']):.3f}")
    print(f"Cohen's kappa (scam type):       {cohen_kappa_score(a['scam_type'].astype(str), b['scam_type'].astype(str)):.3f}")

    disagree = (a["label"] != b["label"]) | (a["scam_type"].astype(str) != b["scam_type"].astype(str))
    final = a.copy()

    if x.resolved:
        r = pd.read_csv(x.resolved).set_index("id")
        final.loc[r.index, "label"] = r["final_label"]
        if "final_scam_type" in r:
            final.loc[r.index, "scam_type"] = r["final_scam_type"]
        disagree.loc[r.index] = False

    if disagree.any():
        out = a.loc[disagree, ["text", "language"]].copy()
        out["label_a"], out["label_b"] = a.loc[disagree, "label"], b.loc[disagree, "label"]
        out["type_a"], out["type_b"] = a.loc[disagree, "scam_type"], b.loc[disagree, "scam_type"]
        out["final_label"], out["final_scam_type"] = "", ""
        out.to_csv("disagreements.csv")
        print(f"{int(disagree.sum())} disagreements saved to disagreements.csv for a third annotator.")
        print("Final file NOT written yet: resolve them and rerun with --resolved disagreements.csv")
        return

    final = final.reset_index()[["id", "text", "label", "scam_type", "language"]]
    final["label"] = final["label"].astype(int)
    final.to_csv(x.out, index=False)
    print(f"Final labelled data -> {x.out}")
    print("\nCounts for the Section 3 statistics table:")
    print(pd.crosstab(final["language"], final["label"].map({1: "scam", 0: "genuine"}), margins=True))


if __name__ == "__main__":
    main()
