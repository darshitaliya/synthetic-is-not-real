"""
Step 5: turn all results_*.json files into the tables for Section 5 of the paper.

    python 6_summarise_results.py

Prints mean ± standard deviation over seeds, and writes paper_tables.md.
Send paper_tables.md back to Claude to fill into the paper.
"""
import glob
import json
from collections import defaultdict

import numpy as np


def fmt(vals):
    vals = [v for v in vals if v == v]  # drop NaN
    if not vals:
        return "-"
    return f"{100*np.mean(vals):.1f} ± {100*np.std(vals):.1f}" if len(vals) > 1 else f"{100*vals[0]:.1f}"


rows = defaultdict(lambda: defaultdict(list))
by_lang = defaultdict(lambda: defaultdict(list))
by_type = defaultdict(lambda: defaultdict(list))

for path in sorted(glob.glob("results*.json")):
    data = json.load(open(path))
    runs = data.get("runs", [data])
    name = data.get("model", path)
    for r in runs:
        key = f"{name} ({r['setting']})"
        rows[key]["syn_f1"].append(r["synthetic_test"]["macro_f1"])
        rows[key]["real_f1"].append(r["real_test"]["macro_f1"])
        rows[key]["gap"].append(r["gap_macro_f1"])
        rows[key]["recall"].append(r["real_test"]["scam_recall"])
        rows[key]["false_alarm"].append(r["real_test"]["false_alarm_rate"])
        for lang, m in r["real_by_language"].items():
            by_lang[key][lang].append(m["macro_f1"])
        for t, m in r["real_by_scam_type"].items():
            by_type[key][t].append(m["scam_recall"])

lines = ["## Main result (macro F1 %, mean ± sd over seeds)\n",
         "| System | Synthetic F1 | Real F1 | Gap | Scam recall (real) | False alarms on genuine (real) |",
         "| --- | --- | --- | --- | --- | --- |"]
for k, v in rows.items():
    lines.append(f"| {k} | {fmt(v['syn_f1'])} | {fmt(v['real_f1'])} | {fmt(v['gap'])} | "
                 f"{fmt(v['recall'])} | {fmt(v['false_alarm'])} |")

langs = sorted({l for d in by_lang.values() for l in d})
lines += ["\n## Real F1 by language\n", "| System | " + " | ".join(langs) + " |",
          "| --- |" + " --- |" * len(langs)]
for k, d in by_lang.items():
    lines.append(f"| {k} | " + " | ".join(fmt(d.get(l, [])) for l in langs) + " |")

types = sorted({t for d in by_type.values() for t in d if t != "none"})
lines += ["\n## Scam recall by scam type (real)\n", "| System | " + " | ".join(types) + " |",
          "| --- |" + " --- |" * len(types)]
for k, d in by_type.items():
    lines.append(f"| {k} | " + " | ".join(fmt(d.get(t, [])) for t in types) + " |")

text = "\n".join(lines)
open("paper_tables.md", "w").write(text)
print(text)
print("\nSaved to paper_tables.md")
