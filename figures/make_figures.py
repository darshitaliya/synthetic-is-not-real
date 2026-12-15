import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
OUT = ""  # figures are written to the current folder

# ---------------- Figure 1: pipeline ----------------
fig, ax = plt.subplots(figsize=(10, 6.6)); ax.set_xlim(0, 100); ax.set_ylim(0, 66); ax.axis("off")
def box(x, y, w, h, text, fc, ec, bold=False, tc="black", fs=9.5):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="square,pad=0", fc=fc, ec=ec, lw=1.8))
    ax.text(x + w/2, y + h/2, text, ha="center", va="center", fontsize=fs, color=tc, weight="bold" if bold else "normal", wrap=True)
def arrow(x1, y1, x2, y2):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", lw=1.5, color="#222"))
G, GE = "#eeeeee", "#4a4a4a"; B, BE, BH = "#dce8f5", "#1f4e79", "#1f4e79"; GR, GRE = "#e3efdc", "#2e6b30"; OR, ORE = "#fbeccd", "#8a5a00"; PU, PUE = "#e9e1f2", "#5b2d82"
# sources
box(2, 56, 45, 8, "ScamShield dataset\n85,680 English, Hindi and Hinglish messages", G, GE)
box(53, 56, 45, 8, "Indian scam SMS (synthetic, audited)\n1,580 messages, 7 language varieties", G, GE)
arrow(24.5, 56, 40, 50.5); arrow(75.5, 56, 60, 50.5)
box(14, 43, 72, 7.5, "Harmonise fields (text, label, scam type, language)\nand remove duplicate texts", "#f5f5f5", GE)
arrow(40, 43, 24.5, 37.5); arrow(60, 43, 75.5, 37.5)
ax.add_patch(FancyBboxPatch((2, 33), 45, 4.5, boxstyle="square,pad=0", fc=OR.replace("cd","cd"), ec=ORE, lw=1.8)); 
box(2, 33, 45, 4.5, "Synthetic pool", "#8a5a00", ORE, bold=True, tc="white")
box(2, 25.5, 45, 7.5, "Synthetic_Tier_C rows + whole audited dataset\n(overlaps with real pool removed)", OR, ORE, fs=9)
box(53, 33, 45, 4.5, "Real pool", "#1f4e79", BE, bold=True, tc="white")
box(53, 25.5, 45, 7.5, "Real-source rows: Smishing_Dataset, UCI SMS,\nKaggle_Hindi_Merged, Indian_Cyber_Scam_Hinglish", B, BE, fs=9)
arrow(24.5, 25.5, 24.5, 21.5); arrow(75.5, 25.5, 75.5, 21.5)
box(2, 15.5, 45, 6, "70/30 split, seed 1; train capped at 20,000", OR, ORE, fs=9)
box(53, 15.5, 45, 6, "70/30 split, seed 1 (stratified by label, language)", B, BE, fs=9)
arrow(24.5, 15.5, 35, 12); arrow(75.5, 15.5, 65, 12)
box(10, 4.5, 80, 7.5, "Detectors: TF-IDF + logistic regression, MuRIL, XLM-R (each trained on synthetic OR real data)\nQwen2.5-7B-Instruct zero-shot (no training)  →  every model tested on BOTH test sets", PU, PUE, fs=9.2)
ax.text(50, 1.2, "Metrics: macro F1, scam recall, false-alarm rate on genuine messages; drop = synthetic F1 − real F1; breakdown by language and scam type",
        ha="center", va="center", fontsize=8.6, color="#444")
plt.savefig(OUT + "fig1_pipeline.png", dpi=300, bbox_inches="tight"); plt.close()

# ---------------- Figure 2: synthetic vs real ----------------
systems = ["TF-IDF", "MuRIL", "XLM-R", "Qwen2.5-7B\n(zero-shot)"]
syn = [97.4, 96.9, 97.8, 75.0]; real = [53.5, 62.7, 83.1, 78.9]
fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4.3), gridspec_kw={"width_ratios": [1.15, 1]})
x = np.arange(4); w = 0.36
b1 = a.bar(x - w/2, syn, w, color="#c9a227", label="Synthetic test set")
b2 = a.bar(x + w/2, real, w, color="#1f4e79", label="Real test set")
for bars in (b1, b2):
    for r in bars:
        a.text(r.get_x() + r.get_width()/2, r.get_height() + 1, f"{r.get_height():.1f}", ha="center", fontsize=8.5)
a.set_xticks(x, systems); a.set_ylim(0, 110); a.set_ylabel("Macro F1 (%)")
a.set_title("a. Trained on synthetic data: synthetic vs real F1", loc="left", fontsize=10.5)
a.legend(frameon=False, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.0))
# panel b: recall vs false alarms on real
names = ["TF-IDF (syn)", "MuRIL (syn)", "XLM-R (syn)", "Qwen (zero-shot)", "TF-IDF (real)", "MuRIL (real)", "XLM-R (real)"]
rec = [54.9, 29.7, 73.7, 94.1, 96.6, 97.4, 97.8]; fa = [45.8, 3.1, 9.0, 30.6, 2.8, 2.2, 2.2]
cols = ["#c9a227"]*3 + ["#5b2d82"] + ["#1f4e79"]*3; marks = ["o", "s", "^", "D", "o", "s", "^"]
for n, r, f, c, m in zip(names, rec, fa, cols, marks):
    b.scatter(f, r, s=70, color=c, marker=m, zorder=3, edgecolor="white", linewidth=0.8)
lab = {"TF-IDF (syn)": (45.8, 47, "center"), "MuRIL (syn)": (5.0, 29.7, "left"), "XLM-R (syn)": (11.0, 73.7, "left"),
       "Qwen (zero-shot)": (30.6, 87, "center")}
for n, (x_, y_, ha) in lab.items():
    b.text(x_, y_ - (0 if ha == "left" else 0), n, fontsize=8.5, ha=ha, va="center")
b.text(5.5, 103, "TF-IDF, MuRIL and XLM-R\ntrained on real data", fontsize=8.5, ha="left", va="center")
b.set_xlim(-3, 52); b.set_ylim(20, 108)
b.set_xlabel("False alarms on genuine real messages (%)"); b.set_ylabel("Scam recall on real messages (%)")
b.set_title("b. Real test set: catching scams vs false alarms", loc="left", fontsize=10.5)
b.text(51, 22, "Ideal: top left", fontsize=8.5, color="#555", ha="right")
fig.text(0.01, -0.02, "Single run (seed 1). Gold = trained on synthetic data; blue = trained on real data; purple = no training.", fontsize=8.5, color="#555")
plt.tight_layout(); plt.savefig(OUT + "fig2_gap.png", dpi=300, bbox_inches="tight"); plt.close()

# ---------------- Figure 3: heatmaps ----------------
rows = ["TF-IDF (synthetic)", "MuRIL (synthetic)", "XLM-R (synthetic)", "Qwen (zero-shot)", "TF-IDF (real)", "MuRIL (real)", "XLM-R (real)"]
lang = np.array([[55.0, 21.1, 57.6], [62.3, 71.5, 34.3], [83.0, 63.5, 54.4], [80.0, 45.9, 100.0], [96.8, 55.3, 91.8], [97.5, 87.0, 93.5], [97.6, 90.8, 93.7]])
types = ["KYC", "Loan", "Lottery", "Parcel", "Refund/\nUPI", "Other"]
typ = np.array([[98.7, 65.6, 87.5, 58.3, 47.0, 51.8], [22.2, 38.4, 66.2, 33.1, 31.5, 28.6], [94.3, 88.0, 93.5, 87.4, 86.0, 70.5],
                [100.0, 100.0, 100.0, 87.5, 94.4, 93.7], [100.0, 99.2, 97.0, 99.7, 99.8, 96.0], [100.0, 98.4, 98.3, 98.7, 100.0, 97.0], [99.5, 99.2, 100.0, 98.0, 100.0, 97.5]])
fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4.2), gridspec_kw={"width_ratios": [3, 6]})
for axh, data, cols_, title in [(a, lang, ["English", "Hindi", "Hinglish"], "a. Macro F1 by language (%)"), (b, typ, types, "b. Scam recall by scam type (%)")]:
    im = axh.imshow(data, cmap="RdYlBu", vmin=20, vmax=100, aspect="auto")
    axh.set_xticks(range(len(cols_)), cols_); axh.set_yticks(range(7), rows if axh is a else [""]*7)
    for i in range(data.shape[0]):
        for j in range(data.shape[1]):
            v = data[i, j]; txt = f"{v:.1f}" + ("*" if (axh is a and i == 3 and j == 2) else "")
            axh.text(j, i, txt, ha="center", va="center", fontsize=8.5, color="white" if v < 35 or v > 92 else "black")
    axh.axhline(3.5, color="black", lw=1.2); axh.set_title(title, loc="left", fontsize=10.5)
    for s in axh.spines.values(): s.set_visible(False)
    axh.tick_params(length=0)
cb = fig.colorbar(im, ax=[a, b], fraction=0.025, pad=0.02); cb.set_label("%")
fig.text(0.01, -0.03, "Rows above the line were not trained on real data. *Small number of Hinglish messages in the zero-shot sample; unreliable. Single run (seed 1).", fontsize=8.5, color="#555")
plt.savefig(OUT + "fig3_breakdown.png", dpi=300, bbox_inches="tight"); plt.close()
print("done")
