"""Render Figure 3 (cardinality DoS) from the stored scaling results.

The script reads `dataset_scaling_R30` and plots the median attack latency for
the three postures on a logarithmic axis. It is kept separate from the benchmark
so the figure can be re-rendered without repeating the measurement.
"""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

FIGURE_DPI = int(os.environ.get("SCIG_DPI", "600"))
RESULTS_PATH = os.environ.get("SCIG_RESULTS", "/app/results/experimental_results_v2.json")
SCALES = [int(x) for x in os.environ.get("SCIG_SCALES", "1000,5000,25000").split(",")]
OUT = os.environ.get("SCIG_OUT", "/app/figures")

data = json.load(open(RESULTS_PATH, encoding="utf-8"))
scale_results = data["dataset_scaling_R30"]

postures = [("vulnerable", "Posture A: dynamic SQL", "#C0392B", "o-"),
            ("orm_only", "Posture B: ORM only", "#F39C12", "s--"),
            ("mitigated", "Posture C: SCIG + ORM", "#27AE60", "^:")]

fig, ax = plt.subplots(figsize=(9.6, 5.8), dpi=FIGURE_DPI)
x_pos = np.arange(len(SCALES))
for key, label, color, style in postures:
    means, sds = [], []
    for s in SCALES:
        entry = scale_results[str(s)]["dos_attack_ms"][key]
        mean = entry["median"]
        means.append(mean if mean and mean > 0 else float("nan"))
        sds.append(entry["sd"] or 0.0)
    ax.errorbar(x_pos, means, yerr=sds, fmt=style, color=color, linewidth=2.2,
                markersize=7, capsize=4, label=label)

ax.set_yscale("log")
ax.set_title("Municipality-wide aggregation with a caller-supplied candidate count",
             fontsize=15, fontweight="bold", pad=10)
ax.set_xlabel("Dataset scale (parcels)", fontsize=14)
ax.set_ylabel("Execution latency (ms, log scale)", fontsize=14)
ax.tick_params(axis="both", labelsize=13)
ax.set_xticks(x_pos)
ax.set_xticklabels([f"N = {s:,}" for s in SCALES], fontsize=13)
ax.grid(True, which="both", alpha=0.4)
ax.legend(frameon=True, facecolor="white", edgecolor="#CCCCCC", fontsize=12)

plt.tight_layout()
os.makedirs(OUT, exist_ok=True)
path = os.path.join(OUT, "fig3_cardinality_dos.png")
fig.savefig(path, dpi=FIGURE_DPI)
plt.close(fig)
print(f"written: {path}")
