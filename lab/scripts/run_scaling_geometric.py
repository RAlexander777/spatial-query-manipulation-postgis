"""Re-run the multi-scale benchmark on a geometric scale progression.

This runner is deliberately narrow: it seeds N in SCIG_SCALES (default
1,000 / 5,000 / 25,000), measures postures A, B and C with R=30 trials of
80 requests at concurrency 10, measures the cardinality attack, replaces only
the `dataset_scaling_R30` block of the existing results file, restores the
N=487 baseline and re-renders Figure 2 at 600 dpi.

Run inside the API container:
    python scripts/run_scaling_geometric.py
"""
import concurrent.futures
import json
import math
import os
import statistics
import subprocess
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from stats_utils import bootstrap_ci

FIGURE_DPI = int(os.environ.get("SCIG_DPI", "600"))
API_BASE = os.environ.get("API_BASE", "http://localhost:8000/api/v1")
DATASET = os.environ.get("SCIG_DATASET", "lima")
SRID = int(os.environ.get("SCIG_SRID", "32718"))
TEST_X = float(os.environ.get("SCIG_TEST_X", "278957"))
TEST_Y = float(os.environ.get("SCIG_TEST_Y", "8667542"))
TEST_SECTOR = os.environ.get("SCIG_TEST_SECTOR", "0101")
RESULTS_PATH = os.environ.get("SCIG_RESULTS", "/app/results/experimental_results_v2.json")
SCALES = [int(x) for x in os.environ.get("SCIG_SCALES", "1000,5000,25000").split(",")]
R_TRIALS = int(os.environ.get("SCIG_R_TRIALS", "30"))
REQUESTS = int(os.environ.get("SCIG_REQUESTS", "80"))
CONCURRENCY = int(os.environ.get("SCIG_CONCURRENCY", "10"))


def seed_scale(n_parcels):
    print(f"  -> Reseeding {DATASET} to N = {n_parcels} parcels (EPSG:{SRID})...")
    subprocess.run(
        ["python", "scripts/seed_data.py", "--scale", str(n_parcels),
         "--dataset", DATASET, "--srid", str(SRID)],
        check=True, capture_output=True, text=True,
    )


def run_single_batch(endpoint_url, params, num_requests=REQUESTS, concurrency=CONCURRENCY):
    session = requests.Session()
    adapter = requests.adapters.HTTPAdapter(
        pool_connections=concurrency + 5, pool_maxsize=concurrency + 10)
    session.mount("http://", adapter)

    latencies = []
    errors = 0

    def single_req():
        t0 = time.perf_counter()
        try:
            r = session.get(endpoint_url, params=params, timeout=10)
            dur = (time.perf_counter() - t0) * 1000.0
            if r.status_code == 200:
                return dur, False
            return dur, True
        except Exception:
            return (time.perf_counter() - t0) * 1000.0, True

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(single_req) for _ in range(num_requests)]
        for f in concurrent.futures.as_completed(futs):
            dur, err = f.result()
            if not err:
                latencies.append(dur)
            else:
                errors += 1
    total_time = time.perf_counter() - t_start
    session.close()

    rps = len(latencies) / total_time if total_time > 0 else 0.0
    latencies.sort()
    n = len(latencies)
    if n == 0:
        return {"rps": 0, "mean": 0, "p50": 0, "iqr": 0, "p95": 0, "p99": 0, "errors": errors}

    p25 = latencies[int(n * 0.25)]
    p50 = latencies[int(n * 0.50)]
    p75 = latencies[int(n * 0.75)]
    p95 = latencies[int(n * 0.95)]
    p99 = latencies[min(n - 1, int(n * 0.99))]
    return {
        "rps": rps,
        "mean": statistics.mean(latencies),
        "p50": p50,
        "iqr": p75 - p25,
        "p95": p95,
        "p99": p99,
        "errors": errors,
    }


def summarize_trials(trials):
    out = {}
    for k in ["rps", "mean", "p50", "iqr", "p95", "p99"]:
        vals = [t[k] for t in trials]
        m = statistics.mean(vals)
        sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
        ci95 = 1.96 * sd / math.sqrt(len(vals))
        out[k] = {
            "mean": round(m, 2),
            "sd": round(sd, 2),
            "ci95": round(ci95, 2),
            "ci95_bootstrap": bootstrap_ci(vals),
        }
    return out


def plot_concurrency_scaling(conc_vuln, conc_mit, scale_results, conc_orm=None,
                             r_conc=10, r_trials=30, scales=None):
    scales = list(scales or SCALES)
    R_CONC = r_conc
    R_TRIALS = r_trials
    c_arr = np.array(conc_vuln["clients"])
    v_p50 = np.array(conc_vuln["p50_mean"])
    v_p99 = np.array(conc_vuln["p99_mean"])
    v_p99_sd = np.array(conc_vuln["p99_sd"])
    m_p50 = np.array(conc_mit["p50_mean"])
    m_p99 = np.array(conc_mit["p99_mean"])
    m_p99_sd = np.array(conc_mit["p99_sd"])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.5, 6.0), dpi=FIGURE_DPI)
    ax1.plot(c_arr, v_p50, 'o-', color='#E74C3C', linewidth=1.8, label='Vulnerable p50 (Dynamic SQL)')
    ax1.plot(c_arr, v_p99, 'o:', color='#922B21', linewidth=2.2, label='Vulnerable p99 (±1 SD)')
    ax1.fill_between(c_arr, np.maximum(0, v_p99 - v_p99_sd), v_p99 + v_p99_sd, color='#E74C3C', alpha=0.15)

    if conc_orm is not None:
        b_p50 = np.array(conc_orm["p50_mean"])
        b_p99 = np.array(conc_orm["p99_mean"])
        b_p99_sd = np.array(conc_orm["p99_sd"])
        ax1.plot(c_arr, b_p50, '^--', color='#F39C12', linewidth=1.8, label='ORM only p50')
        ax1.plot(c_arr, b_p99, '^:', color='#B9770E', linewidth=2.0, label='ORM only p99 (±1 SD)')
        ax1.fill_between(c_arr, np.maximum(0, b_p99 - b_p99_sd), b_p99 + b_p99_sd,
                         color='#F39C12', alpha=0.12)

    ax1.plot(c_arr, m_p50, 's--', color='#2ECC71', linewidth=1.8, label='SCIG + ORM p50')
    ax1.plot(c_arr, m_p99, 's-.', color='#1E8449', linewidth=2.2, label='SCIG + ORM p99 (±1 SD)')
    ax1.fill_between(c_arr, np.maximum(0, m_p99 - m_p99_sd), m_p99 + m_p99_sd, color='#27AE60', alpha=0.15)
    ax1.set_title(f'(a) Latency Percentiles vs. Concurrency (R = {R_CONC} Runs)', fontsize=13.5, fontweight='bold', pad=10)
    ax1.set_xlabel('Concurrent Clients (Threads)', fontsize=15)
    ax1.set_ylabel('Response Latency (ms)', fontsize=15)
    ax1.tick_params(axis='both', labelsize=14)
    ax1.grid(True)
    ax1.legend(frameon=True, facecolor='white', edgecolor='#CCCCCC', fontsize=12, ncol=2, loc='upper left')

    x_pos = np.arange(len(scales))
    width = 0.2
    v_means = [scale_results[str(s)]["vulnerable"]["mean"]["mean"] for s in scales]
    v_sds = [scale_results[str(s)]["vulnerable"]["mean"]["sd"] for s in scales]
    b_means = [scale_results[str(s)]["orm_only"]["mean"]["mean"] for s in scales]
    b_sds = [scale_results[str(s)]["orm_only"]["mean"]["sd"] for s in scales]
    m_means = [scale_results[str(s)]["mitigated"]["mean"]["mean"] for s in scales]
    m_sds = [scale_results[str(s)]["mitigated"]["mean"]["sd"] for s in scales]
    dos_means = [scale_results[str(s)]["dos_attack_ms"]["vulnerable"]["median"] for s in scales]
    dos_sds = [scale_results[str(s)]["dos_attack_ms"]["vulnerable"]["sd"] or 0.0 for s in scales]

    ax2.bar(x_pos - 1.5 * width, v_means, width, yerr=v_sds, capsize=4, color='#3498DB', edgecolor='#1B4F72', label='Posture A: vulnerable SQL')
    ax2.bar(x_pos - 0.5 * width, b_means, width, yerr=b_sds, capsize=4, color='#F39C12', edgecolor='#7E5109', label='Posture B: ORM only')
    ax2.bar(x_pos + 0.5 * width, m_means, width, yerr=m_sds, capsize=4, color='#27AE60', edgecolor='#145A32', label='Posture C: SCIG + ORM')
    ax2.bar(x_pos + 1.5 * width, dos_means, width, yerr=dos_sds, capsize=4, color='#C0392B', edgecolor='#641E16', label='Cardinality DoS (unmitigated)')
    ax2.set_title(f'(b) Latency Across Dataset Scales (R = {R_TRIALS}, c = 10)', fontsize=13.5, fontweight='bold', pad=10)
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels([f'N = {s:,}\n{DATASET.capitalize()}' for s in scales], fontsize=14)
    ax2.set_ylabel('Mean Response Latency (ms)', fontsize=15)
    ax2.tick_params(axis='both', labelsize=14)
    ax2.grid(True, axis='y')
    ax2.legend(frameon=True, facecolor='white', edgecolor='#CCCCCC', fontsize=12, ncol=1, loc='upper left')

    plt.tight_layout()
    out_dir = "/app/figures"
    os.makedirs(out_dir, exist_ok=True)
    fig.savefig(os.path.join(out_dir, "fig2_concurrency_latency.png"), dpi=FIGURE_DPI)
    plt.close(fig)
    print(f"  [OK] Figure 2 re-rendered at {FIGURE_DPI} dpi in {out_dir}")


def main():
    print(f"Geometric scaling run: {DATASET} EPSG:{SRID} scales={SCALES}")
    data = json.load(open(RESULTS_PATH, encoding="utf-8"))
    if os.environ.get("SCIG_PLOT_ONLY") == "1":
        conc = data.get("concurrency_R10", {})
        if conc:
            plot_concurrency_scaling(conc["vulnerable"], conc["mitigated"],
                                     data["dataset_scaling_R30"],
                                     conc_orm=conc.get("orm_only"), scales=SCALES)
        print(f"[OK] Plot-only mode: {RESULTS_PATH}")
        return
    scale_results = {}

    for sc in SCALES:
        seed_scale(sc)
        for prefix, params in [
            ("/vulnerable", {"x": TEST_X, "y": TEST_Y, "distancia": "150", "sector": TEST_SECTOR, "srid": SRID}),
            ("/ablation/orm_only", {"x": TEST_X, "y": TEST_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": SRID}),
            ("/mitigated", {"x": TEST_X, "y": TEST_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": SRID}),
        ]:
            run_single_batch(f"{API_BASE}{prefix}/predios/radio", params, 30, 10)

        vt = [run_single_batch(f"{API_BASE}/vulnerable/predios/radio",
                               {"x": TEST_X, "y": TEST_Y, "distancia": "150", "sector": TEST_SECTOR, "srid": SRID},
                               REQUESTS, CONCURRENCY) for _ in range(R_TRIALS)]
        bt = [run_single_batch(f"{API_BASE}/ablation/orm_only/predios/radio",
                               {"x": TEST_X, "y": TEST_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": SRID},
                               REQUESTS, CONCURRENCY) for _ in range(R_TRIALS)]
        mt = [run_single_batch(f"{API_BASE}/mitigated/predios/radio",
                               {"x": TEST_X, "y": TEST_Y, "distancia": 150.0, "sector": TEST_SECTOR, "srid": SRID},
                               REQUESTS, CONCURRENCY) for _ in range(R_TRIALS)]

        dos_params = {"buffer_metros": 100.0, "quad_segs": 16, "limite": 25000}
        dos_samples = {"vulnerable": [], "orm_only": [], "mitigated": []}
        dos_status = {}
        for posture, prefix in (("vulnerable", "/vulnerable"),
                                ("orm_only", "/ablation/orm_only"),
                                ("mitigated", "/mitigated")):
            for _ in range(9):
                t0 = time.perf_counter()
                r = requests.get(f"{API_BASE}{prefix}/predios/analisis-expansion",
                                 params=dos_params, timeout=120)
                dos_samples[posture].append((time.perf_counter() - t0) * 1000.0)
                dos_status[posture] = r.status_code

        scale_results[str(sc)] = {
            "vulnerable": summarize_trials(vt),
            "orm_only": summarize_trials(bt),
            "mitigated": summarize_trials(mt),
            "dos_attack_ms": {
                posture: {
                    "median": round(statistics.median(vals), 2) if vals else None,
                    "sd": round(statistics.stdev(vals), 2) if len(vals) > 1 else None,
                    "status": dos_status.get(posture),
                }
                for posture, vals in dos_samples.items()
            },
        }
        print(f"  [OK] N={sc}: A={scale_results[str(sc)]['vulnerable']['mean']['mean']} ms, "
              f"B={scale_results[str(sc)]['orm_only']['mean']['mean']} ms, "
              f"C={scale_results[str(sc)]['mitigated']['mean']['mean']} ms, "
              f"DoS={scale_results[str(sc)]['dos_attack_ms']['vulnerable']['median']} ms")

    data["dataset_scaling_R30"] = scale_results
    with open(RESULTS_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    seed_scale(487)
    conc = data.get("concurrency_R10", {})
    if conc:
        plot_concurrency_scaling(conc["vulnerable"], conc["mitigated"], scale_results,
                                 conc_orm=conc.get("orm_only"), scales=SCALES)

    print(f"[OK] Updated {RESULTS_PATH}")


if __name__ == "__main__":
    main()
